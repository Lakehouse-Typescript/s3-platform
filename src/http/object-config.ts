import { aclsNotSupported, aclXml, assertAclAccepted, parseAcl, requestedAcl } from './acls.js';
import { effectiveOwnership } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { assertReadable, encryptionHeaders } from './encryption.js';
import { archiveClasses, checksumXml, optional, parseRetainUntil, refuseEventHold, retentionMode, versionHeader, writeConditionKeys } from './object-options.js';
import { findObject, requestedVersion } from './reading.js';
import { governanceBypass } from './objects.js';
import { replicaChange } from './replicas.js';
import { limitParameter, validateTags } from './validation.js';
import { privateAcl, type Acl } from '../iam/acl.js';
import type { ObjectAction } from '../iam/actions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';
import { parseDocument } from '../protocol/xml-documents.js';
import { childElement, childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import { snapshotParts } from '../storage/parts.js';
import type { BucketInfo, ObjectVersion, Retention } from '../storage/types.js';

interface Found { readonly bucket: BucketInfo; readonly key: string; readonly versionId: string | undefined; readonly info: ObjectVersion }

async function find(context: RequestContext, action: ObjectAction, versionAction: ObjectAction = action, includeParts = false): Promise<Found> {
  const bucket = await context.bucket();
  const versionId = requestedVersion(context);
  const info = await findObject(context, { bucket, key: context.key!, versionId, includeParts, actions: [action, versionAction] });
  return { bucket, key: context.key!, versionId, info };
}

/** Changes the version that was checked, even if a newer one has appeared since. */
function address({ bucket, key, info }: Found) { return { bucket: bucket.name, key, versionId: info.versionId }; }

// Access control lists

export async function getObjectAcl(context: RequestContext): Promise<void> {
  const { bucket, info } = await find(context, 's3:GetObjectAcl', 's3:GetObjectVersionAcl');
  const enforced = effectiveOwnership(bucket) === 'BucketOwnerEnforced';
  context.respondXml('AccessControlPolicy', aclXml(context, enforced ? privateAcl(bucket.owner) : info.acl ?? privateAcl(info.owner)), versionHeader(bucket, info.versionId));
}

export async function putObjectAcl(context: RequestContext): Promise<void> {
  const found = await find(context, 's3:PutObjectAcl', 's3:PutObjectVersionAcl');
  const { bucket, info } = found;
  const headerAcl = requestedAcl(context, info.owner, bucket.owner);
  const document = await context.document();
  if (headerAcl && document.length) throw new S3Error('UnexpectedContent', 'This request does not support content');
  if (effectiveOwnership(bucket) === 'BucketOwnerEnforced') throw aclsNotSupported();
  let acl: Acl;
  if (headerAcl) ({ acl } = headerAcl);
  else {
    if (!document.length) {
      throw new S3Error('MissingSecurityHeader', 'Your request was missing a required header', { details: { MissingHeaderName: 'x-amz-acl' } });
    }
    acl = parseAcl(context, parseDocument(document, 'AccessControlPolicy'), info.owner);
  }
  assertAclAccepted(bucket, acl);
  const updated = await context.store.updateObject(address(found), { acl }, context.origin(bucket, 'ObjectAcl:Put'));
  context.respond(200, versionHeader(bucket, info.versionId));
  context.emit({ name: 'ObjectAcl:Put', versionId: updated.versionId, size: updated.size, etag: updated.etag });
}

// Tags

export function parseTagging(root: XmlNode, maximum: number): Record<string, string> {
  const set = childElement(root, 'TagSet');
  if (!set) throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  return validateTags(childElements(set, 'Tag').map((tag) => [childText(tag, 'Key', true), childText(tag, 'Value', true)] as const), maximum);
}

export function tagsXml(tags: Readonly<Record<string, string>>): string {
  return Object.entries(tags).sort(([a], [b]) => a < b ? -1 : 1).map(([key, value]) => xmlWrap('Tag', xmlElement('Key', key) + xmlElement('Value', value))).join('');
}

export function taggingXml(tags: Readonly<Record<string, string>>): string { return xmlWrap('TagSet', tagsXml(tags)); }

export async function getObjectTagging(context: RequestContext): Promise<void> {
  const { bucket, info } = await find(context, 's3:GetObjectTagging', 's3:GetObjectVersionTagging');
  context.respondXml('Tagging', taggingXml(info.tags ?? {}), versionHeader(bucket, info.versionId));
}

export async function putObjectTagging(context: RequestContext): Promise<void> {
  const tags = parseTagging(await context.xml('Tagging'), 10);
  const replicatedAt = replicaChange(context);
  const [action, versionAction] = ['s3:PutObjectTagging', 's3:PutObjectVersionTagging'] as const;
  const found = await find(context, action, versionAction);
  const { bucket, key, versionId, info } = found;
  await context.authorize({ action: versionId === undefined ? action : versionAction, bucket, key, versionId, object: info, conditions: writeConditionKeys(tags) });
  if (replicatedAt !== undefined) await context.authorize({ action: 's3:ReplicateTags', bucket, key, object: info });
  await context.store.updateObject(address(found), { tags }, { ...context.origin(bucket, 'ObjectTagging:Put'), ...optional('replicatedAt', replicatedAt) });
  context.respond(200, versionHeader(bucket, info.versionId));
  context.emit({ name: 'ObjectTagging:Put', versionId: info.versionId, size: info.size, etag: info.etag });
}

export async function deleteObjectTagging(context: RequestContext): Promise<void> {
  const found = await find(context, 's3:DeleteObjectTagging', 's3:DeleteObjectVersionTagging');
  const { bucket, info } = found;
  await context.store.updateObject(address(found), { tags: null }, context.origin(bucket, 'ObjectTagging:Delete'));
  context.respond(204, versionHeader(bucket, info.versionId));
  context.emit({ name: 'ObjectTagging:Delete', versionId: info.versionId, size: info.size, etag: info.etag });
}

// Object lock

function assertLockEnabled(bucket: BucketInfo): void {
  if (!bucket.objectLock) throw new S3Error('InvalidRequest', 'Bucket is missing Object Lock Configuration');
}

export async function getObjectRetention(context: RequestContext): Promise<void> {
  const { bucket, info } = await find(context, 's3:GetObjectRetention');
  assertLockEnabled(bucket);
  if (!info.retention) throw new S3Error('NoSuchObjectLockConfiguration', 'The specified object does not have a ObjectLock configuration');
  context.respondXml('Retention', xmlElement('Mode', info.retention.mode) + xmlElement('RetainUntilDate', new Date(info.retention.until).toISOString()));
}

export async function putObjectRetention(context: RequestContext): Promise<void> {
  const replicatedAt = replicaChange(context);
  const action = 's3:PutObjectRetention';
  const found = await find(context, action);
  const { bucket, key, versionId, info } = found;
  assertLockEnabled(bucket);
  const root = await context.xml('Retention');
  refuseEventHold(childText(root, 'EventHold'), childElement(root, 'EventHoldDuration'));
  const [mode, until] = [childText(root, 'Mode'), childText(root, 'RetainUntilDate')];
  if ((mode === undefined) !== (until === undefined)) {
    throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  }
  const retention: Retention | null = mode === undefined ? null : { mode: retentionMode(mode, true), until: parseRetainUntil(until!) };
  if (retention) await context.authorize({ action, bucket, key, versionId, object: info, conditions: writeConditionKeys(undefined, { retention }) });
  if (replicatedAt !== undefined) await context.authorize({ action: 's3:ReplicateObject', bucket, key, object: info });
  // Most changes that come from another server do not weaken the lock, so there the bypass is only used if it is allowed.
  const bypassGovernance = replicatedAt === undefined ? await governanceBypass(context, bucket, key, versionId)
    : await context.isAllowed({ action: 's3:BypassGovernanceRetention', bucket, key, versionId });
  await context.store.updateObject(address(found), { retention }, { bypassGovernance, ...optional('replicatedAt', replicatedAt) });
  context.respond(200);
}

export async function getObjectLegalHold(context: RequestContext): Promise<void> {
  const { bucket, info } = await find(context, 's3:GetObjectLegalHold');
  assertLockEnabled(bucket);
  if (info.legalHold === undefined) throw new S3Error('NoSuchObjectLockConfiguration', 'The specified object does not have a ObjectLock configuration');
  context.respondXml('LegalHold', xmlElement('Status', info.legalHold ? 'ON' : 'OFF'));
}

export async function putObjectLegalHold(context: RequestContext): Promise<void> {
  const replicatedAt = replicaChange(context);
  const action = 's3:PutObjectLegalHold';
  const found = await find(context, action);
  const { bucket, key, versionId, info } = found;
  assertLockEnabled(bucket);
  const status = childText(await context.xml('LegalHold'), 'Status');
  if (status !== 'ON' && status !== 'OFF') throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  await context.authorize({ action, bucket, key, versionId, object: info, conditions: writeConditionKeys(undefined, { legalHold: status === 'ON' }) });
  if (replicatedAt !== undefined) await context.authorize({ action: 's3:ReplicateObject', bucket, key, object: info });
  await context.store.updateObject(address(found), { legalHold: status === 'ON' }, optional('replicatedAt', replicatedAt));
  context.respond(200);
}

// Attributes and restore

const attributeNames = new Set(['ETag', 'Checksum', 'ObjectParts', 'StorageClass', 'ObjectSize']);

export async function getObjectAttributes(context: RequestContext): Promise<void> {
  const requested = (context.headers.all('x-amz-object-attributes') ?? []).join(',').split(',').map((name) => name.trim()).filter(Boolean);
  if (!requested.length) throw new S3Error('InvalidArgument', 'The x-amz-object-attributes header specifying the attributes to be retrieved is either missing or empty');
  if (requested.some((name) => !attributeNames.has(name))) throw new S3Error('InvalidArgument', 'Invalid attribute name specified.');
  const found = await find(context, 's3:GetObject', 's3:GetObjectVersion', requested.includes('ObjectParts'));
  const { bucket, info, versionId } = found;
  await context.authorize({ action: versionId === undefined ? 's3:GetObjectAttributes' : 's3:GetObjectVersionAttributes', bucket, key: info.key, versionId, object: info });
  await assertReadable(context, info.encryption, bucket.name, info.key);
  const wants = new Set(requested);
  let output = '';
  if (wants.has('ETag')) output += xmlElement('ETag', info.etag);
  if (wants.has('Checksum') && info.checksums) output += xmlWrap('Checksum', checksumXml(info));
  if (wants.has('ObjectParts') && info.partCount !== undefined) output += partsXml(context, found);
  if (wants.has('StorageClass')) output += xmlElement('StorageClass', info.storageClass);
  if (wants.has('ObjectSize')) output += xmlElement('ObjectSize', info.size);
  context.respondXml('GetObjectAttributesResponse', output, {
    'last-modified': new Date(info.lastModified).toUTCString(), ...versionHeader(bucket, info.versionId), ...encryptionHeaders(context, info.encryption),
  });
}

function partsXml(context: RequestContext, { info }: Found): string {
  const count = xmlElement('PartsCount', info.partCount!);
  const parts = snapshotParts(info);
  // S3 lists the parts only where each has its own checksum to show.
  const algorithm = Object.keys(info.checksums ?? {})[0] as 'crc32' | undefined;
  if (info.checksumType !== 'COMPOSITE' && !context.headers.has('x-amz-max-parts') && !parts.some(({ checksums }) => checksums)) return xmlWrap('ObjectParts', count);
  const maximum = limitParameter(context.header('x-amz-max-parts'), 'x-amz-max-parts');
  const marker = limitParameter(context.header('x-amz-part-number-marker') ?? '0', 'x-amz-part-number-marker', Number.MAX_SAFE_INTEGER);
  const remaining = parts.filter(({ partNumber }) => partNumber > marker);
  const page = remaining.slice(0, maximum);
  return xmlWrap('ObjectParts', count + xmlElement('PartNumberMarker', marker) + xmlElement('NextPartNumberMarker', page.at(-1)?.partNumber ?? 0) +
    xmlElement('MaxParts', maximum) + xmlElement('IsTruncated', remaining.length > page.length) +
    page.map((part) => xmlWrap('Part', xmlElement('PartNumber', part.partNumber) + xmlElement('Size', part.size) +
      (algorithm && part.checksums?.[algorithm] !== undefined ? checksumXml({ checksums: { [algorithm]: part.checksums[algorithm] } }) : ''))).join(''));
}

export async function restoreObject(context: RequestContext): Promise<void> {
  const found = await find(context, 's3:RestoreObject');
  const { bucket, info } = found;
  const root = await context.xml('RestoreRequest');
  if (childElement(root, 'SelectParameters') || childElement(root, 'OutputLocation') || childText(root, 'Type') !== undefined) {
    throw new S3Error('NotImplemented', 'Select restore requests are not supported');
  }
  const days = childInteger(root, 'Days');
  if (days === undefined || days < 1) throw new S3Error('InvalidArgument', "'Days' must be a positive integer");
  if (!archiveClasses.has(info.storageClass)) throw new S3Error('InvalidObjectState', 'Restore is not allowed for the object\'s current storage class', { details: { StorageClass: info.storageClass } });
  const now = Date.now();
  const available = info.restore !== undefined && info.restore.expires > now;
  // The data never left this server, so a restore is complete as soon as it is recorded.
  const expires = Math.ceil((now + days * 86_400_000) / 86_400_000) * 86_400_000;
  await context.store.updateObject(address(found), { restore: { expires, requestedAt: now } }, context.origin(bucket, 'ObjectRestore:Post', 'ObjectRestore:Completed'));
  context.respond(available ? 200 : 202, versionHeader(bucket, info.versionId));
  for (const name of ['ObjectRestore:Post', 'ObjectRestore:Completed']) context.emit({ name, versionId: info.versionId, size: info.size, etag: info.etag });
}
