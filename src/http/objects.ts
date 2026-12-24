import { newObjectAccess, writerId } from './acls.js';
import type { RequestContext } from './context.js';
import { createWriteKey, encryptionHeaders, openKey, requestedEncryption } from './encryption.js';
import { expirationHeader } from './lifecycle-rules.js';
import {
  assertSized, authorizeWrite, checksumHeaders, effectiveLock, optional, requestedChecksum, requestedLock, requestedMetadata,
  requestedStorageClass, requestedTags, validatorHeaders, versionHeader, writtenVersion,
} from './object-options.js';
import { assertNotArchived, findObject, openForReading, requestedVersion, sendData } from './reading.js';
import { authorizeReplica, replicaIdentity } from './replicas.js';
import { validateKey } from './validation.js';
import type { ChecksumAlgorithm } from '../protocol/checksums.js';
import { byteRange, deleteConditions, quoteEtag, readConditions, writeConditions, type ByteRange } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { metadataHeaders } from '../protocol/object-headers.js';
import { replicationStatus } from '../storage/replication.js';
import type { BucketInfo, ObjectPart, ObjectVersion, OpenObject } from '../storage/types.js';

const overrides: Readonly<Record<string, string>> = {
  'response-content-type': 'content-type', 'response-content-encoding': 'content-encoding',
  'response-content-disposition': 'content-disposition', 'response-content-language': 'content-language',
  'response-cache-control': 'cache-control', 'response-expires': 'expires',
};

export const objectReadQueries = ['versionId', 'partNumber', ...Object.keys(overrides)];

function overriddenHeaders(context: RequestContext): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [parameter, header] of Object.entries(overrides)) {
    const value = context.query(parameter);
    if (value === undefined) continue;
    if (context.principal.type === 'anonymous') {
      throw new S3Error('InvalidRequest', 'Request specific response headers cannot be used for anonymous GET requests.');
    }
    if (/[\r\n\0]/u.test(value)) throw new S3Error('InvalidArgument', `Invalid ${parameter}`);
    result[header] = Buffer.from(value, 'utf8').toString('latin1');
  }
  return result;
}

/** Headers that describe an object, as GET and HEAD return them. */
export async function objectHeaders(context: RequestContext, bucket: BucketInfo, info: ObjectVersion): Promise<Record<string, string | number | undefined>> {
  const key = info.key;
  const lockAction = async (action: 's3:GetObjectRetention' | 's3:GetObjectLegalHold') => context.isAllowed({ action, bucket, key, object: info });
  const tagCount = Object.keys(info.tags ?? {}).length;
  return {
    ...validatorHeaders(info), 'accept-ranges': 'bytes', ...metadataHeaders(info.metadata), ...encryptionHeaders(context, info.encryption),
    ...versionHeader(bucket, info.versionId), ...expirationHeader(bucket, info),
    ...(info.storageClass === 'STANDARD' ? {} : { 'x-amz-storage-class': info.storageClass }),
    ...(info.restore && info.restore.expires > Date.now() ? { 'x-amz-restore': `ongoing-request="false", expiry-date="${new Date(info.restore.expires).toUTCString()}"` } : {}),
    ...optional('x-amz-replication-status', replicationStatus(info)),
    ...(tagCount && await context.isAllowed({ action: 's3:GetObjectTagging', bucket, key, object: info }) ? { 'x-amz-tagging-count': tagCount } : {}),
    ...(info.retention && await lockAction('s3:GetObjectRetention') ? {
      'x-amz-object-lock-mode': info.retention.mode, 'x-amz-object-lock-retain-until-date': new Date(info.retention.until).toISOString(),
    } : {}),
    ...(info.legalHold !== undefined && await lockAction('s3:GetObjectLegalHold') ? { 'x-amz-object-lock-legal-hold': info.legalHold ? 'ON' : 'OFF' } : {}),
  };
}

interface Selection { readonly range?: ByteRange; readonly part?: ObjectPart; readonly partCount?: number }

/** Whether a client that resumes a download has the beginning of this very object. */
function currentCopy(info: ObjectVersion, condition: string | undefined): boolean {
  if (condition === undefined || condition === quoteEtag(info.etag)) return true;
  return Date.parse(condition) === Math.floor(info.lastModified / 1000) * 1000;
}

async function select(context: RequestContext, bucket: BucketInfo, info: ObjectVersion): Promise<Selection> {
  const number = context.query('partNumber');
  const rangeHeader = currentCopy(info, context.header('if-range')) ? context.header('range') : undefined;
  if (number === undefined) {
    const range = rangeHeader === undefined ? undefined : byteRange(rangeHeader, info.size);
    return range ? { range } : {};
  }
  if (rangeHeader !== undefined) throw new S3Error('InvalidRequest', 'Cannot specify both Range header and partNumber query parameter');
  if (!/^\d{1,5}$/u.test(number) || Number(number) < 1 || Number(number) > 10_000) {
    throw new S3Error('InvalidArgument', 'Part number must be an integer between 1 and 10000, inclusive', {
      details: { ArgumentName: 'partNumber', ArgumentValue: number },
    });
  }
  const parts = info.partCount === undefined ? [] : await context.store.objectParts({ bucket: bucket.name, key: info.key, versionId: info.versionId });
  const unsatisfiable = () => new S3Error('InvalidPartNumber', 'The requested partnumber is not satisfiable', {
    details: { PartNumberRequested: Number(number), ActualPartCount: Math.max(1, parts.length) },
  });
  if (!parts.length) {
    if (Number(number) !== 1) throw unsatisfiable();
    return info.size > 0 ? { range: { start: 0, end: info.size } } : {};
  }
  const part = parts.find(({ partNumber }) => partNumber === Number(number));
  if (!part) throw unsatisfiable();
  return { range: { start: part.offset, end: part.offset + part.size }, part, partCount: parts.length };
}

function selectedChecksums(context: RequestContext, info: ObjectVersion, { range, part }: Selection): Record<string, string> {
  if (context.option('x-amz-checksum-mode')?.toUpperCase() !== 'ENABLED') return {};
  if (part) return checksumHeaders({ ...(part.checksums ? { checksums: part.checksums } : {}), ...(info.checksumType ? { checksumType: info.checksumType } : {}) });
  // The checksum of the whole object says nothing about a range of it.
  return range && (range.start > 0 || range.end < info.size) ? {} : checksumHeaders(info);
}

/** GetObject and HeadObject. */
export async function readObject(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  const versionId = requestedVersion(context);
  const changed = overriddenHeaders(context);
  if (context.option('x-amz-server-side-encryption') !== undefined) {
    throw new S3Error('InvalidArgument', 'x-amz-server-side-encryption header is not supported for this operation.', {
      details: { ArgumentName: 'x-amz-server-side-encryption', ArgumentValue: context.option('x-amz-server-side-encryption')! },
    });
  }
  const target = { bucket, key, versionId, actions: ['s3:GetObject', 's3:GetObjectVersion'] as const };
  let opened: OpenObject | undefined;
  let info: ObjectVersion;
  if (context.method === 'HEAD') info = await findObject(context, target);
  else ({ info } = opened = await openForReading(context, target));
  try {
    const dataKey = await openKey(context, info.encryption, bucket.name, key);
    if (readConditions(info, context.headers)) {
      context.respond(304, { ...validatorHeaders(info), ...versionHeader(bucket, info.versionId), 'cache-control': info.metadata.cacheControl });
      return;
    }
    if (opened) assertNotArchived(info);
    const selection = await select(context, bucket, info);
    const { range = { start: 0, end: info.size }, partCount } = selection;
    const headers = {
      ...await objectHeaders(context, bucket, info), ...selectedChecksums(context, info, selection), ...changed,
      'content-length': range.end - range.start,
      ...(selection.range ? { 'content-range': `bytes ${range.start}-${range.end - 1}/${info.size}` } : {}),
      ...(partCount === undefined ? {} : { 'x-amz-mp-parts-count': partCount }),
    };
    const status = selection.range ? 206 : 200;
    if (!opened) { context.respond(status, headers); return; }
    await sendData(context.response, opened, range, () => { context.begin(status, headers); }, dataKey);
  } finally { await opened?.close(); }
}

export async function putObject(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  validateKey(key);
  // Taken for an ordinary upload, this would replace the object that the client wants to add to.
  if (context.option('x-amz-write-offset-bytes') !== undefined) throw new S3Error('NotImplemented', 'Adding data to an object is not supported');
  const access = newObjectAccess(context, bucket);
  const [tags, requested, storageClass, conditions] = [
    requestedTags(context), requestedLock(context, bucket), requestedStorageClass(context), writeConditions(context.headers)];
  const metadata = requestedMetadata(context);
  const replica = replicaIdentity(context);
  await authorizeWrite(context, bucket, key, { tags, lock: requested, access, replaces: conditions.ifMatch !== undefined });
  if (replica) await authorizeReplica(context, bucket, key, tags);
  const algorithm: ChecksumAlgorithm = requestedChecksum(context) ?? 'crc64nvme';
  const writeKey = await createWriteKey(context, requestedEncryption(context, bucket), bucket.name, key);
  const body = context.body({ algorithms: [algorithm], etag: true });
  assertSized(context, body);
  const stored = await context.store.putObject({
    bucket: bucket.name, key, metadata, owner: access.owner, ...optional('acl', access.acl), ...optional('storageClass', storageClass),
    ...optional('tags', tags), ...effectiveLock(bucket, requested), conditions, ...writeKey, checksum: algorithm, ...optional('replica', replica),
    ...context.origin(bucket, 'ObjectCreated:Put'),
  }, body);
  context.logged.versionId = stored.versionId;
  context.logged.objectSize = stored.size;
  if (stored.tags) context.logged.tags = stored.tags;
  context.respond(200, {
    etag: validatorHeaders(stored).etag, ...writtenVersion(bucket, stored.versionId), ...checksumHeaders(stored),
    ...encryptionHeaders(context, stored.encryption), ...expirationHeader(bucket, stored),
  });
  context.emit({ name: 'ObjectCreated:Put', versionId: stored.versionId, size: stored.size, etag: stored.etag });
}

export async function deleteObject(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  validateKey(key);
  const versionId = requestedVersion(context);
  const replica = versionId === undefined ? replicaIdentity(context) : undefined;
  await context.authorize({ action: versionId === undefined ? 's3:DeleteObject' : 's3:DeleteObjectVersion', bucket, key, versionId });
  if (replica) await context.authorize({ action: 's3:ReplicateDelete', bucket, key });
  const conditions = deleteConditions(context.headers);
  if (conditions.ifMatch !== undefined) await context.authorize({ action: 's3:GetObject', bucket, key });
  const result = await context.store.deleteObject({
    bucket: bucket.name, key, versionId, owner: writerId(context, bucket), conditions, bypassGovernance: await governanceBypass(context, bucket, key, versionId),
    ...optional('replica', replica), ...context.origin(bucket, 'ObjectRemoved'),
  });
  context.logged.versionId = result.versionId!;
  context.respond(204, {
    ...versionHeader(bucket, result.versionId), ...(result.deleteMarker ? { 'x-amz-delete-marker': 'true' } : {}),
  });
  if (result.changed) emitDeletion(context, key, versionId, result.versionId);
}

/** Whether the request may override governance retention. Asking for it without the permission is refused. */
export async function governanceBypass(context: RequestContext, bucket: BucketInfo, key: string, versionId: string | undefined): Promise<boolean> {
  // Without Object Lock there is nothing to override. Cleanup tools send the header to every bucket.
  if (!bucket.objectLock || context.option('x-amz-bypass-governance-retention')?.toLowerCase() !== 'true') return false;
  await context.authorize({ action: 's3:BypassGovernanceRetention', bucket, key, versionId });
  return true;
}

export function emitDeletion(context: RequestContext, key: string, requested: string | undefined, versionId: string | undefined): void {
  const marker = requested === undefined && versionId !== undefined;
  context.emit({ name: marker ? 'ObjectRemoved:DeleteMarkerCreated' : 'ObjectRemoved:Delete', key, ...optional('versionId', versionId) });
}
