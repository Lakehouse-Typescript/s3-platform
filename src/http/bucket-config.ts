import { aclsNotSupported, aclXml, assertAclAccepted, parseAcl, requestedAcl } from './acls.js';
import { bucketAcl, effectiveOwnership, parsedBucketPolicy, publicAccess, usesTagsForAccess, type ObjectOwnership, type PublicAccessBlock } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { corsXml, maximumCorsBytes, parseCors, type CorsRule } from './cors.js';
import type { BucketEncryption } from './encryption.js';
import { lifecycleXml, parseLifecycle, type LifecycleConfiguration } from './lifecycle-rules.js';
import { loggingXml, parseLogging, type LoggingConfiguration } from './logging-config.js';
import { notificationXml, parseNotification } from './notification-config.js';
import { parseTagging, taggingXml } from './object-config.js';
import { refuseEventHold, retentionMode } from './object-options.js';
import { parseReplication, replicationXml } from './replication-config.js';
import { parseWebsite, websiteXml, type WebsiteConfiguration } from './website.js';
import { isPublicAcl, privateAcl } from '../iam/acl.js';
import type { BucketAction } from '../iam/actions.js';
import { isPublicPolicy, parsePolicy } from '../iam/policy.js';
import { managedKeyId } from '../crypto/key-provider.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { parseDocument, type DocumentName } from '../protocol/xml-documents.js';
import { childBoolean, childElement, childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import { replicaHeaders } from '../protocol/replica-headers.js';
import type { NotificationConfiguration } from '../storage/notifications.js';
import type { ReplicationConfiguration } from '../storage/replication.js';
import type { BucketInfo, ObjectLockSettings } from '../storage/types.js';

type Handler = (context: RequestContext) => Promise<void>;

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}

async function admit(context: RequestContext, action: BucketAction, ownerAlways = false): Promise<BucketInfo> {
  const bucket = await context.bucket();
  await context.authorize({ action, bucket, ownerAlways });
  return bucket;
}

interface Setting<T> {
  /** Name of the entry in the bucket's configuration. */
  readonly name: string;
  readonly root: DocumentName;
  readonly read: BucketAction;
  readonly write: BucketAction;
  readonly parse: (root: XmlNode, context: RequestContext, bucket: BucketInfo) => T | null | Promise<T | null>;
  readonly render: (value: T, bucket: BucketInfo) => string;
  /** What reading an unset value gives: an error, or an XML body. */
  readonly missing: () => S3Error | string;
  readonly putStatus?: number;
  /** The largest document that is accepted, if it is smaller than usual. */
  readonly maximumBytes?: number;
  /** Response headers that belong to the value. */
  readonly headers?: (value: T) => Record<string, string>;
  /** Fails if the setting cannot be changed as things are. */
  readonly assertChange?: (bucket: BucketInfo) => void;
}

/** Most bucket settings work alike: an XML document that is checked, stored and given back. */
function setting<T>(definition: Setting<T>): { get: Handler; put: Handler; remove: Handler } {
  const { name, root, read, write, parse, render, missing, putStatus = 200, maximumBytes, headers, assertChange } = definition;
  return {
    async get(context) {
      const bucket = await admit(context, read);
      const value = bucket.configuration[name] as T | undefined;
      const body = value === undefined ? missing() : render(value, bucket);
      if (body instanceof S3Error) throw body;
      context.respondXml(root, body, value === undefined ? {} : headers?.(value));
    },
    async put(context) {
      const bucket = await admit(context, write);
      assertChange?.(bucket);
      const value = await parse(await context.xml(root, maximumBytes === undefined ? {} : { maximumBytes }), context, bucket);
      await context.store.updateBucket(bucket.name, { configuration: { [name]: value } });
      context.respond(putStatus, value === null ? {} : headers?.(value));
    },
    async remove(context) {
      const bucket = await admit(context, write);
      assertChange?.(bucket);
      await context.store.updateBucket(bucket.name, { configuration: { [name]: null } });
      context.respond(204);
    },
  };
}

function missingError(code: ConstructorParameters<typeof S3Error>[0], message: string): () => S3Error {
  return () => new S3Error(code, message);
}

export const cors = setting<readonly CorsRule[]>({
  name: 'cors', root: 'CORSConfiguration', read: 's3:GetBucketCORS', write: 's3:PutBucketCORS', parse: parseCors, render: corsXml, maximumBytes: maximumCorsBytes,
  missing: missingError('NoSuchCORSConfiguration', 'The CORS configuration does not exist'),
});

export const tagging = setting<Readonly<Record<string, string>>>({
  name: 'tagging', root: 'Tagging', read: 's3:GetBucketTagging', write: 's3:PutBucketTagging', putStatus: 204,
  parse: (root) => parseTagging(root, 50), render: taggingXml, missing: missingError('NoSuchTagSet', 'The TagSet does not exist'),
  assertChange(bucket) {
    // Whoever may only do this must not gain access by it.
    if (usesTagsForAccess(bucket)) throw new S3Error('BadRequest', 'The bucket has ABAC enabled. Use TagResource and UntagResource to change its tags.');
  },
});

/** Whether policies may ask about the tags of the bucket. */
export const abac = setting<boolean>({
  name: 'abac', root: 'AbacStatus', read: 's3:GetBucketABAC', write: 's3:PutBucketABAC',
  parse(root) {
    const status = childText(root, 'Status');
    return status === 'Enabled' ? true : status === 'Disabled' ? null : malformed();
  },
  render: () => xmlElement('Status', 'Enabled'), missing: () => xmlElement('Status', 'Disabled'),
});

/** There is no network of edge locations here, so a bucket can only be without acceleration. */
export const accelerate = setting<'Suspended'>({
  name: 'accelerate', root: 'AccelerateConfiguration', read: 's3:GetAccelerateConfiguration', write: 's3:PutAccelerateConfiguration',
  parse(root) {
    const status = childText(root, 'Status');
    if (status === 'Enabled') throw new S3Error('NotImplemented', 'Transfer acceleration is not supported');
    return status === 'Suspended' ? status : malformed();
  },
  render: (status) => xmlElement('Status', status), missing: () => '',
});

export const encryption = setting<BucketEncryption>({
  name: 'encryption', root: 'ServerSideEncryptionConfiguration', read: 's3:GetEncryptionConfiguration', write: 's3:PutEncryptionConfiguration',
  parse(root, context) {
    const rules = childElements(root, 'Rule');
    if (rules.length !== 1) return malformed();
    const node = childElement(rules[0]!, 'ApplyServerSideEncryptionByDefault');
    const bucketKey = childBoolean(rules[0]!, 'BucketKeyEnabled');
    const blockedNode = childElement(rules[0]!, 'BlockedEncryptionTypes');
    const blocked = blockedNode && childElements(blockedNode, 'EncryptionType').map(({ text }) => text.trim()).filter((type) => type !== 'NONE');
    if (blocked?.some((type) => type !== 'SSE-C')) return malformed();
    const algorithm = node ? childText(node, 'SSEAlgorithm') : 'AES256';
    const keyId = node && childText(node, 'KMSMasterKeyID');
    if (algorithm !== 'AES256' && algorithm !== 'aws:kms' && algorithm !== 'aws:kms:dsse') return malformed();
    if (algorithm === 'AES256' && keyId !== undefined) {
      throw new S3Error('InvalidArgument', 'a KMSMasterKeyID is not applicable if the default sse algorithm is not aws:kms or aws:kms:dsse');
    }
    if (!context.settings.keyProvider) throw new S3Error('InvalidRequest', 'This server has no encryption keys configured, so it cannot encrypt objects.');
    return {
      algorithm, ...(keyId === undefined ? {} : { keyId }), ...(bucketKey === undefined ? {} : { bucketKey }), ...(blocked?.length ? { blocked } : {}),
    };
  },
  render: ({ algorithm, keyId, bucketKey, blocked }) => xmlWrap('Rule', xmlWrap('ApplyServerSideEncryptionByDefault', xmlElement('SSEAlgorithm', algorithm) +
    xmlOptional('KMSMasterKeyID', keyId)) + xmlElement('BucketKeyEnabled', bucketKey ?? false) +
    (blocked?.length ? xmlWrap('BlockedEncryptionTypes', blocked.map((type) => xmlElement('EncryptionType', type)).join('')) : '')),
  missing: missingError('ServerSideEncryptionConfigurationNotFoundError', 'The server side encryption configuration was not found'),
});

export const publicAccessBlock = setting<PublicAccessBlock>({
  name: 'publicAccessBlock', root: 'PublicAccessBlockConfiguration', read: 's3:GetBucketPublicAccessBlock', write: 's3:PutBucketPublicAccessBlock',
  parse: (root) => ({
    blockPublicAcls: childBoolean(root, 'BlockPublicAcls') ?? false, ignorePublicAcls: childBoolean(root, 'IgnorePublicAcls') ?? false,
    blockPublicPolicy: childBoolean(root, 'BlockPublicPolicy') ?? false, restrictPublicBuckets: childBoolean(root, 'RestrictPublicBuckets') ?? false,
  }),
  render: (value) => xmlElement('BlockPublicAcls', value.blockPublicAcls) + xmlElement('IgnorePublicAcls', value.ignorePublicAcls) +
    xmlElement('BlockPublicPolicy', value.blockPublicPolicy) + xmlElement('RestrictPublicBuckets', value.restrictPublicBuckets),
  missing: missingError('NoSuchPublicAccessBlockConfiguration', 'The public access block configuration was not found'),
});

export const ownershipControls = setting<ObjectOwnership>({
  name: 'ownershipControls', root: 'OwnershipControls', read: 's3:GetBucketOwnershipControls', write: 's3:PutBucketOwnershipControls',
  parse(root, _context, bucket) {
    const rules = childElements(root, 'Rule');
    const value = rules.length === 1 ? childText(rules[0]!, 'ObjectOwnership') : undefined;
    if (value !== 'BucketOwnerEnforced' && value !== 'BucketOwnerPreferred' && value !== 'ObjectWriter') return malformed();
    const acl = bucketAcl(bucket);
    const shared = acl?.grants.some(({ grantee }) => grantee.type === 'Group' || grantee.id !== bucket.owner);
    if (value === 'BucketOwnerEnforced' && shared) {
      throw new S3Error('InvalidBucketAclWithObjectOwnership', 'Bucket cannot have ACLs set with ObjectOwnership\'s BucketOwnerEnforced setting');
    }
    return value;
  },
  render: (value) => xmlWrap('Rule', xmlElement('ObjectOwnership', value)),
  missing: missingError('OwnershipControlsNotFoundError', 'The bucket ownership controls were not found'),
});

export const requestPayment = setting<'Requester' | 'BucketOwner'>({
  name: 'requestPayment', root: 'RequestPaymentConfiguration', read: 's3:GetBucketRequestPayment', write: 's3:PutBucketRequestPayment',
  parse(root) {
    const payer = childText(root, 'Payer');
    if (payer !== 'Requester' && payer !== 'BucketOwner') return malformed();
    return payer === 'Requester' ? payer : null;
  },
  render: (payer) => xmlElement('Payer', payer), missing: () => xmlElement('Payer', 'BucketOwner'),
});

export const lifecycle = {
  ...setting<LifecycleConfiguration>({
    name: 'lifecycle', root: 'LifecycleConfiguration', read: 's3:GetLifecycleConfiguration', write: 's3:PutLifecycleConfiguration',
    parse: (root, context) => parseLifecycle(root, context.option('x-amz-transition-default-minimum-object-size')), render: lifecycleXml,
    headers: ({ transitionMinimumSize }) => transitionMinimumSize === undefined ? {} : { 'x-amz-transition-default-minimum-object-size': transitionMinimumSize },
    missing: missingError('NoSuchLifecycleConfiguration', 'The lifecycle configuration does not exist'),
  }),
};

export const notification = setting<NotificationConfiguration>({
  name: 'notification', root: 'NotificationConfiguration', read: 's3:GetBucketNotification', write: 's3:PutBucketNotification',
  parse: parseNotification, render: notificationXml, missing: () => '',
});

export const logging = setting<LoggingConfiguration>({
  name: 'logging', root: 'BucketLoggingStatus', read: 's3:GetBucketLogging', write: 's3:PutBucketLogging',
  parse: parseLogging, render: loggingXml, missing: () => '',
});

export const replication = setting<ReplicationConfiguration>({
  name: 'replication', root: 'ReplicationConfiguration', read: 's3:GetReplicationConfiguration', write: 's3:PutReplicationConfiguration',
  parse: parseReplication, render: replicationXml,
  missing: missingError('ReplicationConfigurationNotFoundError', 'The replication configuration was not found'),
});

export const website = setting<WebsiteConfiguration>({
  name: 'website', root: 'WebsiteConfiguration', read: 's3:GetBucketWebsite', write: 's3:PutBucketWebsite', parse: parseWebsite, render: websiteXml,
  missing: missingError('NoSuchWebsiteConfiguration', 'The specified bucket does not have a website configuration'),
});

// Access control list

export async function getBucketAcl(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:GetBucketAcl');
  const enforced = effectiveOwnership(bucket) === 'BucketOwnerEnforced';
  context.respondXml('AccessControlPolicy', aclXml(context, enforced ? privateAcl(bucket.owner) : bucketAcl(bucket) ?? privateAcl(bucket.owner)));
}

export async function putBucketAcl(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:PutBucketAcl');
  const headerAcl = requestedAcl(context, bucket.owner);
  const document = await context.document();
  if (headerAcl && document.length) throw new S3Error('UnexpectedContent', 'This request does not support content');
  if (!headerAcl && !document.length) {
    throw new S3Error('MissingSecurityHeader', 'Your request was missing a required header', { details: { MissingHeaderName: 'x-amz-acl' } });
  }
  const acl = headerAcl?.acl ?? parseAcl(context, parseDocument(document, 'AccessControlPolicy'), bucket.owner);
  if (effectiveOwnership(bucket) === 'BucketOwnerEnforced') throw aclsNotSupported();
  assertAclAccepted(bucket, acl);
  await context.store.updateBucket(bucket.name, { configuration: { acl } });
  context.respond(200);
}

// Policy

const maximumPolicyBytes = 20_480;

/** Only the account of the owner can work with the policy of a bucket. Nobody else can be given the permission. */
async function admitToPolicy(context: RequestContext, action: BucketAction): Promise<BucketInfo> {
  const bucket = await admit(context, action, true);
  if (context.principal.account?.canonicalId !== bucket.owner) throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
  return bucket;
}

export async function getBucketPolicy(context: RequestContext): Promise<void> {
  const bucket = await admitToPolicy(context, 's3:GetBucketPolicy');
  const policy = bucket.configuration.policy as string | undefined;
  if (policy === undefined) throw new S3Error('NoSuchBucketPolicy', 'The bucket policy does not exist', { details: { BucketName: bucket.name } });
  context.respond(200, { 'content-type': 'application/json' }, policy);
}

export async function putBucketPolicy(context: RequestContext): Promise<void> {
  const bucket = await admitToPolicy(context, 's3:PutBucketPolicy');
  const document = await context.document();
  if (document.length > maximumPolicyBytes) {
    throw new S3Error('PolicyTooLarge', 'The policy is larger than the maximum allowed size of 20 KB', { details: { Size: document.length } });
  }
  const source = document.toString('utf8');
  const policy = parsePolicy(source, { kind: 'bucket', bucket: bucket.name });
  if (publicAccess(bucket)?.blockPublicPolicy && isPublicPolicy(policy)) {
    throw new S3Error('AccessDenied', 'Access Denied because public policies are blocked by the BlockPublicPolicy setting in S3 Block Public Access.');
  }
  await context.store.updateBucket(bucket.name, { configuration: { policy: source } });
  context.respond(204);
}

export async function deleteBucketPolicy(context: RequestContext): Promise<void> {
  const bucket = await admitToPolicy(context, 's3:DeleteBucketPolicy');
  await context.store.updateBucket(bucket.name, { configuration: { policy: null } });
  context.respond(204);
}

export async function getBucketPolicyStatus(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:GetBucketPolicyStatus');
  const access = publicAccess(bucket);
  const acl = effectiveOwnership(bucket) === 'BucketOwnerEnforced' ? undefined : bucketAcl(bucket);
  const open = parsedBucketPolicy(bucket)?.isPublic === true && !access?.restrictPublicBuckets || acl !== undefined && isPublicAcl(acl) && !access?.ignorePublicAcls;
  context.respondXml('PolicyStatus', xmlElement('IsPublic', open));
}

// Versioning and object lock

export async function getBucketVersioning(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:GetBucketVersioning');
  context.respondXml('VersioningConfiguration', xmlOptional('Status', bucket.versioning), { [replicaHeaders.accepted]: 'accepted' });
}

export async function putBucketVersioning(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:PutBucketVersioning');
  const root = await context.xml('VersioningConfiguration');
  const status = childText(root, 'Status');
  if (childText(root, 'MfaDelete')?.toLowerCase() === 'enabled') throw new S3Error('NotImplemented', 'MFA delete is not supported');
  if (status !== 'Enabled' && status !== 'Suspended') {
    throw new S3Error('IllegalVersioningConfigurationException', 'The Versioning element must be specified');
  }
  await context.store.updateBucket(bucket.name, { versioning: status });
  context.respond(200);
}

export async function getObjectLockConfiguration(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:GetBucketObjectLockConfiguration');
  if (!bucket.objectLock) throw new S3Error('ObjectLockConfigurationNotFoundError', 'Object Lock configuration does not exist for this bucket');
  const rule = bucket.objectLock.defaultRetention;
  context.respondXml('ObjectLockConfiguration', xmlElement('ObjectLockEnabled', 'Enabled') + (rule ? xmlWrap('Rule', xmlWrap('DefaultRetention',
    xmlElement('Mode', rule.mode) + xmlOptional('Days', rule.days) + xmlOptional('Years', rule.years))) : ''));
}

function parseObjectLock(root: XmlNode): ObjectLockSettings {
  if (childText(root, 'ObjectLockEnabled') !== 'Enabled') return malformed();
  const rule = childElement(root, 'Rule');
  if (!rule) return {};
  const retention = childElement(rule, 'DefaultRetention');
  if (retention) refuseEventHold(undefined, childElement(retention, 'DefaultEventHold'));
  const [mode, days, years] = retention ? [childText(retention, 'Mode'), childInteger(retention, 'Days'), childInteger(retention, 'Years')] : [];
  if (mode === undefined || (days === undefined) === (years === undefined)) return malformed();
  if ((days ?? years)! < 1) throw new S3Error('InvalidRetentionPeriod', 'Default retention period must be a positive integer value.');
  if ((days ?? 0) > 36_500 || (years ?? 0) > 100) throw new S3Error('InvalidRetentionPeriod', 'Default retention period too large.');
  return { defaultRetention: { mode: retentionMode(mode, true), ...(days === undefined ? { years: years! } : { days }) } };
}

export async function putObjectLockConfiguration(context: RequestContext): Promise<void> {
  const bucket = await admit(context, 's3:PutBucketObjectLockConfiguration');
  const objectLock = parseObjectLock(await context.xml('ObjectLockConfiguration'));
  await context.store.updateBucket(bucket.name, { objectLock });
  context.respond(200);
}

// Settings that this server does not have. Reading them gives the answer of a bucket without them.

export function emptyConfigurationList(action: BucketAction, root: string): Handler {
  return async (context) => {
    await admit(context, action);
    if (context.query('id') !== undefined) throw new S3Error('NoSuchConfiguration', 'The specified configuration does not exist.');
    context.respondXml(root, xmlElement('IsTruncated', false));
  };
}

export { managedKeyId };
