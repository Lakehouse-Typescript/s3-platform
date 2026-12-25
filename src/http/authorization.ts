import type { RequestContext } from './context.js';
import { bucketTag, effectiveOwnership, parsedBucketPolicy, publicAccess, tagValue } from './bucket-access.js';
import { aclAllows, type Acl, type AclPermission } from '../iam/acl.js';
import type { S3Action } from '../iam/actions.js';
import { evaluatePolicies, type PolicyDecision, type PolicyRequest } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import { parseCopySource } from '../protocol/copy-source.js';
import { S3Error } from '../protocol/errors.js';
import type { BucketInfo } from '../storage/types.js';

export interface AccessRequest {
  readonly action: S3Action;
  /** Missing for ListBuckets, and for the bucket that is about to be created. */
  readonly bucket?: BucketInfo | undefined;
  /** Names the resource when there is no bucket yet. */
  readonly bucketName?: string;
  readonly key?: string | undefined;
  /** The version that the request names. */
  readonly versionId?: string | undefined;
  /** The object as it is now, for its access control list, owner and tags. */
  readonly object?: { readonly owner: string; readonly acl?: Acl; readonly tags?: Readonly<Record<string, string>> } | undefined;
  /** Condition keys that only this action has, such as s3:prefix. */
  readonly conditions?: Readonly<Record<string, string | readonly string[] | undefined>> | undefined;
  /** Bucket configuration calls the owner can always make, so nobody is locked out of their own bucket. */
  readonly ownerAlways?: boolean;
}

/** The permission of an access control list that covers an action. */
const aclPermissions: Partial<Record<S3Action, { readonly on: 'bucket' | 'object'; readonly permission: AclPermission }>> = {
  's3:ListBucket': { on: 'bucket', permission: 'READ' },
  's3:ListBucketVersions': { on: 'bucket', permission: 'READ' },
  's3:ListBucketMultipartUploads': { on: 'bucket', permission: 'READ' },
  's3:PutObject': { on: 'bucket', permission: 'WRITE' },
  's3:DeleteObject': { on: 'bucket', permission: 'WRITE' },
  's3:GetBucketAcl': { on: 'bucket', permission: 'READ_ACP' },
  's3:PutBucketAcl': { on: 'bucket', permission: 'WRITE_ACP' },
  's3:GetObject': { on: 'object', permission: 'READ' },
  's3:GetObjectVersion': { on: 'object', permission: 'READ' },
  's3:GetObjectAttributes': { on: 'object', permission: 'READ' },
  's3:GetObjectVersionAttributes': { on: 'object', permission: 'READ' },
  's3:GetObjectAcl': { on: 'object', permission: 'READ_ACP' },
  's3:GetObjectVersionAcl': { on: 'object', permission: 'READ_ACP' },
  's3:PutObjectAcl': { on: 'object', permission: 'WRITE_ACP' },
  's3:PutObjectVersionAcl': { on: 'object', permission: 'WRITE_ACP' },
};

const requestHeaderKeys = new Set([
  's3:x-amz-acl', 's3:x-amz-content-sha256', 's3:x-amz-grant-full-control', 's3:x-amz-grant-read',
  's3:x-amz-grant-read-acp', 's3:x-amz-grant-write', 's3:x-amz-grant-write-acp', 's3:x-amz-metadata-directive',
  's3:x-amz-object-ownership', 's3:x-amz-server-side-encryption', 's3:x-amz-server-side-encryption-aws-kms-key-id',
  's3:x-amz-server-side-encryption-customer-algorithm', 's3:x-amz-storage-class', 's3:x-amz-website-redirect-location',
  's3:if-match', 's3:if-none-match',
]);

/** The calls that need s3:PutObject, and whether an object is there once they are done. Uploading a part, for example, makes none yet. */
const creations: ReadonlyMap<string, boolean> = new Map([
  ['PutObject', true], ['CopyObject', true], ['PostObject', true], ['CompleteMultipartUpload', true],
  ['CreateMultipartUpload', false], ['UploadPart', false], ['UploadPartCopy', false],
]);

const principalTypes: Readonly<Record<Principal['type'], string>> = {
  anonymous: 'Anonymous', root: 'Account', user: 'User', session: 'AssumedRole', service: 'Service', federated: 'WebIdentityUser',
};

function identityCondition(principal: Principal, name: string): string | undefined {
  switch (name) {
    case 'aws:principalarn': return principal.type === 'anonymous' ? undefined : principal.roleArn ?? principal.arn;
    case 'aws:principalaccount': return principal.account?.id;
    case 'aws:principaltype': return principal.type === 'session' && !principal.roleArn ? 'FederatedUser' : principalTypes[principal.type];
    case 'aws:principalisawsservice': return String(principal.type === 'service');
    case 'aws:userid': return principal.userId;
    case 'aws:username': return principal.type === 'user' ? principal.name : undefined;
    case 'aws:sourceidentity': return principal.sourceIdentity;
    // Only temporary credentials have these two, and none of them is given out for a second factor.
    case 'aws:tokenissuetime': return principal.issuedAt === undefined ? undefined : new Date(principal.issuedAt).toISOString();
    case 'aws:multifactorauthpresent': return principal.issuedAt === undefined ? undefined : 'false';
    default: return undefined;
  }
}

/** A copy source can be written in several ways that mean the same. Policies name it with or without a slash at the front. */
function copySourceNames(value: string | undefined): readonly string[] | undefined {
  if (value === undefined) return;
  const { bucket, key } = parseCopySource(value);
  return [`${bucket}/${key}`, `/${bucket}/${key}`];
}

/** The value of the tag that a condition key such as aws:principaltag/unit names. */
const tagOf = (tags: Readonly<Record<string, string>> | undefined, key: string) => tagValue(tags, key.slice(key.indexOf('/') + 1));

/** Looks up condition keys on demand, because most requests meet no policy with conditions. */
export function conditionValues(
  context: RequestContext, request: Pick<AccessRequest, 'bucket' | 'conditions' | 'object' | 'versionId'> & { readonly action?: string },
): PolicyRequest['condition'] {
  const one = (value: string | undefined) => value === undefined ? undefined : [value];
  const { principal, signature } = context;
  return (key) => {
    const extra = tagValue(request.conditions, key);
    if (extra !== undefined) return typeof extra === 'string' ? [extra] : extra;
    if (key.startsWith('s3:existingobjecttag/')) return one(tagOf(request.object?.tags, key));
    if (key.startsWith('aws:principaltag/')) return one(tagOf(principal.tags, key));
    if (key.startsWith('aws:resourcetag/') || key.startsWith('s3:buckettag/')) return one(request.bucket && bucketTag(request.bucket, key));
    if (key === 's3:x-amz-copy-source') return copySourceNames(context.option('x-amz-copy-source'));
    if (requestHeaderKeys.has(key)) return one(context.option(key.slice(3)));
    switch (key) {
      case 'aws:currenttime': return [new Date().toISOString()];
      case 'aws:epochtime': return [String(Math.floor(Date.now() / 1000))];
      case 'aws:referer': return one(context.header('referer'));
      case 'aws:useragent': return one(context.header('user-agent'));
      case 'aws:sourceip': return [context.remoteAddress];
      case 'aws:securetransport': return [String(context.secure)];
      case 'aws:requestedregion': return [context.settings.region];
      case 'aws:resourceaccount': case 's3:resourceaccount':
        return one(request.bucket && context.accountOf(request.bucket.owner)?.id);
      case 's3:authtype': return one(signature?.type);
      case 's3:signatureversion': return one(signature?.version);
      case 's3:signatureage': return signature?.type === 'REST-QUERY-STRING' ? [String(Date.now() - signature.signedAt)] : undefined;
      case 's3:tlsversion': return one(context.client.tlsVersion?.replace(/^TLSv/u, ''));
      case 's3:versionid': return one(request.versionId);
      case 's3:objectcreationoperation': return request.action === 's3:PutObject' ? one(creations.get(context.operation)?.toString()) : undefined;
      // All requests come from the callers themselves.
      case 'aws:viaawsservice': return ['false'];
      default: return one(identityCondition(principal, key));
    }
  };
}

function resourceArn({ action, bucket, bucketName, key }: AccessRequest): string {
  if (action === 's3:ListAllMyBuckets') return 'arn:aws:s3:::*';
  const name = bucket?.name ?? bucketName!;
  return 'arn:aws:s3:::' + (key === undefined ? name : name + '/' + key);
}

/** What the caller's own policies say. A session gets only what its session policies allow as well, and so does a user or role with a permissions boundary. */
export function identityDecision(principal: Principal, request: PolicyRequest): 'allow' | 'deny' | 'none' {
  const identity = principal.type === 'root' ? 'allow' : evaluatePolicies(principal.policies, request);
  const session = principal.sessionPolicies ? evaluatePolicies(principal.sessionPolicies, request) : 'allow';
  const boundary = principal.boundary ? evaluatePolicies([principal.boundary], request) : 'allow';
  const all = [identity, session, boundary];
  return all.includes('deny') ? 'deny' : all.every((decision) => decision === 'allow') ? 'allow' : 'none';
}

/**
 * Whether the policy of a resource is enough for a caller of the same account. Session policies and the permissions boundary
 * of a role limit what it gives to the role or user behind a session. They do not limit what it gives to the session itself, to
 * a user or to everyone. A denial in them counts in any case, through identityDecision().
 */
export function resourceAllows(decision: PolicyDecision, principal: Principal, request: PolicyRequest): boolean {
  if (decision === 'allow') return true;
  if (decision !== 'limited') return false;
  const { sessionPolicies, boundary } = principal;
  return (!sessionPolicies || evaluatePolicies(sessionPolicies, request) === 'allow') && (!boundary || evaluatePolicies([boundary], request) === 'allow');
}

/** Whether the request may proceed, and whether only an access control list lets it. */
function decide(context: RequestContext, request: AccessRequest): boolean | 'acl' {
  const { principal } = context;
  const { bucket, object, action } = request;
  const canonicalId = principal.account?.canonicalId;
  const ownsBucket = bucket !== undefined && canonicalId === bucket.owner;
  if (request.ownerAlways && ownsBucket && principal.type === 'root' && !principal.sessionPolicies) return true;
  // The common case: the owner uses their own bucket, which has no policy.
  const bucketPolicy = bucket && parsedBucketPolicy(bucket);
  const condition = conditionValues(context, request);
  const policyRequest: PolicyRequest = { principal, action, resource: resourceArn(request), condition, budget: context.matchingBudget };
  const identity = identityDecision(principal, policyRequest);
  if (identity === 'deny') return false;
  const access = bucket ? publicAccess(bucket) : undefined;
  let resource = bucketPolicy ? evaluatePolicies([bucketPolicy.policy], policyRequest) : 'none';
  if (resource === 'deny') return false;
  if (bucketPolicy?.isPublic && access?.restrictPublicBuckets && !ownsBucket && principal.type !== 'service') resource = 'none';
  if (!bucket) return identity === 'allow';
  const aclsEnabled = effectiveOwnership(bucket) !== 'BucketOwnerEnforced';
  const covering = aclPermissions[action];
  const foreignOwner = aclsEnabled && object && covering?.on === 'object' && object.owner !== bucket.owner ? object.owner : undefined;
  // Policies of the bucket owner do not reach into objects that somebody else owns.
  if (foreignOwner !== undefined) resource = 'none';
  if (canonicalId !== undefined && canonicalId === (foreignOwner ?? bucket.owner)) {
    return identity === 'allow' || resourceAllows(resource, principal, policyRequest);
  }
  const acl = !aclsEnabled || !covering ? undefined : covering.on === 'object' ? object?.acl : bucket.configuration.acl as Acl | undefined;
  if (principal.type !== 'anonymous' && principal.type !== 'service' && identity !== 'allow') return false;
  // An allowance for the whole account counts as well, because its own policies let the caller do this.
  if (resource !== 'none') return true;
  return acl !== undefined && aclAllows(acl, { canonicalId }, covering!.permission, { ignorePublic: access?.ignorePublicAcls === true }) && 'acl';
}

export async function isAllowed(context: RequestContext, request: AccessRequest): Promise<boolean> {
  const decision = decide(context, request);
  if (!decision) return false;
  if (decision === 'acl') context.logged.aclRequired = true;
  const { authorize: extra } = context.settings;
  if (!extra) return true;
  const bucket = request.bucket?.name ?? request.bucketName;
  const prefix = request.conditions?.['s3:prefix'];
  return await extra({
    principal: context.principal, action: request.action,
    ...(context.signature ? { accessKeyId: context.signature.accessKeyId } : {}),
    ...(bucket === undefined ? {} : { bucket }), ...(request.key === undefined ? {} : { key: request.key }),
    ...(typeof prefix === 'string' ? { prefix } : {}),
  }) === true;
}

export async function authorize(context: RequestContext, request: AccessRequest): Promise<void> {
  if (await isAllowed(context, request)) return;
  const { principal } = context;
  const own = principal.type !== 'anonymous' && (!request.bucket || principal.account?.canonicalId === request.bucket.owner);
  throw new S3Error('AccessDenied', own && principal.type !== 'root'
    ? `User: ${principal.arn} is not authorized to perform: ${request.action} on resource: "${resourceArn(request)}"` : 'Access Denied');
}
