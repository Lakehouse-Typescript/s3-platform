import { aclsNotSupported, assertAclAccepted, displayName, requestedAcl } from './acls.js';
import type { ObjectOwnership, PublicAccessBlock } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { limitParameter, validateNewBucketName } from './validation.js';
import { parseTagging } from './object-config.js';
import { isPublicAcl, privateAcl } from '../iam/acl.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap, xmlOptional } from '../protocol/xml.js';
import { parseDocument } from '../protocol/xml-documents.js';
import { childElement, childElements, childText } from '../protocol/xml-input.js';
import { validateTags } from './validation.js';

const ownerships: ReadonlySet<string> = new Set<ObjectOwnership>(['BucketOwnerEnforced', 'BucketOwnerPreferred', 'ObjectWriter']);
export const blockedPublicAccess: PublicAccessBlock = {
  blockPublicAcls: true, ignorePublicAcls: true, blockPublicPolicy: true, restrictPublicBuckets: true,
};

export async function listBuckets(context: RequestContext): Promise<void> {
  const { principal } = context;
  if (principal.type === 'anonymous') throw new S3Error('AccessDenied', 'Access Denied');
  await context.authorize({ action: 's3:ListAllMyBuckets' });
  const paged = context.query('max-buckets');
  const limit = paged === undefined ? undefined : limitParameter(paged, 'max-buckets', 10_000);
  if (limit === 0) throw new S3Error('InvalidArgument', 'Argument max-buckets must be an integer between 1 and 10000');
  const [prefix, token, region] = [context.query('prefix'), context.query('continuation-token'), context.query('bucket-region')];
  const owner = principal.account!.canonicalId;
  const found = region !== undefined && region !== context.settings.region ? [] : await context.store.listBuckets({
    owner, ...(prefix === undefined ? {} : { prefix }), ...(token ? { after: Buffer.from(token, 'base64url').toString() } : {}),
    ...(limit === undefined ? {} : { limit: limit + 1 }),
  });
  const page = limit === undefined ? found : found.slice(0, limit);
  const name = displayName(context, owner);
  context.respondXml('ListAllMyBucketsResult', xmlWrap('Owner', xmlElement('ID', owner) + (name ? xmlElement('DisplayName', name) : '')) +
    xmlWrap('Buckets', page.map((bucket) => xmlWrap('Bucket', xmlElement('Name', bucket.name) +
      xmlElement('CreationDate', new Date(bucket.createdAt).toISOString()) + xmlElement('BucketRegion', context.settings.region))).join('')) +
    (found.length > page.length ? xmlElement('ContinuationToken', Buffer.from(page.at(-1)!.name).toString('base64url')) : '') + xmlOptional('Prefix', prefix));
}

export async function createBucket(context: RequestContext): Promise<void> {
  const name = context.bucketName!;
  const { principal, settings } = context;
  if (principal.type === 'anonymous') throw new S3Error('AccessDenied', 'Access Denied');
  validateNewBucketName(name);
  const document = await context.document();
  let location: string | undefined;
  let tags: Record<string, string> | undefined;
  if (document.length) {
    const root = parseDocument(document, 'CreateBucketConfiguration');
    location = childText(root, 'LocationConstraint') || undefined;
    if (childElement(root, 'Bucket') || childElement(root, 'Location')) throw new S3Error('NotImplemented', 'Directory buckets are not supported');
    const tagList = childElement(root, 'Tags');
    if (tagList) tags = validateTags(childElements(tagList, 'Tag').map((tag) => [childText(tag, 'Key', true), childText(tag, 'Value', true)] as const), 50);
  }
  const owner = principal.account!.canonicalId;
  const ownership = context.option('x-amz-object-ownership');
  if (ownership !== undefined && !ownerships.has(ownership)) {
    throw new S3Error('InvalidArgument', 'Invalid x-amz-object-ownership header: ' + ownership, { details: { ArgumentName: 'x-amz-object-ownership', ArgumentValue: ownership } });
  }
  const requestTags = tags && {
    ...Object.fromEntries(Object.entries(tags).map(([key, value]) => ['aws:requesttag/' + key, value])), 'aws:tagkeys': Object.keys(tags),
  };
  await context.authorize({ action: 's3:CreateBucket', bucketName: name, conditions: { 's3:locationconstraint': location, ...requestTags } });
  if (tags) await context.authorize({ action: 's3:TagResource', bucketName: name, conditions: requestTags });
  if (location !== undefined && location !== settings.region && !(location === 'EU' && settings.region === 'eu-west-1')) {
    throw new S3Error('IllegalLocationConstraintException', `The ${location} location constraint is incompatible for the region specific endpoint this request was sent to.`);
  }
  const requested = requestedAcl(context, owner);
  if (requested) await context.authorize({ action: 's3:PutBucketAcl', bucketName: name });
  if (ownership !== undefined) await context.authorize({ action: 's3:PutBucketOwnershipControls', bucketName: name });
  const secure = settings.bucketDefaults !== 'legacy';
  const effective = ownership ?? (secure ? 'BucketOwnerEnforced' : undefined);
  if (requested && requested.canned !== 'private' && effective === 'BucketOwnerEnforced') {
    throw new S3Error('InvalidBucketAclWithObjectOwnership', 'Bucket cannot have ACLs set with ObjectOwnership\'s BucketOwnerEnforced setting');
  }
  const access = secure ? blockedPublicAccess : undefined;
  if (requested && access?.blockPublicAcls && isPublicAcl(requested.acl)) assertPublicAllowed();
  const lock = context.option('x-amz-bucket-object-lock-enabled');
  if (lock !== undefined && !/^(?:true|false)$/iu.test(lock)) throw new S3Error('InvalidArgument', 'Invalid x-amz-bucket-object-lock-enabled header');
  const locked = lock?.toLowerCase() === 'true';
  if (locked) {
    await context.authorize({ action: 's3:PutBucketObjectLockConfiguration', bucketName: name });
    await context.authorize({ action: 's3:PutBucketVersioning', bucketName: name });
  }
  try {
    await context.store.createBucket({
      name, owner, ...(locked ? { versioning: 'Enabled' as const, objectLock: {} } : {}),
      configuration: {
        ...(effective === undefined ? {} : { ownershipControls: effective }), ...(access ? { publicAccessBlock: access } : {}),
        acl: requested?.acl ?? privateAcl(owner), ...(tags ? { tagging: tags } : {}),
      },
    });
  } catch (error) {
    // In us-east-1, creating your own bucket again succeeds and leaves it as it is.
    const repeated = error instanceof S3Error && error.code === 'BucketAlreadyOwnedByYou' && settings.region === 'us-east-1' && !requested && !locked;
    if (!repeated) throw error;
  }
  context.respond(200, { location: '/' + name });
}

function assertPublicAllowed(): never {
  throw new S3Error('InvalidBucketAclWithBlockPublicAccessError', 'Bucket cannot have public ACLs set with BlockPublicAccess enabled');
}

export async function headBucket(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  await context.authorize({ action: 's3:ListBucket', bucket });
  context.respond(200, { 'x-amz-bucket-region': context.settings.region, 'x-amz-access-point-alias': 'false' });
}

export async function deleteBucket(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  await context.authorize({ action: 's3:DeleteBucket', bucket });
  await context.store.deleteBucket(bucket.name);
  context.respond(204);
}

export async function getBucketLocation(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  await context.authorize({ action: 's3:GetBucketLocation', bucket });
  const { region } = context.settings;
  context.respondXml('LocationConstraint', region === 'us-east-1' ? '' : region);
}

export { aclsNotSupported, assertAclAccepted, ownerships, parseTagging };
