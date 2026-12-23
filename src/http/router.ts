import {
  abac, accelerate, cors, deleteBucketPolicy, emptyConfigurationList, encryption, getBucketAcl, getBucketPolicy, getBucketPolicyStatus,
  getBucketVersioning, getObjectLockConfiguration, lifecycle, logging, notification, ownershipControls, publicAccessBlock,
  putBucketAcl, putBucketPolicy, putBucketVersioning, putObjectLockConfiguration, replication, requestPayment, tagging, website,
} from './bucket-config.js';
import { createBucket, deleteBucket, getBucketLocation, headBucket, listBuckets } from './buckets.js';
import type { RequestContext } from './context.js';
import { copyObject } from './copy.js';
import { deleteObjects } from './delete-objects.js';
import { inventory } from './inventory-config.js';
import { listObjects, listObjectVersions } from './listings.js';
import { metrics } from './metrics-config.js';
import {
  abortMultipartUpload, completeMultipartUpload, createMultipartUpload, listMultipartUploads, listParts, uploadPart,
} from './multipart.js';
import {
  deleteObjectTagging, getObjectAcl, getObjectAttributes, getObjectLegalHold, getObjectRetention, getObjectTagging, putObjectAcl,
  putObjectLegalHold, putObjectRetention, putObjectTagging, restoreObject,
} from './object-config.js';
import { deleteObject, putObject, readObject } from './objects.js';
import { selectObjectContent } from './select.js';
import { S3Error } from '../protocol/errors.js';

type Handler = (context: RequestContext) => Promise<void>;
export interface Route {
  readonly operation: string;
  readonly handle: Handler;
  /** The call that it is instead when the query has an ID. */
  readonly withId?: Route;
}
type Methods = Readonly<Partial<Record<string, Route>>>;

const route = (operation: string, handle: Handler): Route => ({ operation, handle });
/** The usual three calls of a bucket setting. */
const settingRoutes = (name: string, { get, put, remove }: { get: Handler; put: Handler; remove: Handler }, removable = true): Methods => ({
  GET: route('Get' + name, get), PUT: route('Put' + name, put), ...(removable ? { DELETE: route('Delete' + name, remove) } : {}),
});
/** The calls of a setting that a bucket can have many times. */
const listedRoutes = (name: string, { list, get, put, remove }: { list: Handler; get: Handler; put: Handler; remove: Handler }): Methods => ({
  GET: { ...route(`List${name}s`, list), withId: route('Get' + name, get) }, PUT: route('Put' + name, put), DELETE: route('Delete' + name, remove),
});
const notImplemented = () => new S3Error('NotImplemented', 'A header or query you provided implies functionality that is not implemented.');
const unsupported = (name: string): Route => route(name, () => Promise.reject(notImplemented()));

/** Calls that a query parameter selects, by its name and the method. */
const bucketSubresources: Readonly<Record<string, Methods>> = {
  abac: settingRoutes('BucketAbac', abac, false),
  accelerate: settingRoutes('BucketAccelerateConfiguration', accelerate, false),
  acl: { GET: route('GetBucketAcl', getBucketAcl), PUT: route('PutBucketAcl', putBucketAcl) },
  analytics: {
    GET: route('ListBucketAnalyticsConfigurations', emptyConfigurationList('s3:GetAnalyticsConfiguration', 'ListBucketAnalyticsConfigurationResult')),
    PUT: unsupported('PutBucketAnalyticsConfiguration'), DELETE: unsupported('DeleteBucketAnalyticsConfiguration'),
  },
  cors: settingRoutes('BucketCors', cors),
  delete: { POST: route('DeleteObjects', deleteObjects) },
  encryption: settingRoutes('BucketEncryption', encryption),
  'intelligent-tiering': {
    GET: route('ListBucketIntelligentTieringConfigurations', emptyConfigurationList('s3:GetIntelligentTieringConfiguration', 'ListBucketIntelligentTieringConfigurationsResult')),
    PUT: unsupported('PutBucketIntelligentTieringConfiguration'), DELETE: unsupported('DeleteBucketIntelligentTieringConfiguration'),
  },
  inventory: listedRoutes('BucketInventoryConfiguration', inventory),
  lifecycle: settingRoutes('BucketLifecycleConfiguration', lifecycle),
  location: { GET: route('GetBucketLocation', getBucketLocation) },
  logging: settingRoutes('BucketLogging', logging, false),
  metadataAnnotationTable: { PUT: unsupported('UpdateBucketMetadataAnnotationTableConfiguration') },
  metadataConfiguration: {
    GET: unsupported('GetBucketMetadataConfiguration'), POST: unsupported('CreateBucketMetadataConfiguration'),
    DELETE: unsupported('DeleteBucketMetadataConfiguration'),
  },
  metadataInventoryTable: { PUT: unsupported('UpdateBucketMetadataInventoryTableConfiguration') },
  metadataJournalTable: { PUT: unsupported('UpdateBucketMetadataJournalTableConfiguration') },
  metadataTable: {
    GET: unsupported('GetBucketMetadataTableConfiguration'), POST: unsupported('CreateBucketMetadataTableConfiguration'),
    DELETE: unsupported('DeleteBucketMetadataTableConfiguration'),
  },
  metrics: listedRoutes('BucketMetricsConfiguration', metrics),
  notification: settingRoutes('BucketNotificationConfiguration', notification, false),
  'object-lock': { GET: route('GetObjectLockConfiguration', getObjectLockConfiguration), PUT: route('PutObjectLockConfiguration', putObjectLockConfiguration) },
  ownershipControls: settingRoutes('BucketOwnershipControls', ownershipControls),
  policy: { GET: route('GetBucketPolicy', getBucketPolicy), PUT: route('PutBucketPolicy', putBucketPolicy), DELETE: route('DeleteBucketPolicy', deleteBucketPolicy) },
  policyStatus: { GET: route('GetBucketPolicyStatus', getBucketPolicyStatus) },
  publicAccessBlock: settingRoutes('PublicAccessBlock', publicAccessBlock),
  replication: settingRoutes('BucketReplication', replication),
  requestPayment: settingRoutes('BucketRequestPayment', requestPayment, false),
  session: { GET: unsupported('CreateSession') },
  tagging: settingRoutes('BucketTagging', tagging),
  uploads: { GET: route('ListMultipartUploads', listMultipartUploads) },
  versioning: { GET: route('GetBucketVersioning', getBucketVersioning), PUT: route('PutBucketVersioning', putBucketVersioning) },
  versions: { GET: route('ListObjectVersions', listObjectVersions) },
  website: settingRoutes('BucketWebsite', website),
};

const objectSubresources: Readonly<Record<string, Methods>> = {
  acl: { GET: route('GetObjectAcl', getObjectAcl), PUT: route('PutObjectAcl', putObjectAcl) },
  annotation: { GET: unsupported('GetObjectAnnotation'), PUT: unsupported('PutObjectAnnotation'), DELETE: unsupported('DeleteObjectAnnotation') },
  attributes: { GET: route('GetObjectAttributes', getObjectAttributes) },
  encryption: { PUT: unsupported('UpdateObjectEncryption') },
  'legal-hold': { GET: route('GetObjectLegalHold', getObjectLegalHold), PUT: route('PutObjectLegalHold', putObjectLegalHold) },
  renameObject: { PUT: unsupported('RenameObject') },
  restore: { POST: route('RestoreObject', restoreObject) },
  retention: { GET: route('GetObjectRetention', getObjectRetention), PUT: route('PutObjectRetention', putObjectRetention) },
  select: { POST: route('SelectObjectContent', selectObjectContent) },
  tagging: {
    GET: route('GetObjectTagging', getObjectTagging), PUT: route('PutObjectTagging', putObjectTagging), DELETE: route('DeleteObjectTagging', deleteObjectTagging),
  },
  torrent: { GET: unsupported('GetObjectTorrent') },
  uploadId: {
    GET: route('ListParts', listParts), PUT: route('UploadPart', uploadPart), POST: route('CompleteMultipartUpload', completeMultipartUpload),
    DELETE: route('AbortMultipartUpload', abortMultipartUpload),
  },
  uploads: { POST: route('CreateMultipartUpload', createMultipartUpload) },
};

/** Calls of a bucket that arrive as a POST. Any other POST uploads an object with an HTML form. */
export const isBucketCall = (name: string): boolean => Object.hasOwn(bucketSubresources, name) && 'POST' in bucketSubresources[name]!;
/** Parameters of the plain calls, which may be empty by mistake. */
const plainParameters = /^(?:x-.*|versionid|partnumber)$/iu;

const serviceMethods: Methods = { GET: route('ListBuckets', listBuckets) };
const bucketMethods: Methods = {
  GET: route('ListObjects', listObjects), HEAD: route('HeadBucket', headBucket), PUT: route('CreateBucket', createBucket), DELETE: route('DeleteBucket', deleteBucket),
};
const objectMethods: Methods = {
  GET: route('GetObject', readObject), HEAD: route('HeadObject', readObject), PUT: route('PutObject', putObject), DELETE: route('DeleteObject', deleteObject),
};
const copy = route('CopyObject', copyObject);
const copyPart = route('UploadPartCopy', uploadPart);
const listV2 = route('ListObjectsV2', listObjects);

/**
 * Finds the call that a request makes. Unknown query parameters are ignored, as in S3. The exception is a bare name such as
 * ?rename in a request that changes something: it selects a call that this server does not know, and must not end up as the
 * plain call, which would overwrite or delete the object.
 */
export function findRoute(context: RequestContext): Route {
  const { method, bucketName, key, target } = context;
  const [subresources, methods, type] = bucketName === undefined ? [{}, serviceMethods, 'SERVICE']
    : key === undefined ? [bucketSubresources, bucketMethods, 'BUCKET'] : [objectSubresources, objectMethods, 'OBJECT'];
  let selected: Methods = methods;
  for (const { name } of target.query) {
    if (!Object.hasOwn(subresources, name)) continue;
    selected = (subresources as Readonly<Record<string, Methods>>)[name]!;
    break;
  }
  if (selected === methods && method !== 'GET' && method !== 'HEAD' &&
    target.query.some(({ name, value }) => name !== '' && value === '' && !plainParameters.test(name))) throw notImplemented();
  const found = Object.hasOwn(selected, method) ? selected[method] : undefined;
  if (!found) {
    const allow = Object.keys(selected).join(', ');
    throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.', {
      details: { Method: method, ResourceType: type }, headers: { allow },
    });
  }
  if (method === 'PUT' && context.option('x-amz-copy-source') !== undefined) {
    if (found.operation === 'PutObject') return copy;
    if (found.operation === 'UploadPart') return copyPart;
  }
  if (found.operation === 'PutObject' && context.query('partNumber') !== undefined) {
    throw new S3Error('InvalidArgument', 'This operation does not accept partNumber without upload-id');
  }
  if (found.withId && context.query('id') !== undefined) return found.withId;
  return found.operation === 'ListObjects' && context.query('list-type') === '2' ? listV2 : found;
}
