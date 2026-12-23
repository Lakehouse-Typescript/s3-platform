import { S3Error } from './errors.js';
import { parseXml, type XmlNode } from './xml-input.js';

/** The elements that an element may contain, null if it holds text, or "any" for what is refused as a whole. */
type Content = { readonly [name: string]: Content } | null | 'any';

const texts = <T extends string>(...names: T[]) => Object.fromEntries(names.map((name) => [name, null])) as Record<T, null>;
const status = texts('Status');
const tag = { Tag: texts('Key', 'Value') };
const period = texts('Days', 'Years');
const grants = { Grant: { Grantee: texts('DisplayName', 'EmailAddress', 'ID', 'URI', 'Type'), Permission: null } };
const sizes = texts('ObjectSizeGreaterThan', 'ObjectSizeLessThan');
const notification = { ...texts('Id', 'Event'), Filter: { S3Key: { FilterRule: texts('Name', 'Value') } } };

/** The documents that S3 clients send, with everything that AWS knows in them, whether this server can do it or not. */
const documents = {
  AbacStatus: status,
  AccelerateConfiguration: status,
  AccessControlPolicy: { Owner: texts('DisplayName', 'ID'), AccessControlList: grants },
  BucketLoggingStatus: {
    LoggingEnabled: {
      ...texts('TargetBucket', 'TargetPrefix'), TargetGrants: grants,
      TargetObjectKeyFormat: { SimplePrefix: {}, PartitionedPrefix: texts('PartitionDateSource') },
    },
  },
  CompleteMultipartUpload: {
    Part: texts('PartNumber', 'ETag', 'ChecksumCRC32', 'ChecksumCRC32C', 'ChecksumCRC64NVME', 'ChecksumSHA1', 'ChecksumSHA256', 'ChecksumSHA512',
      'ChecksumMD5', 'ChecksumXXHASH64', 'ChecksumXXHASH3', 'ChecksumXXHASH128'),
  },
  CORSConfiguration: { CORSRule: texts('ID', 'AllowedHeader', 'AllowedMethod', 'AllowedOrigin', 'ExposeHeader', 'MaxAgeSeconds') },
  CreateBucketConfiguration: { LocationConstraint: null, Location: texts('Type', 'Name'), Bucket: texts('DataRedundancy', 'Type'), Tags: tag },
  Delete: { Object: texts('Key', 'VersionId', 'ETag', 'LastModifiedTime', 'Size'), Quiet: null },
  InventoryConfiguration: {
    ...texts('Id', 'IsEnabled', 'IncludedObjectVersions'), Filter: texts('Prefix'), OptionalFields: texts('Field'), Schedule: texts('Frequency'),
    Destination: { S3BucketDestination: { ...texts('AccountId', 'Bucket', 'Format', 'Prefix'), Encryption: { 'SSE-S3': {}, 'SSE-KMS': texts('KeyId') } } },
  },
  LegalHold: status,
  LifecycleConfiguration: {
    Rule: {
      ...texts('ID', 'Prefix', 'Status'), Filter: { Prefix: null, ...tag, ...sizes, And: { Prefix: null, ...tag, ...sizes } },
      Expiration: texts('Date', 'Days', 'ExpiredObjectDeleteMarker'), Transition: texts('Date', 'Days', 'StorageClass'),
      NoncurrentVersionTransition: texts('NoncurrentDays', 'StorageClass', 'NewerNoncurrentVersions'),
      NoncurrentVersionExpiration: texts('NoncurrentDays', 'NewerNoncurrentVersions'), AbortIncompleteMultipartUpload: texts('DaysAfterInitiation'),
    },
  },
  MetricsConfiguration: { Id: null, Filter: { ...texts('Prefix', 'AccessPointArn'), ...tag, And: { ...texts('Prefix', 'AccessPointArn'), ...tag } } },
  NotificationConfiguration: {
    TopicConfiguration: { ...notification, Topic: null }, QueueConfiguration: { ...notification, Queue: null },
    CloudFunctionConfiguration: { ...notification, ...texts('CloudFunction', 'InvocationRole') }, EventBridgeConfiguration: {},
  },
  ObjectLockConfiguration: { ObjectLockEnabled: null, Rule: { DefaultRetention: { Mode: null, ...period, DefaultEventHold: period } } },
  OwnershipControls: { Rule: texts('ObjectOwnership') },
  PublicAccessBlockConfiguration: texts('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'),
  ReplicationConfiguration: {
    Role: null,
    Rule: {
      ...texts('ID', 'Priority', 'Prefix', 'Status'), Filter: { Prefix: null, ...tag, And: { Prefix: null, ...tag } },
      SourceSelectionCriteria: { SseKmsEncryptedObjects: status, ReplicaModifications: status }, ExistingObjectReplication: status, DeleteMarkerReplication: status,
      Destination: {
        ...texts('Bucket', 'Account', 'StorageClass'), AccessControlTranslation: texts('Owner'), EncryptionConfiguration: texts('ReplicaKmsKeyID'),
        ReplicationTime: { Status: null, Time: texts('Minutes') }, Metrics: { Status: null, EventThreshold: texts('Minutes') },
      },
    },
  },
  RequestPaymentConfiguration: texts('Payer'),
  RestoreRequest: { ...texts('Days', 'Type', 'Tier', 'Description'), GlacierJobParameters: texts('Tier'), SelectParameters: 'any', OutputLocation: 'any' },
  SelectObjectContentRequest: {
    ...texts('Expression', 'ExpressionType'), RequestProgress: texts('Enabled'), ScanRange: texts('Start', 'End'),
    InputSerialization: {
      CompressionType: null, JSON: texts('Type'), Parquet: {},
      CSV: texts('AllowQuotedRecordDelimiter', 'Comments', 'FieldDelimiter', 'FileHeaderInfo', 'QuoteCharacter', 'QuoteEscapeCharacter', 'RecordDelimiter'),
    },
    OutputSerialization: { JSON: texts('RecordDelimiter'), CSV: texts('FieldDelimiter', 'QuoteCharacter', 'QuoteEscapeCharacter', 'QuoteFields', 'RecordDelimiter') },
  },
  Retention: { ...texts('Mode', 'RetainUntilDate', 'EventHold'), EventHoldDuration: period },
  ServerSideEncryptionConfiguration: {
    Rule: { ApplyServerSideEncryptionByDefault: texts('SSEAlgorithm', 'KMSMasterKeyID'), BucketKeyEnabled: null, BlockedEncryptionTypes: texts('EncryptionType') },
  },
  Tagging: { TagSet: tag },
  TagResourceRequest: { Tags: tag },
  VersioningConfiguration: texts('MfaDelete', 'Status'),
  WebsiteConfiguration: {
    ErrorDocument: texts('Key'), IndexDocument: texts('Suffix'), RedirectAllRequestsTo: texts('HostName', 'Protocol'),
    RoutingRules: {
      RoutingRule: {
        Condition: texts('HttpErrorCodeReturnedEquals', 'KeyPrefixEquals'),
        Redirect: texts('HostName', 'HttpRedirectCode', 'Protocol', 'ReplaceKeyPrefixWith', 'ReplaceKeyWith'),
      },
    },
  },
} satisfies Record<string, Content>;

/** The root element of a document that clients send. */
export type DocumentName = keyof typeof documents;

function fits(node: XmlNode, content: Content): boolean {
  if (content === 'any') return true;
  if (!content) return !node.children.length;
  return node.text.trim() === '' && node.children.every((child) => Object.hasOwn(content, child.name) && fits(child, content[child.name]!));
}

/**
 * Reads a document that a client sent. Anything unknown in it is refused. If a misspelled filter were ignored, for
 * example, its lifecycle rule would delete every object of the bucket.
 */
export function parseDocument(bytes: Uint8Array, name: DocumentName): XmlNode {
  const root = parseXml(bytes, name);
  if (fits(root, documents[name])) return root;
  throw new S3Error(name === 'AccessControlPolicy' ? 'MalformedACLError' : 'MalformedXML',
    'The XML you provided was not well-formed or did not validate against our published schema');
}
