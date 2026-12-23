import { bucketAcl, effectiveOwnership, parsedBucketPolicy } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { logDelivery } from '../iam/acl.js';
import { evaluatePolicies } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';
import { childElement, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

export interface LoggingConfiguration {
  readonly bucket: string;
  readonly prefix: string;
  /** Sorts log objects into directories by account, region, bucket and day. */
  readonly partitioned?: 'EventTime' | 'DeliveryTime';
  readonly simplePrefix?: boolean;
}

const loggingService: Principal = { type: 'service', arn: 'logging.s3.amazonaws.com', userId: 'logging.s3.amazonaws.com', policies: [] };

/** Whether a bucket lets the log service write logs about another bucket into it. */
export function acceptsLogs(target: BucketInfo, source: BucketInfo, sourceAccount: string | undefined, key: string): boolean {
  const policy = parsedBucketPolicy(target)?.policy;
  const decision = policy ? evaluatePolicies([policy], {
    principal: loggingService, action: 's3:PutObject', resource: `arn:aws:s3:::${target.name}/${key}`,
    condition: (name) => name === 'aws:sourcearn' ? ['arn:aws:s3:::' + source.name] : name === 'aws:sourceaccount' && sourceAccount !== undefined
      ? [sourceAccount] : name === 'aws:securetransport' || name === 'aws:principalisawsservice' ? ['true'] : undefined,
  }) : 'none';
  if (decision === 'deny') return false;
  if (decision === 'allow') return true;
  return effectiveOwnership(target) !== 'BucketOwnerEnforced' && bucketAcl(target)?.grants.some(({ grantee, permission }) =>
    grantee.type === 'Group' && grantee.uri === logDelivery && (permission === 'WRITE' || permission === 'FULL_CONTROL')) === true;
}

export async function parseLogging(root: XmlNode, context: RequestContext, source: BucketInfo): Promise<LoggingConfiguration | null> {
  const enabled = childElement(root, 'LoggingEnabled');
  if (!enabled) return null;
  const bucket = childText(enabled, 'TargetBucket', true);
  const prefix = childText(enabled, 'TargetPrefix') ?? '';
  const format = childElement(enabled, 'TargetObjectKeyFormat');
  const partition = format && childElement(format, 'PartitionedPrefix');
  const dateSource = partition && (childText(partition, 'PartitionDateSource') || 'DeliveryTime');
  if (childElement(enabled, 'TargetGrants')) throw new S3Error('AccessControlListNotSupported', 'Target grants are not supported. Use a bucket policy to share logs.');
  if (dateSource !== undefined && dateSource !== 'EventTime' && dateSource !== 'DeliveryTime' || format && !partition && !childElement(format, 'SimplePrefix')) {
    throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  }
  const invalid = (message: string): never => {
    throw new S3Error('InvalidTargetBucketForLogging', message, { details: { TargetBucket: bucket } });
  };
  const target = await context.store.getBucket(bucket).catch((error: unknown) => {
    if (error instanceof S3Error && error.code === 'NoSuchBucket') return invalid('The target bucket for logging does not exist');
    throw error;
  });
  if (target.owner !== source.owner) invalid('The owner for the bucket to be logged and the target bucket must be the same.');
  if (target.objectLock?.defaultRetention) invalid('The target bucket for logging cannot have a default retention period.');
  if (target.configuration.requestPayment === 'Requester') invalid('The target bucket for logging cannot have Requester Pays enabled.');
  if (!acceptsLogs(target, source, context.settings.accounts?.byCanonicalId(source.owner)?.id ?? context.settings.account.id, prefix + 'log')) {
    invalid('You must give the logging.s3.amazonaws.com service principal s3:PutObject permission to the target bucket');
  }
  return { bucket, prefix, ...(dateSource === undefined ? {} : { partitioned: dateSource }), ...(format && !partition ? { simplePrefix: true } : {}) };
}

export function loggingXml({ bucket, prefix, partitioned, simplePrefix }: LoggingConfiguration): string {
  const format = partitioned === undefined ? simplePrefix ? '<SimplePrefix/>' : '' : xmlWrap('PartitionedPrefix', xmlElement('PartitionDateSource', partitioned));
  return xmlWrap('LoggingEnabled', xmlElement('TargetBucket', bucket) + xmlElement('TargetPrefix', prefix) + (format ? xmlWrap('TargetObjectKeyFormat', format) : ''));
}
