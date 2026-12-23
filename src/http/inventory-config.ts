import type { RequestContext } from './context.js';
import { listedSetting } from './listed-settings.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childBoolean, childElement, childElements, childText, type XmlNode } from '../protocol/xml-input.js';

export type InventoryFormat = 'CSV' | 'Parquet';

/** A report about the objects of a bucket that is written every day or every week. */
export interface InventoryConfiguration {
  readonly enabled: boolean;
  readonly destination: {
    readonly bucket: string;
    readonly account?: string;
    readonly format: InventoryFormat;
    readonly prefix?: string;
    readonly encryption?: { readonly algorithm: 'AES256' } | { readonly algorithm: 'aws:kms'; readonly keyId: string };
  };
  readonly prefix?: string;
  readonly versions: 'All' | 'Current';
  readonly fields: readonly string[];
  readonly frequency: 'Daily' | 'Weekly';
}

/** The columns that a report can have beyond the key and what identifies a version. */
export const inventoryFields: ReadonlySet<string> = new Set([
  'Size', 'LastModifiedDate', 'StorageClass', 'ETag', 'IsMultipartUploaded', 'ReplicationStatus', 'EncryptionStatus', 'ObjectLockRetainUntilDate',
  'ObjectLockMode', 'ObjectLockLegalHoldStatus', 'IntelligentTieringAccessTier', 'BucketKeyStatus', 'ChecksumAlgorithm', 'ObjectAccessControlList',
  'ObjectOwner', 'LifecycleExpirationDate',
]);
const unsupportedFields = new Set(['ObjectLockEventHoldStatus', 'ObjectLockEventHoldDuration', 'IntelligentTieringReferenceDate']);

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}

function invalidDestination(message: string): never { throw new S3Error('InvalidS3DestinationBucket', message); }

const required = (node: XmlNode, name: string): XmlNode => childElement(node, name) ?? malformed();

function oneOf<const T extends string>(node: XmlNode, name: string, ...values: readonly T[]): T {
  const text = childText(node, name, true);
  return values.find((value) => value === text) ?? malformed();
}

function parseEncryption(node: XmlNode, context: RequestContext): NonNullable<InventoryConfiguration['destination']['encryption']> {
  const [managed, kms] = [childElement(node, 'SSE-S3'), childElement(node, 'SSE-KMS')];
  if ((managed === undefined) === (kms === undefined)) return malformed();
  if (!context.settings.keyProvider) throw new S3Error('InvalidRequest', 'This server has no encryption keys configured, so it cannot encrypt objects.');
  return kms ? { algorithm: 'aws:kms', keyId: childText(kms, 'KeyId', true) } : { algorithm: 'AES256' };
}

async function parseDestination(node: XmlNode, context: RequestContext): Promise<InventoryConfiguration['destination']> {
  const format = oneOf(node, 'Format', 'CSV', 'ORC', 'Parquet');
  if (format === 'ORC') throw new S3Error('NotImplemented', 'This server writes inventories as CSV or Parquet, but not as ORC');
  const bucket = /^arn:aws[a-z-]*:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$/u.exec(childText(node, 'Bucket', true))?.[1] ??
    invalidDestination('The destination must be the ARN of a bucket, such as arn:aws:s3:::reports');
  const target = await context.store.getBucket(bucket).catch((error: unknown) => {
    if (error instanceof S3Error && error.code === 'NoSuchBucket') return invalidDestination('The destination bucket does not exist');
    throw error;
  });
  const [account, prefix, encryption] = [childText(node, 'AccountId'), childText(node, 'Prefix'), childElement(node, 'Encryption')];
  if (account !== undefined && context.accountOf(target.owner)?.id !== account) invalidDestination('The destination bucket belongs to another account');
  if (Buffer.byteLength(prefix ?? '') > 512) throw new S3Error('InvalidArgument', 'The prefix of the destination is too long');
  return {
    bucket, format, ...(account === undefined ? {} : { account }), ...(prefix ? { prefix } : {}),
    ...(encryption ? { encryption: parseEncryption(encryption, context) } : {}),
  };
}

async function parse(root: XmlNode, context: RequestContext): Promise<InventoryConfiguration> {
  const filter = childElement(root, 'Filter');
  const prefix = filter && childText(filter, 'Prefix', true);
  const optional = childElement(root, 'OptionalFields');
  const fields = (optional ? childElements(optional, 'Field') : []).map(({ text }) => text.trim());
  for (const field of fields) {
    if (unsupportedFields.has(field)) throw new S3Error('NotImplemented', `The inventory field ${field} is not supported`);
    if (!inventoryFields.has(field)) malformed();
  }
  return {
    enabled: childBoolean(root, 'IsEnabled') ?? malformed(), destination: await parseDestination(required(required(root, 'Destination'), 'S3BucketDestination'), context),
    ...(prefix ? { prefix } : {}), versions: oneOf(root, 'IncludedObjectVersions', 'All', 'Current'), fields: [...new Set(fields)],
    frequency: oneOf(required(root, 'Schedule'), 'Frequency', 'Daily', 'Weekly'),
  };
}

function render({ enabled, destination: { bucket, account, format, prefix: folder, encryption }, prefix, versions, fields, frequency }: InventoryConfiguration): string {
  const key = !encryption ? '' : xmlWrap('Encryption', encryption.algorithm === 'AES256' ? '<SSE-S3/>' : xmlWrap('SSE-KMS', xmlElement('KeyId', encryption.keyId)));
  return xmlWrap('Destination', xmlWrap('S3BucketDestination', xmlOptional('AccountId', account) + xmlElement('Bucket', 'arn:aws:s3:::' + bucket) +
    xmlElement('Format', format) + xmlOptional('Prefix', folder) + key)) + xmlElement('IsEnabled', enabled) +
    (prefix === undefined ? '' : xmlWrap('Filter', xmlElement('Prefix', prefix))) + xmlElement('IncludedObjectVersions', versions) +
    (fields.length ? xmlWrap('OptionalFields', fields.map((field) => xmlElement('Field', field)).join('')) : '') + xmlWrap('Schedule', xmlElement('Frequency', frequency));
}

export const inventorySetting = 'inventory';
export const inventory = listedSetting<InventoryConfiguration>({
  name: inventorySetting, root: 'InventoryConfiguration', listRoot: 'ListInventoryConfigurationsResult',
  read: 's3:GetInventoryConfiguration', write: 's3:PutInventoryConfiguration', parse, render,
});
