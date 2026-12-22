import { S3Error } from '../protocol/errors.js';
import { awsEncode, queryValue } from '../protocol/request.js';
import { childText, parseXml } from '../protocol/xml-input.js';
import { xmlElement } from '../protocol/xml.js';
import type { ObjectInfo } from '../storage/types.js';
import { emptyResponse, ownerXml, requirePermission, smallBody, xmlResponse, type RequestContext } from './context.js';
import { compareKeys, integerQuery } from './validation.js';

export async function listBuckets(context: RequestContext): Promise<void> {
  await requirePermission(context, 's3:ListAllMyBuckets');
  await smallBody(context, 0);
  const buckets = await context.store.listBuckets();
  const contents = buckets.map(({ name, createdAt }) => '<Bucket>' +
    xmlElement('Name', name) + xmlElement('CreationDate', new Date(createdAt).toISOString()) + '</Bucket>').join('');
  xmlResponse(context, 'ListAllMyBucketsResult', ownerXml(context) + '<Buckets>' + contents + '</Buckets>');
}

export async function createBucket(context: RequestContext, bucket: string): Promise<void> {
  await requirePermission(context, 's3:CreateBucket', bucket);
  const bytes = await smallBody(context, 64 * 1024);
  if (bytes.length) {
    const root = parseXml(bytes, 'CreateBucketConfiguration');
    const location = childText(root, 'LocationConstraint');
    if (location !== undefined && location !== context.region) {
      throw new S3Error('InvalidRequest', 'The bucket region does not match the server region');
    }
  }
  await context.store.createBucket(bucket);
  context.response.setHeader('location', '/' + bucket);
  emptyResponse(context);
}

export async function headBucket(context: RequestContext, bucket: string): Promise<void> {
  await requirePermission(context, 's3:ListBucket', bucket);
  await smallBody(context, 0);
  await context.store.headBucket(bucket);
  context.response.setHeader('x-amz-bucket-region', context.region);
  emptyResponse(context);
}

export async function deleteBucket(context: RequestContext, bucket: string): Promise<void> {
  await requirePermission(context, 's3:DeleteBucket', bucket);
  await smallBody(context, 0);
  await context.store.deleteBucket(bucket);
  emptyResponse(context, 204);
}

export async function bucketLocation(context: RequestContext, bucket: string): Promise<void> {
  await requirePermission(context, 's3:ListBucket', bucket);
  await smallBody(context, 0);
  await context.store.headBucket(bucket);
  xmlResponse(context, 'LocationConstraint', context.region === 'us-east-1' ? '' : context.region);
}

interface Cursor {
  readonly bucket: string;
  readonly prefix: string;
  readonly delimiter: string;
  readonly after: string;
}

function cursorToken(cursor: Cursor): string {
  return Buffer.from(JSON.stringify(cursor)).toString('base64url');
}

function parseCursor(token: string, bucket: string, prefix: string, delimiter: string): string {
  try {
    if (!/^[A-Za-z0-9_-]{1,4096}$/u.test(token)) throw new Error();
    const value: unknown = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
    if (!value || typeof value !== 'object') throw new Error();
    const cursor = value as Partial<Cursor>;
    if (cursor.bucket !== bucket || cursor.prefix !== prefix || cursor.delimiter !== delimiter ||
      typeof cursor.after !== 'string' || !cursor.after.startsWith(prefix)) throw new Error();
    return cursor.after;
  } catch {
    throw new S3Error('InvalidArgument', 'The continuation token is invalid');
  }
}

type ListEntry = { readonly kind: 'object'; readonly info: ObjectInfo } |
  { readonly kind: 'prefix'; readonly value: string };

export async function listObjects(context: RequestContext, bucket: string): Promise<void> {
  const target = context.target;
  const type = queryValue(target, 'list-type');
  if (type !== undefined && type !== '2') throw new S3Error('InvalidArgument', 'Invalid list type');
  const v2 = type === '2';
  const prefix = queryValue(target, 'prefix') ?? '';
  const delimiter = queryValue(target, 'delimiter') ?? '';
  const encoding = queryValue(target, 'encoding-type');
  if (encoding !== undefined && encoding !== 'url') throw new S3Error('InvalidArgument', 'Invalid encoding type');
  const fetchOwner = queryValue(target, 'fetch-owner');
  if (fetchOwner !== undefined && fetchOwner !== 'true' && fetchOwner !== 'false') {
    throw new S3Error('InvalidArgument', 'Invalid fetch-owner value');
  }
  const encode = (value: string) => encoding === 'url' ? awsEncode(value) : value;
  const limit = integerQuery(target, 'max-keys', 1000, 1000);
  const token = queryValue(target, 'continuation-token');
  const startAfter = queryValue(target, 'start-after');
  const marker = queryValue(target, 'marker') ?? '';
  if (!v2 && (token !== undefined || startAfter !== undefined)) {
    throw new S3Error('InvalidArgument', 'Continuation requires list type 2');
  }
  const after = token === undefined ? v2 ? startAfter ?? '' : marker : parseCursor(token, bucket, prefix, delimiter);
  await requirePermission(context, 's3:ListBucket', bucket, undefined, prefix);
  await smallBody(context, 0);
  await context.store.headBucket(bucket);
  const entries: ListEntry[] = [];
  let lastPrefix: string | undefined;
  let last = after;
  let truncated = false;
  if (limit > 0) {
    for await (const info of context.store.listObjects(bucket, prefix, after || undefined)) {
      if (!info.key.startsWith(prefix)) continue;
      const delimiterAt = delimiter ? info.key.indexOf(delimiter, prefix.length) : -1;
      const logical = delimiterAt < 0 ? info.key : info.key.slice(0, delimiterAt + delimiter.length);
      if (delimiterAt >= 0 && logical === lastPrefix) continue;
      lastPrefix = delimiterAt < 0 ? undefined : logical;
      if (after && compareKeys(logical, after) <= 0) continue;
      if (entries.length === limit) {
        truncated = true;
        break;
      }
      entries.push(delimiterAt < 0 ? { kind: 'object', info } : { kind: 'prefix', value: logical });
      last = logical;
    }
  }
  let contents = xmlElement('Name', bucket) + xmlElement('Prefix', encode(prefix)) +
    (delimiter ? xmlElement('Delimiter', encode(delimiter)) : '') + xmlElement('MaxKeys', limit) +
    (encoding ? xmlElement('EncodingType', encoding) : '');
  if (v2) {
    contents += xmlElement('KeyCount', entries.length);
    if (token !== undefined) contents += xmlElement('ContinuationToken', token);
    if (startAfter !== undefined) contents += xmlElement('StartAfter', encode(startAfter));
    if (truncated) contents += xmlElement('NextContinuationToken', cursorToken({ bucket, prefix, delimiter, after: last }));
  } else {
    contents += xmlElement('Marker', encode(marker));
    if (truncated) contents += xmlElement('NextMarker', encode(last));
  }
  contents += xmlElement('IsTruncated', truncated);
  for (const entry of entries) {
    if (entry.kind === 'prefix') {
      contents += '<CommonPrefixes>' + xmlElement('Prefix', encode(entry.value)) + '</CommonPrefixes>';
    } else {
      const info = entry.info;
      const algorithms = Object.keys(info.checksums ?? {}).map((algorithm) => xmlElement('ChecksumAlgorithm', algorithm.toUpperCase())).join('');
      contents += '<Contents>' + xmlElement('Key', encode(info.key)) +
        xmlElement('LastModified', new Date(info.lastModified).toISOString()) +
        xmlElement('ETag', '"' + info.etag + '"') + xmlElement('Size', info.size) +
        xmlElement('StorageClass', 'STANDARD') + algorithms +
        (info.checksumType ? xmlElement('ChecksumType', info.checksumType) : '') +
        (!v2 || fetchOwner === 'true' ? ownerXml(context) : '') + '</Contents>';
    }
  }
  xmlResponse(context, 'ListBucketResult', contents);
}
