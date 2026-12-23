import { ownerXml } from './acls.js';
import type { RequestContext } from './context.js';
import { optional } from './object-options.js';
import { limitParameter } from './validation.js';
import { quoteEtag } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { listingEncode } from '../protocol/request.js';
import { xmlElement, xmlOptional, xmlText, xmlWrap } from '../protocol/xml.js';
import type { ListEntry, ObjectVersion } from '../storage/types.js';

interface ListingEncoding {
  encode(value: string): string;
  /** The EncodingType element, when the client asked for encoding. */
  readonly element: string;
}

export function listingValue(context: RequestContext): ListingEncoding {
  const type = context.query('encoding-type');
  if (type === undefined || type === '') return { encode: (value) => value, element: '' };
  if (type.toLowerCase() !== 'url') {
    throw new S3Error('InvalidArgument', 'Invalid Encoding Method specified in Request', { details: { ArgumentName: 'encoding-type', ArgumentValue: type } });
  }
  return { encode: listingEncode, element: xmlElement('EncodingType', 'url') };
}

export interface ListQuery {
  readonly prefix: string;
  readonly delimiter?: string;
  readonly limit: number;
  readonly encoding: ListingEncoding;
  readonly conditions: Readonly<Record<string, string | undefined>>;
}

export function listQuery(context: RequestContext, limitName: string): ListQuery {
  const prefix = context.query('prefix');
  const delimiter = context.query('delimiter');
  const limit = limitParameter(context.query(limitName), limitName);
  return {
    prefix: prefix ?? '', ...(delimiter ? { delimiter } : {}), limit, encoding: listingValue(context),
    conditions: { 's3:prefix': prefix, 's3:delimiter': delimiter, 's3:max-keys': context.query('max-keys') },
  };
}

export function prefixesXml(entries: readonly ListEntry<unknown>[], encode: (value: string) => string): string {
  let result = '';
  for (const { prefix } of entries) if (prefix !== undefined) result += `<CommonPrefixes><Prefix>${xmlText(encode(prefix))}</Prefix></CommonPrefixes>`;
  return result;
}

function checksumSummary(info: ObjectVersion): string {
  const names = Object.keys(info.checksums ?? {});
  return names.map((name) => `<ChecksumAlgorithm>${name.toUpperCase()}</ChecksumAlgorithm>`).join('') +
    (names.length && info.checksumType ? `<ChecksumType>${info.checksumType}</ChecksumType>` : '');
}

function restoreXml(context: RequestContext, info: ObjectVersion): string {
  if (!info.restore || !/RestoreStatus/iu.test(context.header('x-amz-optional-object-attributes') ?? '')) return '';
  return xmlWrap('RestoreStatus', xmlElement('IsRestoreInProgress', false) + xmlElement('RestoreExpiryDate', new Date(info.restore.expires).toISOString()));
}

/** Names of owners repeat for every entry, so their XML is built once per listing. */
function ownerCache(context: RequestContext): (id: string) => string {
  const known = new Map<string, string>();
  return (id) => {
    let value = known.get(id);
    if (value === undefined) known.set(id, value = ownerXml(context, id));
    return value;
  };
}

function objectXml(context: RequestContext, info: ObjectVersion, encode: (value: string) => string, owner: string): string {
  return `<Key>${xmlText(encode(info.key))}</Key><LastModified>${new Date(info.lastModified).toISOString()}</LastModified>` +
    `<ETag>${xmlText(quoteEtag(info.etag))}</ETag>${checksumSummary(info)}<Size>${info.size}</Size>${owner}` +
    `<StorageClass>${info.storageClass}</StorageClass>${restoreXml(context, info)}`;
}

const tokenPrefix = '1/';
const encodeToken = (key: string) => Buffer.from(tokenPrefix + key).toString('base64url');

function decodeToken(value: string): string {
  const decoded = Buffer.from(value, 'base64url').toString('utf8');
  if (!decoded.startsWith(tokenPrefix) || encodeToken(decoded.slice(tokenPrefix.length)) !== value.replace(/=+$/u, '')) {
    throw new S3Error('InvalidArgument', 'The continuation token provided is incorrect', { details: { ArgumentName: 'continuation-token' } });
  }
  return decoded.slice(tokenPrefix.length);
}

export async function listObjects(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const query = listQuery(context, 'max-keys');
  await context.authorize({ action: 's3:ListBucket', bucket, conditions: query.conditions });
  const type = context.query('list-type');
  if (type !== undefined && type !== '2') throw new S3Error('InvalidArgument', 'Invalid List Type specified in Request');
  const second = type === '2';
  const { prefix, delimiter, limit, encoding: { encode, element } } = query;
  const marker = context.query('marker');
  const startAfter = context.query('start-after');
  const token = context.query('continuation-token');
  if (token === '') throw new S3Error('InvalidArgument', 'The continuation token provided is incorrect', { details: { ArgumentName: 'continuation-token' } });
  const after = second ? token === undefined ? startAfter : decodeToken(token) : marker;
  const page = await context.store.listObjects({ bucket: bucket.name, prefix, ...optional('delimiter', delimiter), limit, ...optional('after', after) });
  const last = page.entries.at(-1);
  const lastName = last && (last.prefix ?? last.item.key);
  const owner = ownerCache(context);
  const withOwner = !second || context.query('fetch-owner')?.toLowerCase() === 'true';
  let contents = '';
  for (const { item } of page.entries) if (item) contents += `<Contents>${objectXml(context, item, encode, withOwner ? owner(item.owner) : '')}</Contents>`;
  const common = xmlElement('Name', bucket.name) + xmlElement('Prefix', encode(prefix)) + xmlElement('MaxKeys', limit) +
    xmlOptional('Delimiter', delimiter === undefined ? undefined : encode(delimiter)) + element + xmlElement('IsTruncated', page.truncated);
  const paging = second
    ? xmlElement('KeyCount', page.entries.length) + xmlOptional('ContinuationToken', token) + xmlOptional('StartAfter', startAfter === undefined ? undefined : encode(startAfter)) +
      (page.truncated && lastName !== undefined ? xmlElement('NextContinuationToken', encodeToken(lastName)) : '')
    // S3 sends a next marker only together with a delimiter. Without one, the last key serves as the marker.
    : xmlElement('Marker', encode(marker ?? '')) + (page.truncated && lastName !== undefined && delimiter !== undefined ? xmlElement('NextMarker', encode(lastName)) : '');
  context.respondXml('ListBucketResult', common + paging + contents + prefixesXml(page.entries, encode), { 'x-amz-bucket-region': context.settings.region });
}

export async function listObjectVersions(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const query = listQuery(context, 'max-keys');
  await context.authorize({ action: 's3:ListBucketVersions', bucket, conditions: query.conditions });
  const { prefix, delimiter, limit, encoding: { encode, element } } = query;
  const [keyMarker, versionIdMarker] = [context.query('key-marker'), context.query('version-id-marker')];
  if (versionIdMarker === '') throw new S3Error('InvalidArgument', 'A version-id marker cannot be empty.');
  if (versionIdMarker !== undefined && !keyMarker) throw new S3Error('InvalidArgument', 'A version-id marker cannot be specified without a key marker.');
  const page = await context.store.listVersions({
    bucket: bucket.name, prefix, ...optional('delimiter', delimiter), limit, ...optional('keyMarker', keyMarker), ...optional('versionIdMarker', versionIdMarker),
  });
  const last = page.entries.at(-1);
  const owner = ownerCache(context);
  let contents = '';
  for (const { item } of page.entries) {
    if (!item) continue;
    const version = xmlElement('VersionId', item.versionId) + xmlElement('IsLatest', item.isLatest);
    contents += item.deleteMarker
      ? `<DeleteMarker><Key>${xmlText(encode(item.key))}</Key>${version}<LastModified>${new Date(item.lastModified).toISOString()}</LastModified>${owner(item.owner)}</DeleteMarker>`
      : `<Version>${objectXml(context, item, encode, owner(item.owner))}${version}</Version>`;
  }
  context.respondXml('ListVersionsResult', xmlElement('Name', bucket.name) + xmlElement('Prefix', encode(prefix)) +
    xmlElement('KeyMarker', encode(keyMarker ?? '')) + xmlElement('VersionIdMarker', versionIdMarker ?? '') +
    (page.truncated && last ? xmlElement('NextKeyMarker', encode(last.prefix ?? last.item.key)) + xmlOptional('NextVersionIdMarker', last.item?.versionId) : '') +
    xmlElement('MaxKeys', limit) + xmlOptional('Delimiter', delimiter === undefined ? undefined : encode(delimiter)) + element +
    xmlElement('IsTruncated', page.truncated) + contents + prefixesXml(page.entries, encode));
}
