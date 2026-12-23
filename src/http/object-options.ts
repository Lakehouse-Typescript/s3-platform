import type { NewObjectAccess } from './acls.js';
import type { RequestContext } from './context.js';
import { parseTagHeader } from './validation.js';
import type { Acl } from '../iam/acl.js';
import type { ObjectAction } from '../iam/actions.js';
import { checksumAlgorithm, checksumAlgorithms, type ChecksumAlgorithm, type Checksums, type ChecksumType } from '../protocol/checksums.js';
import { declaredChecksums } from '../protocol/body.js';
import { quoteEtag } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { metadataPrefix } from '../protocol/object-headers.js';
import type { BucketInfo, ObjectMetadata, ObjectVersion, Retention, RetentionMode } from '../storage/types.js';

export const maximumMetadataBytes = 2048;

export const storageClasses: ReadonlySet<string> = new Set([
  'STANDARD', 'REDUCED_REDUNDANCY', 'STANDARD_IA', 'ONEZONE_IA', 'INTELLIGENT_TIERING', 'GLACIER', 'DEEP_ARCHIVE', 'GLACIER_IR',
]);

/** Objects in these classes have to be restored before they can be read. */
export const archiveClasses: ReadonlySet<string> = new Set(['GLACIER', 'DEEP_ARCHIVE']);

export function requestedStorageClass(context: RequestContext): string | undefined {
  const value = context.option('x-amz-storage-class');
  if (value !== undefined && !storageClasses.has(value)) {
    throw new S3Error('InvalidStorageClass', 'The storage class you specified is not valid', { details: { StorageClassRequested: value } });
  }
  return value;
}

export function assertMetadataSize(metadata: Readonly<Record<string, string>>): void {
  let size = 0;
  for (const [name, value] of Object.entries(metadata)) size += Buffer.byteLength(name) + Buffer.byteLength(value, 'latin1');
  if (size > maximumMetadataBytes) {
    throw new S3Error('MetadataTooLarge', 'Your metadata headers exceed the maximum allowed metadata size', {
      details: { Size: size, MaxSizeAllowed: maximumMetadataBytes },
    });
  }
}

/** Metadata from request headers, and from the query of a presigned URL. */
export function requestedMetadata(context: RequestContext): ObjectMetadata {
  const user: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const name of context.headers.names()) {
    if (name.startsWith(metadataPrefix) && name.length > metadataPrefix.length) {
      user[name.slice(metadataPrefix.length)] = context.headers.all(name)!.join(',');
    }
  }
  if (context.signature?.type === 'REST-QUERY-STRING') {
    for (const { name, value } of context.target.query) {
      const lower = name.toLowerCase();
      if (!lower.startsWith(metadataPrefix) || lower.length === metadataPrefix.length) continue;
      if (!/^[a-z0-9!#$%&'*+.^_`|~-]+$/u.test(lower) || /[\r\n\0]/u.test(value)) throw new S3Error('InvalidArgument', 'Invalid object metadata');
      user[lower.slice(metadataPrefix.length)] ??= Buffer.from(value, 'utf8').toString('latin1');
    }
  }
  assertMetadataSize(user);
  const encodings = context.headers.all('content-encoding')?.join(',');
  // The transfer encoding of AWS uploads is not part of the object. Everything else stays as it was sent.
  const encoding = encodings === undefined || !/aws-chunked/iu.test(encodings) ? encodings
    : encodings.split(',').map((value) => value.trim()).filter((value) => value !== '' && value.toLowerCase() !== 'aws-chunked').join(',');
  const redirect = context.option('x-amz-website-redirect-location');
  if (redirect !== undefined && !/^(?:\/|https?:\/\/)/u.test(redirect)) {
    throw new S3Error('InvalidArgument', 'The website redirect location must be non-empty and must start with \'/\', \'http://\' or \'https://\'.');
  }
  const values: Omit<ObjectMetadata, 'userMetadata'> = {
    ...optional('contentType', context.header('content-type')), ...optional('contentEncoding', encoding || undefined),
    ...optional('contentDisposition', context.header('content-disposition')), ...optional('contentLanguage', context.header('content-language')),
    ...optional('cacheControl', context.headers.all('cache-control')?.join(', ')), ...optional('expires', context.header('expires')),
    ...optional('websiteRedirectLocation', redirect),
  };
  return { ...values, userMetadata: { ...user } };
}

export function optional<K extends string, V>(name: K, value: V | undefined): { readonly [P in K]?: V } {
  return (value === undefined ? {} : { [name]: value }) as { readonly [P in K]?: V };
}

export function parseRetainUntil(value: string): number {
  const time = /^\d{4}-\d{2}-\d{2}T/u.test(value) ? Date.parse(value) : NaN;
  if (!Number.isFinite(time)) {
    throw new S3Error('InvalidArgument', 'The retain until date must be provided in ISO 8601 format', {
      details: { ArgumentName: 'x-amz-object-lock-retain-until-date', ArgumentValue: value },
    });
  }
  if (time <= Date.now()) throw new S3Error('InvalidArgument', 'The retain until date must be in the future!');
  return time;
}

export function retentionMode(value: string, malformed = false): RetentionMode {
  if (value === 'GOVERNANCE' || value === 'COMPLIANCE') return value;
  throw new S3Error(malformed ? 'MalformedXML' : 'InvalidArgument', malformed
    ? 'The XML you provided was not well-formed or did not validate against our published schema' : 'Unknown wormMode directive.');
}

/** Refuses event holds. Without an error, the client would take the object for protected. */
export function refuseEventHold(status: string | undefined, ...durations: unknown[]): void {
  if (status !== undefined && status !== 'OFF' || durations.some((item) => item !== undefined)) throw new S3Error('NotImplemented', 'Event holds are not supported');
}

export interface RequestedLock { readonly retention?: Retention; readonly legalHold?: boolean }

export function requestedLock(context: RequestContext, bucket: BucketInfo): RequestedLock {
  const eventHold = 'x-amz-object-lock-event-hold';
  refuseEventHold(context.option(eventHold), context.option(eventHold + '-duration-days'), context.option(eventHold + '-duration-years'));
  const mode = context.option('x-amz-object-lock-mode');
  const until = context.option('x-amz-object-lock-retain-until-date');
  const hold = context.option('x-amz-object-lock-legal-hold');
  if (mode === undefined && until === undefined && hold === undefined) return {};
  if (!bucket.objectLock) throw new S3Error('InvalidRequest', 'Bucket is missing Object Lock Configuration');
  if ((mode === undefined) !== (until === undefined)) {
    throw new S3Error('InvalidArgument', 'x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied');
  }
  if (hold !== undefined && hold !== 'ON' && hold !== 'OFF') throw new S3Error('InvalidArgument', 'Legal Hold must be either of \'ON\' or \'OFF\'');
  return {
    ...(mode === undefined ? {} : { retention: { mode: retentionMode(mode), until: parseRetainUntil(until!) } }),
    ...(hold === undefined ? {} : { legalHold: hold === 'ON' }),
  };
}

/** The lock of a new object, taking the default of its bucket into account. */
export function effectiveLock(bucket: BucketInfo, requested: RequestedLock): RequestedLock {
  const rule = bucket.objectLock?.defaultRetention;
  if (!rule || requested.retention) return requested;
  const until = new Date();
  if (rule.years !== undefined) until.setUTCFullYear(until.getUTCFullYear() + rule.years);
  else until.setUTCDate(until.getUTCDate() + rule.days!);
  return { ...requested, retention: { mode: rule.mode, until: until.getTime() } };
}

export function requestedTags(context: RequestContext): Record<string, string> | undefined {
  const value = context.option('x-amz-tagging');
  return value === undefined ? undefined : parseTagHeader(value);
}

/** Condition keys describing the tags and lock that a request wants to set. */
export function writeConditionKeys(tags: Readonly<Record<string, string>> | undefined, lock: RequestedLock = {}): Record<string, string | string[] | undefined> {
  const { retention, legalHold } = lock;
  return {
    ...Object.fromEntries(Object.entries(tags ?? {}).map(([name, value]) => ['s3:requestobjecttag/' + name, value])),
    ...(tags ? { 's3:requestobjecttagkeys': Object.keys(tags) } : {}),
    ...(retention ? {
      's3:object-lock-mode': retention.mode, 's3:object-lock-retain-until-date': new Date(retention.until).toISOString(),
      's3:object-lock-remaining-retention-days': String(Math.ceil((retention.until - Date.now()) / 86_400_000)),
    } : {}),
    ...(legalHold === undefined ? {} : { 's3:object-lock-legal-hold': legalHold ? 'ON' : 'OFF' }),
  };
}

/** Checks the permission to say who else may use a new object, if the request does that. */
export async function authorizeAccess(
  context: RequestContext, bucket: BucketInfo, key: string, access: NewObjectAccess | undefined, conditions = writeConditionKeys(undefined),
): Promise<void> {
  if (!access?.explicit) return;
  const { account } = context.principal;
  // The writer counts as the owner here, even if the object then goes to the owner of the bucket. So only their own policies decide.
  if (account) return context.authorize({ action: 's3:PutObjectAcl', bucket, key, conditions, object: { owner: account.canonicalId } });
  // Without an account there is no owner. Somebody whom the access control list of the bucket lets write may do this too, unless a policy denies it.
  const acl = bucket.configuration.acl as Acl | undefined;
  const grants = (acl?.grants ?? []).flatMap((grant) => grant.permission === 'WRITE' || grant.permission === 'FULL_CONTROL' ? [{ ...grant, permission: 'WRITE_ACP' as const }] : []);
  await context.authorize({ action: 's3:PutObjectAcl', bucket, key, conditions, object: { owner: bucket.owner, acl: { owner: bucket.owner, grants } } });
}

/** Checks the permission to write an object, and those for each extra that comes with it. */
export async function authorizeWrite(
  context: RequestContext, bucket: BucketInfo, key: string,
  { tags, lock = {}, access, replaces = false }: {
    readonly tags?: Readonly<Record<string, string>> | undefined; readonly lock?: RequestedLock; readonly access?: NewObjectAccess; readonly replaces?: boolean;
  } = {},
): Promise<void> {
  const conditions = writeConditionKeys(tags, lock);
  const actions: ObjectAction[] = ['s3:PutObject'];
  if (tags && Object.keys(tags).length) actions.push('s3:PutObjectTagging');
  if (lock.retention) actions.push('s3:PutObjectRetention');
  if (lock.legalHold !== undefined) actions.push('s3:PutObjectLegalHold');
  for (const action of actions) await context.authorize({ action, bucket, key, conditions });
  await authorizeAccess(context, bucket, key, access, conditions);
  if (replaces) await context.authorize({ action: 's3:GetObject', bucket, key });
}

function unsupportedAlgorithm(name: string): never {
  throw new S3Error('InvalidRequest', `Checksum algorithm provided is unsupported. Please try again with any of the valid types: [${
    checksumAlgorithms.map((item) => item.toUpperCase()).join(', ')}]`, { details: { ArgumentName: name } });
}

/** The checksum algorithm a client chose through a value, a trailer or an announcement. */
export function requestedChecksum(context: RequestContext, announcements: readonly string[] = ['x-amz-sdk-checksum-algorithm', 'x-amz-checksum-algorithm']): ChecksumAlgorithm | undefined {
  const [declared] = declaredChecksums(context.headers, context.target).keys();
  const trailer = /x-amz-checksum-([a-z0-9]+)/iu.exec(context.header('x-amz-trailer') ?? '')?.[1];
  if (declared) return declared;
  if (trailer) return checksumAlgorithm(trailer);
  for (const name of announcements) {
    const value = context.option(name);
    if (value === undefined) continue;
    return checksumAlgorithm(value) ?? unsupportedAlgorithm(name);
  }
  return;
}

export function requestedChecksumType(context: RequestContext): ChecksumType | undefined {
  const value = context.option('x-amz-checksum-type');
  if (value !== undefined && value !== 'FULL_OBJECT' && value !== 'COMPOSITE') {
    throw new S3Error('InvalidRequest', 'Value for x-amz-checksum-type header is invalid.');
  }
  return value;
}

export function checksumHeaders(info: { readonly checksums?: Checksums; readonly checksumType?: ChecksumType }): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [algorithm, value] of Object.entries(info.checksums ?? {})) result['x-amz-checksum-' + algorithm] = value;
  if (info.checksumType && Object.keys(result).length) result['x-amz-checksum-type'] = info.checksumType;
  return result;
}

export function checksumXml(info: { readonly checksums?: Checksums; readonly checksumType?: ChecksumType }): string {
  let result = '';
  for (const [algorithm, value] of Object.entries(info.checksums ?? {})) {
    const name = 'Checksum' + algorithm.toUpperCase();
    result += `<${name}>${value}</${name}>`;
  }
  return result && info.checksumType ? result + `<ChecksumType>${info.checksumType}</ChecksumType>` : result;
}

/** Version headers appear only on buckets that have, or once had, versioning. */
export function versionHeader(bucket: BucketInfo, versionId: string | undefined): Record<string, string> {
  return bucket.versioning === undefined || versionId === undefined ? {} : { 'x-amz-version-id': versionId };
}

/** What a write reports: nothing for the null version, which has no ID of its own. */
export function writtenVersion(bucket: BucketInfo, versionId: string | undefined): Record<string, string> {
  return versionId === 'null' ? {} : versionHeader(bucket, versionId);
}

/** Uploads announce their size, or are sent in HTTP chunks that show where they end. */
export function assertSized(context: RequestContext, body: { readonly size?: number | undefined }): void {
  if (body.size === undefined && !context.sentHeaders.has('transfer-encoding')) {
    throw new S3Error('MissingContentLength', 'You must provide the Content-Length HTTP header.');
  }
}

export function validatorHeaders(info: ObjectVersion): Record<string, string> {
  return { etag: quoteEtag(info.etag), 'last-modified': new Date(info.lastModified).toUTCString() };
}
