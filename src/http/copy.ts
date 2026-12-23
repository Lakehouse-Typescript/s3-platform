import { newObjectAccess } from './acls.js';
import { assertPayer } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { createWriteKey, encryptionHeaders, openKey, requestedEncryption } from './encryption.js';
import { expirationHeader } from './lifecycle-rules.js';
import {
  authorizeWrite, checksumXml, effectiveLock, optional, requestedChecksum, requestedLock, requestedMetadata, requestedStorageClass,
  requestedTags, writtenVersion,
} from './object-options.js';
import { assertNotArchived, openForReading } from './reading.js';
import { validateBucketName, validateKey } from './validation.js';
import { quoteEtag, readConditions, writeConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement } from '../protocol/xml.js';
import type { BucketInfo, ObjectVersion, OpenObject } from '../storage/types.js';

export const maximumCopyBytes = 5 * 1024 ** 3;

export interface CopySource { readonly bucket: string; readonly key: string; readonly versionId?: string }

export function parseCopySource(value: string): CopySource {
  const invalid = (): never => {
    throw new S3Error('InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey', {
      details: { ArgumentName: 'x-amz-copy-source', ArgumentValue: value },
    });
  };
  // Only an unescaped question mark can separate the version. Everything else may be part of the key.
  const query = value.lastIndexOf('?versionId=');
  const path = query < 0 ? value : value.slice(0, query);
  const versionId = query < 0 ? undefined : value.slice(query + '?versionId='.length);
  if (versionId === '') throw new S3Error('InvalidArgument', 'Version id cannot be the empty string');
  let decoded: string;
  // Terraform relies on S3 reading a plus sign as a space here, and other clients escape it for that reason.
  try { decoded = decodeURIComponent(Buffer.from(path, 'latin1').toString('utf8').replaceAll('+', ' ')); } catch { return invalid(); }
  if (decoded.startsWith('/')) decoded = decoded.slice(1);
  const slash = decoded.indexOf('/');
  if (slash < 1 || slash === decoded.length - 1) return invalid();
  return { bucket: decoded.slice(0, slash), key: decoded.slice(slash + 1), ...(versionId === undefined ? {} : { versionId }) };
}

/** Opens the source of a copy after checking permissions and conditions. The caller closes it. */
export async function openCopySource(
  context: RequestContext,
): Promise<{ source: OpenObject; bucket: BucketInfo; versionId: string | undefined; dataKey: Uint8Array | undefined }> {
  const { bucket: name, key, versionId } = parseCopySource(context.option('x-amz-copy-source')!);
  validateBucketName(name);
  const bucket = await context.store.getBucket(name);
  const expected = context.option('x-amz-source-expected-bucket-owner');
  if (expected !== undefined && expected !== bucket.owner && context.accountOf(bucket.owner)?.id !== expected) {
    throw new S3Error('AccessDenied', 'Access Denied');
  }
  assertPayer(context, bucket);
  const source = await openForReading(context, { bucket, key, versionId, actions: ['s3:GetObject', 's3:GetObjectVersion'] });
  try {
    if (readConditions(source.info, context.headers, 'x-amz-copy-source-')) {
      throw new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold', {
        details: { Condition: 'x-amz-copy-source-If-None-Match' },
      });
    }
    assertNotArchived(source.info);
    return { source, bucket, versionId, dataKey: await openKey(context, source.info.encryption, name, key, 'copy-source') };
  } catch (error) {
    await source.close();
    throw error;
  }
}

export function sourceVersionHeader(bucket: BucketInfo, info: ObjectVersion): Record<string, string> {
  return bucket.versioning === undefined ? {} : { 'x-amz-copy-source-version-id': info.versionId };
}

function directive(context: RequestContext, name: string): 'COPY' | 'REPLACE' {
  const value = context.option(name) ?? 'COPY';
  if (value !== 'COPY' && value !== 'REPLACE') {
    throw new S3Error('InvalidArgument', name === 'x-amz-metadata-directive' ? 'Unknown metadata directive.' : 'Unknown tagging directive.', {
      details: { ArgumentName: name, ArgumentValue: value },
    });
  }
  return value;
}

export async function copyObject(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  validateKey(key);
  const access = newObjectAccess(context, bucket);
  const metadataDirective = directive(context, 'x-amz-metadata-directive');
  const taggingDirective = directive(context, 'x-amz-tagging-directive');
  const [requested, storageClass, conditions] = [requestedLock(context, bucket), requestedStorageClass(context), writeConditions(context.headers)];
  const replacedTags = taggingDirective === 'REPLACE' ? requestedTags(context) ?? {} : undefined;
  await authorizeWrite(context, bucket, key, { tags: replacedTags, lock: requested, access, replaces: conditions.ifMatch !== undefined });
  const encryption = requestedEncryption(context, bucket);
  const { source, bucket: sourceBucket, versionId, dataKey: sourceKey } = await openCopySource(context);
  try {
    const { info } = source;
    const redirect = context.option('x-amz-website-redirect-location');
    const same = sourceBucket.name === bucket.name && info.key === key && info.isLatest;
    const checksum = requestedChecksum(context, ['x-amz-checksum-algorithm']);
    if (same && metadataDirective === 'COPY' && taggingDirective === 'COPY' && storageClass === undefined && redirect === undefined &&
      context.option('x-amz-server-side-encryption') === undefined && !encryption?.customer && info.encryption?.algorithm !== 'SSE-C' && checksum === undefined) {
      throw new S3Error('InvalidRequest', "This copy request is illegal because it is trying to copy an object to itself without changing the object's " +
        'metadata, storage class, website redirect location or encryption attributes.');
    }
    if (info.size > maximumCopyBytes) {
      throw new S3Error('InvalidRequest', `The specified copy source is larger than the maximum allowable size for a copy source: ${maximumCopyBytes}`);
    }
    let tags = replacedTags;
    if (!tags && info.tags) {
      await context.authorize({ action: versionId === undefined ? 's3:GetObjectTagging' : 's3:GetObjectVersionTagging', bucket: sourceBucket, key: info.key, versionId, object: info });
      await context.authorize({ action: 's3:PutObjectTagging', bucket, key });
      tags = { ...info.tags };
    }
    const { websiteRedirectLocation: _redirect, ...copied } = info.metadata;
    const metadata = metadataDirective === 'REPLACE' ? requestedMetadata(context) : { ...copied, ...optional('websiteRedirectLocation', redirect) };
    const writeKey = await createWriteKey(context, encryption, bucket.name, key);
    const algorithm = checksum ?? (Object.keys(info.checksums ?? {})[0] as 'crc64nvme' | undefined);
    const stored = await context.store.copyObject({
      source, bucket: bucket.name, key, metadata, owner: access.owner, ...optional('acl', access.acl), ...optional('storageClass', storageClass),
      ...optional('tags', tags), ...effectiveLock(bucket, requested), conditions, ...writeKey, ...optional('checksum', algorithm),
      ...context.origin(bucket, 'ObjectCreated:Copy'),
    }, sourceKey);
    context.logged.versionId = stored.versionId;
    context.logged.objectSize = stored.size;
    if (stored.tags) context.logged.tags = stored.tags;
    context.logged.related = [{
      role: 'copy-source', bucket: sourceBucket.name, bucketOwner: sourceBucket.owner, key: info.key, versionId: info.versionId, size: info.size, status: 200,
    }];
    context.respondXml('CopyObjectResult', xmlElement('LastModified', new Date(stored.lastModified).toISOString()) +
      xmlElement('ETag', quoteEtag(stored.etag)) + checksumXml(stored), {
      ...writtenVersion(bucket, stored.versionId), ...sourceVersionHeader(sourceBucket, info), ...encryptionHeaders(context, stored.encryption),
      ...expirationHeader(bucket, stored),
    });
    context.emit({ name: 'ObjectCreated:Copy', versionId: stored.versionId, size: stored.size, etag: stored.etag });
  } finally { await source.close(); }
}
