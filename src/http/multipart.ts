import { newObjectAccess, ownerXml } from './acls.js';
import type { RequestContext } from './context.js';
import { maximumCopyBytes, openCopySource, sourceVersionHeader } from './copy.js';
import { createWriteKey, encryptionHeaders, openKey, requestedEncryption } from './encryption.js';
import { abortHeaders, expirationHeader } from './lifecycle-rules.js';
import { listingValue, listQuery, prefixesXml } from './listings.js';
import {
  assertSized, authorizeWrite, checksumHeaders, checksumXml, effectiveLock, optional, requestedChecksum, requestedChecksumType, requestedLock,
  requestedMetadata, requestedStorageClass, requestedTags, writtenVersion,
} from './object-options.js';
import { authorizeReplica, replicaIdentity } from './replicas.js';
import { limitParameter, validateKey } from './validation.js';
import { objectBody } from '../protocol/body.js';
import { checksumAlgorithm, multipartChecksumType, type ChecksumAlgorithm } from '../protocol/checksums.js';
import { copyRange, quoteEtag, writeConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { awsEncode } from '../protocol/request.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { parseDocument } from '../protocol/xml-documents.js';
import { childElements, childInteger, childText } from '../protocol/xml-input.js';
import type { CompletedPart, MultipartUploadInfo, ObjectVersion } from '../storage/types.js';

export const maximumPartBytes = 5 * 1024 ** 3;

function uploadId(context: RequestContext): string {
  const value = context.query('uploadId');
  if (!value) throw new S3Error('NoSuchUpload', 'The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.');
  return value;
}

function algorithmHeaders(upload: MultipartUploadInfo): Record<string, string> {
  return upload.checksumAlgorithm === undefined ? {} : {
    'x-amz-checksum-algorithm': upload.checksumAlgorithm.toUpperCase(), ...(upload.checksumType ? { 'x-amz-checksum-type': upload.checksumType } : {}),
  };
}

export async function createMultipartUpload(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  validateKey(key);
  const access = newObjectAccess(context, bucket);
  const [tags, requested, storageClass] = [requestedTags(context), requestedLock(context, bucket), requestedStorageClass(context)];
  const metadata = requestedMetadata(context);
  const replica = replicaIdentity(context);
  if (replica) await authorizeReplica(context, bucket, key, { tags, access });
  else await authorizeWrite(context, bucket, key, { tags, lock: requested, access });
  const requestedAlgorithm = requestedChecksum(context, ['x-amz-checksum-algorithm']);
  const checksumType = requestedChecksumType(context);
  if (checksumType && !requestedAlgorithm) {
    throw new S3Error('InvalidRequest', 'The x-amz-checksum-type header can only be used with the x-amz-checksum-algorithm header.');
  }
  if (requestedAlgorithm) multipartChecksumType(requestedAlgorithm, checksumType);
  const writeKey = await createWriteKey(context, requestedEncryption(context, bucket), bucket.name, key);
  const upload = await context.store.createUpload({
    bucket: bucket.name, key, metadata, owner: access.owner, initiator: context.principal.account?.canonicalId ?? access.owner,
    ...optional('acl', access.acl), ...optional('storageClass', storageClass), ...optional('tags', tags), ...effectiveLock(bucket, requested),
    ...optional('encryption', writeKey?.encryption), ...optional('checksumAlgorithm', requestedAlgorithm), ...optional('checksumType', checksumType),
    ...optional('replica', replica),
  });
  context.respondXml('InitiateMultipartUploadResult',
    xmlElement('Bucket', bucket.name) + xmlElement('Key', key) + xmlElement('UploadId', upload.uploadId), {
      ...encryptionHeaders(context, upload.encryption), ...(requestedAlgorithm ? algorithmHeaders(upload) : {}), ...abortHeaders(bucket, upload),
    });
}

function partNumber(context: RequestContext): number {
  const value = context.query('partNumber') ?? '';
  if (!/^\d{1,5}$/u.test(value) || Number(value) < 1 || Number(value) > 10_000) {
    throw new S3Error('InvalidArgument', 'Part number must be an integer between 1 and 10000, inclusive', {
      details: { ArgumentName: 'partNumber', ArgumentValue: value },
    });
  }
  return Number(value);
}

/** The permission to bring replicas is only good for the uploads of replicas. */
function assertReplicaUpload(context: RequestContext, upload: MultipartUploadInfo): void {
  const replica = replicaIdentity(context);
  if (replica && replica.versionId !== upload.replica?.versionId) throw new S3Error('AccessDenied', 'Access Denied');
}

export async function uploadPart(context: RequestContext): Promise<void> {
  if (context.option('x-amz-copy-source') !== undefined) return uploadPartCopy(context);
  const bucket = await context.bucket();
  const key = context.key!;
  const number = partNumber(context);
  await context.authorize({ action: replicaIdentity(context) ? 's3:ReplicateObject' : 's3:PutObject', bucket, key });
  const address = { bucket: bucket.name, key, uploadId: uploadId(context) };
  const upload = await context.store.getUpload(address);
  assertReplicaUpload(context, upload);
  const dataKey = await openKey(context, upload.encryption, bucket.name, key, 'upload');
  const algorithm = upload.checksumAlgorithm!;
  const declared = requestedChecksum(context);
  // Clients that did not ask for an algorithm may use any for their parts. The server's own is always computed.
  const body = context.body({
    algorithms: [...new Set([algorithm, ...(declared ? [declared] : [])])], etag: true,
    maximumBytes: Math.min(maximumPartBytes, context.settings.maximumObjectBytes ?? maximumPartBytes),
  });
  assertSized(context, body);
  const part = await context.store.putPart(address, number, body, dataKey);
  context.logged.objectSize = part.size;
  const answered = part.checksums?.[declared ?? algorithm];
  context.respond(200, {
    etag: quoteEtag(part.etag), ...encryptionHeaders(context, upload.encryption),
    ...(answered === undefined ? {} : checksumHeaders({ checksums: { [declared ?? algorithm]: answered } })),
  });
}

async function uploadPartCopy(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  const number = partNumber(context);
  await context.authorize({ action: 's3:PutObject', bucket, key });
  const address = { bucket: bucket.name, key, uploadId: uploadId(context) };
  const upload = await context.store.getUpload(address);
  const dataKey = await openKey(context, upload.encryption, bucket.name, key, 'upload');
  const { source, bucket: sourceBucket, dataKey: sourceKey } = await openCopySource(context);
  try {
    const requested = context.option('x-amz-copy-source-range');
    const range = requested === undefined ? { start: 0, end: source.info.size } : copyRange(requested, source.info.size);
    if (range.end - range.start > maximumCopyBytes) {
      throw new S3Error('InvalidRequest', `The specified copy source is larger than the maximum allowable size for a copy source: ${maximumCopyBytes}`);
    }
    const body = objectBody(source.read(range, sourceKey), [upload.checksumAlgorithm!], range.end - range.start);
    const part = await context.store.putPart(address, number, body, dataKey);
    context.respondXml('CopyPartResult', xmlElement('LastModified', new Date(part.lastModified).toISOString()) +
      xmlElement('ETag', quoteEtag(part.etag)) + checksumXml(part), {
      ...sourceVersionHeader(sourceBucket, source.info), ...encryptionHeaders(context, upload.encryption),
    });
  } finally { await source.close(); }
}

const partChecksums = ['crc32', 'crc32c', 'crc64nvme', 'sha1', 'sha256'] as const;

async function completedParts(context: RequestContext): Promise<CompletedPart[]> {
  // Checksum headers of this request describe the finished object and not the XML document.
  const document = await context.document({ maximumBytes: 8 * 1024 ** 2, verifyDeclared: false });
  const root = parseDocument(document, 'CompleteMultipartUpload');
  const listed = childElements(root, 'Part').map((node): CompletedPart => {
    const number = childInteger(node, 'PartNumber');
    const etag = childText(node, 'ETag', true).trim().replace(/^"(.*)"$/u, '$1');
    if (number === undefined) throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
    if (number < 1 || number > 10_000) throw new S3Error('InvalidArgument', 'PartNumber must be >= 1 and <= 10000');
    const checksums = Object.fromEntries(partChecksums.flatMap((name) => {
      const value = childText(node, 'Checksum' + name.toUpperCase());
      return value === undefined ? [] : [[name, value]];
    }));
    return { partNumber: number, etag, ...(Object.keys(checksums).length ? { checksums } : {}) };
  });
  // Of a part that is listed twice in a row, the last entry counts.
  const parts = listed.filter((part, index) => listed[index + 1]?.partNumber !== part.partNumber);
  if (!parts.length || parts.length > 10_000) {
    throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  }
  return parts;
}

function objectUrl(context: RequestContext, bucket: string, key: string): string {
  const path = key.split('/').map(awsEncode).join('/');
  return `${context.secure ? 'https' : 'http'}://${context.header('host') ?? 'localhost'}/${bucket}/${path}`;
}

export async function completeMultipartUpload(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const key = context.key!;
  const conditions = writeConditions(context.headers);
  if (replicaIdentity(context)) await authorizeReplica(context, bucket, key);
  else await authorizeWrite(context, bucket, key, { replaces: conditions.ifMatch !== undefined });
  const address = { bucket: bucket.name, key, uploadId: uploadId(context) };
  const upload = await context.store.getUpload(address, { completed: true });
  assertReplicaUpload(context, upload);
  if (upload.checksumRequested || context.option('x-amz-server-side-encryption-customer-algorithm') !== undefined) {
    await openKey(context, upload.encryption, bucket.name, key, 'upload');
  }
  const parts = await completedParts(context);
  const size = context.option('x-amz-mp-object-size');
  if (size !== undefined && !/^\d{1,15}$/u.test(size)) throw new S3Error('InvalidRequest', 'Value for x-amz-mp-object-size header is invalid.');
  const supplied = partChecksums.flatMap((algorithm) => {
    const value = context.option('x-amz-checksum-' + algorithm);
    return value === undefined ? [] : [{ algorithm: checksumAlgorithm(algorithm)!, value }];
  });
  if (supplied.length > 1) throw new S3Error('InvalidRequest', 'Expecting a single x-amz-checksum- header. Multiple checksum Types are not allowed.');
  const checksumType = requestedChecksumType(context);
  const stored = await context.store.completeUpload({
    ...address, parts, conditions, ...optional('checksum', supplied[0]), ...optional('checksumType', checksumType),
    ...(size === undefined ? {} : { expectedSize: Number(size) }), ...context.origin(bucket, 'ObjectCreated:CompleteMultipartUpload'),
  });
  context.logged.versionId = stored.versionId;
  context.logged.objectSize = stored.size;
  context.respondXml('CompleteMultipartUploadResult', xmlElement('Location', objectUrl(context, bucket.name, key)) +
    xmlElement('Bucket', bucket.name) + xmlElement('Key', key) + xmlElement('ETag', quoteEtag(stored.etag)) + checksumXml(stored), {
    ...writtenVersion(bucket, stored.versionId), ...encryptionHeaders(context, stored.encryption), ...expirationHeader(bucket, stored),
  });
  emitCompleted(context, stored);
}

function emitCompleted(context: RequestContext, stored: ObjectVersion): void {
  context.emit({ name: 'ObjectCreated:CompleteMultipartUpload', versionId: stored.versionId, size: stored.size, etag: stored.etag });
}

/** Whoever started an upload may manage it, and so may the owner of the bucket. */
async function authorizeUpload(context: RequestContext, action: 's3:AbortMultipartUpload' | 's3:ListMultipartUploadParts'): Promise<MultipartUploadInfo> {
  const bucket = await context.bucket();
  const key = context.key!;
  const address = { bucket: bucket.name, key, uploadId: uploadId(context) };
  if (await context.isAllowed({ action, bucket, key })) return context.store.getUpload(address);
  const upload = await context.store.getUpload(address).catch(() => undefined);
  if (upload && replicaIdentity(context) && await context.isAllowed({ action: 's3:ReplicateObject', bucket, key })) {
    assertReplicaUpload(context, upload);
    return upload;
  }
  const own = upload && context.principal.type !== 'anonymous' && upload.initiator === context.principal.account?.canonicalId;
  if (own && context.principal.type === 'root' && !context.principal.sessionPolicies) return upload;
  throw new S3Error('AccessDenied', 'Access Denied');
}

export async function abortMultipartUpload(context: RequestContext): Promise<void> {
  const upload = await authorizeUpload(context, 's3:AbortMultipartUpload');
  const initiated = context.option('x-amz-if-match-initiated-time');
  if (initiated !== undefined && Math.floor(Date.parse(initiated) / 1000) !== Math.floor(upload.initiatedAt / 1000)) {
    throw new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold');
  }
  await context.store.abortUpload({ bucket: context.bucketName!, key: context.key!, uploadId: upload.uploadId });
  context.respond(204);
}

function algorithmXml(upload: MultipartUploadInfo): string {
  return xmlOptional('ChecksumAlgorithm', upload.checksumAlgorithm?.toUpperCase()) + xmlOptional('ChecksumType', upload.checksumType);
}

function partyXml(context: RequestContext, upload: MultipartUploadInfo): string {
  return ownerXml(context, upload.initiator, 'Initiator') + ownerXml(context, upload.owner);
}

export async function listParts(context: RequestContext): Promise<void> {
  const upload = await authorizeUpload(context, 's3:ListMultipartUploadParts');
  const maximum = limitParameter(context.query('max-parts'), 'max-parts');
  const marker = limitParameter(context.query('part-number-marker') ?? '0', 'part-number-marker', Number.MAX_SAFE_INTEGER);
  const encoding = listingValue(context);
  const { parts, truncated } = await context.store.listParts({ bucket: context.bucketName!, key: upload.key, uploadId: upload.uploadId }, marker, maximum);
  const algorithm: ChecksumAlgorithm = upload.checksumAlgorithm ?? 'crc64nvme';
  context.respondXml('ListPartsResult', xmlElement('Bucket', context.bucketName!) + xmlElement('Key', encoding.encode(upload.key)) +
    xmlElement('UploadId', upload.uploadId) + partyXml(context, upload) + xmlElement('StorageClass', upload.storageClass ?? 'STANDARD') +
    xmlElement('PartNumberMarker', marker) + xmlElement('NextPartNumberMarker', parts.at(-1)?.partNumber ?? 0) + xmlElement('MaxParts', maximum) +
    encoding.element + xmlElement('IsTruncated', truncated) + algorithmXml(upload) + parts.map((part) => xmlWrap('Part',
    xmlElement('PartNumber', part.partNumber) + xmlElement('LastModified', new Date(part.lastModified).toISOString()) +
      xmlElement('ETag', quoteEtag(part.etag)) + xmlElement('Size', part.size) +
      (part.checksums?.[algorithm] === undefined ? '' : checksumXml({ checksums: { [algorithm]: part.checksums[algorithm] } })))).join(''),
  abortHeaders(await context.bucket(), upload));
}

export async function listMultipartUploads(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const query = listQuery(context, 'max-uploads');
  await context.authorize({ action: 's3:ListBucketMultipartUploads', bucket, conditions: query.conditions });
  const [keyMarker, uploadIdMarker] = [context.query('key-marker'), context.query('upload-id-marker')];
  const page = await context.store.listUploads({
    bucket: bucket.name, prefix: query.prefix, ...optional('delimiter', query.delimiter), limit: query.limit,
    ...optional('keyMarker', keyMarker), ...optional('uploadIdMarker', keyMarker ? uploadIdMarker : undefined),
  });
  const last = page.entries.at(-1);
  const { encode } = query.encoding;
  context.respondXml('ListMultipartUploadsResult', xmlElement('Bucket', bucket.name) + xmlElement('KeyMarker', encode(keyMarker ?? '')) +
    xmlElement('UploadIdMarker', uploadIdMarker ?? '') + (page.truncated && last ? xmlElement('NextKeyMarker', encode(last.prefix ?? last.item.key)) +
      xmlElement('NextUploadIdMarker', last.item?.uploadId ?? '') : '') + xmlElement('Prefix', encode(query.prefix)) +
    xmlOptional('Delimiter', query.delimiter === undefined ? undefined : encode(query.delimiter)) + xmlElement('MaxUploads', query.limit) +
    query.encoding.element + xmlElement('IsTruncated', page.truncated) + page.entries.map(({ item }) => item ? xmlWrap('Upload',
    xmlElement('Key', encode(item.key)) + xmlElement('UploadId', item.uploadId) + partyXml(context, item) +
      xmlElement('StorageClass', item.storageClass ?? 'STANDARD') + xmlElement('Initiated', new Date(item.initiatedAt).toISOString()) +
      algorithmXml(item)) : '').join('') + prefixesXml(page.entries, encode));
}
