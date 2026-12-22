import { byteRange, quoteEtag, writeConditions } from '../protocol/conditions.js';
import type { ChecksumAlgorithm } from '../protocol/checksums.js';
import { S3Error } from '../protocol/errors.js';
import { awsEncode, queryValue, requestHeader } from '../protocol/request.js';
import { childElements, childText, parseXml } from '../protocol/xml-input.js';
import { xmlElement } from '../protocol/xml.js';
import type { CompletedPart, PartInfo } from '../storage/types.js';
import {
  body, checksumResponse, checkUnsupportedObjectOptions, emptyResponse, objectMetadata, ownerXml,
  requestedChecksum, requestedChecksumType, requirePermission, smallBody, suppliedChecksum, xmlResponse, type RequestContext,
} from './context.js';
import { copySource } from './objects.js';
import { compareKeys, integerQuery } from './validation.js';

const maxPartBytes = 5 * 1024 ** 3;
const checksumNames: Readonly<Record<string, ChecksumAlgorithm>> = {
  ChecksumCRC32: 'crc32', ChecksumCRC32C: 'crc32c', ChecksumCRC64NVME: 'crc64nvme',
  ChecksumSHA1: 'sha1', ChecksumSHA256: 'sha256',
};

function uploadId(context: RequestContext): string {
  const value = queryValue(context.target, 'uploadId');
  if (!value || value.length > 1024) throw new S3Error('InvalidArgument', 'Invalid upload ID');
  return value;
}

function partNumber(value: string | undefined): number {
  if (!value || !/^\d+$/u.test(value) || Number(value) < 1 || Number(value) > 10_000) {
    throw new S3Error('InvalidArgument', 'Part number must be between 1 and 10000');
  }
  return Number(value);
}

function checksumXml(part: PartInfo): string {
  if (!part.checksums) return '';
  return Object.entries(checksumNames).map(([name, algorithm]) => {
    const value = part.checksums?.[algorithm];
    return value === undefined ? '' : xmlElement(name, value);
  }).join('');
}

export async function initiateMultipart(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:PutObject', bucket, key);
  checkUnsupportedObjectOptions(context);
  await smallBody(context, 0);
  const algorithm = requestedChecksum(context);
  const type = requestedChecksumType(context);
  if (type && !algorithm) throw new S3Error('InvalidRequest', 'A checksum algorithm is required for a checksum type');
  const upload = await context.store.createMultipartUpload(bucket, key, objectMetadata(context),
    algorithm ? { algorithm, ...(type ? { type } : {}) } : undefined);
  xmlResponse(context, 'InitiateMultipartUploadResult', xmlElement('Bucket', bucket) +
    xmlElement('Key', key) + xmlElement('UploadId', upload.uploadId));
}

export async function uploadPart(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:PutObject', bucket, key);
  checkUnsupportedObjectOptions(context);
  const id = uploadId(context);
  const number = partNumber(queryValue(context.target, 'partNumber'));
  const source = requestHeader(context.headers, 'x-amz-copy-source');
  if (source !== undefined) {
    await smallBody(context, 0);
    const opened = await copySource(context);
    try {
      const header = requestHeader(context.headers, 'x-amz-copy-source-range');
      const range = header === undefined ? undefined : byteRange(header, opened.info.size);
      const part = await context.store.putPart(bucket, key, id, number, opened.read(range), requestedChecksum(context));
      xmlResponse(context, 'CopyPartResult', xmlElement('LastModified', new Date(part.lastModified).toISOString()) +
        xmlElement('ETag', quoteEtag(part.etag)) + checksumXml(part));
    } finally {
      await opened.close();
    }
  } else {
    const part = await context.store.putPart(bucket, key, id, number, body(context, maxPartBytes), requestedChecksum(context));
    const headers: Record<string, string> = { etag: quoteEtag(part.etag) };
    for (const [algorithm, value] of Object.entries(part.checksums ?? {})) headers['x-amz-checksum-' + algorithm] = value;
    context.response.writeHead(200, headers);
    context.response.end();
  }
}

export async function completeMultipart(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:PutObject', bucket, key);
  const conditions = writeConditions(context.headers);
  if (conditions.ifMatch !== undefined) await requirePermission(context, 's3:GetObject', bucket, key);
  const id = uploadId(context);
  const root = parseXml(await smallBody(context, 4 * 1024 ** 2, false), 'CompleteMultipartUpload');
  const elements = childElements(root, 'Part');
  if (!elements.length || elements.length > 10_000) {
    throw new S3Error('InvalidPart', 'A valid list of parts is required');
  }
  const parts: CompletedPart[] = [];
  let previous = 0;
  for (const element of elements) {
    const number = partNumber(childText(element, 'PartNumber', true)?.trim());
    if (number <= previous) throw new S3Error('InvalidPartOrder', 'Parts must be ordered by part number');
    previous = number;
    const tag = childText(element, 'ETag', true)?.trim();
    if (!tag || !/^(?:[a-fA-F0-9]{32}|"[a-fA-F0-9]{32}")$/u.test(tag)) {
      throw new S3Error('InvalidPart', 'Invalid part entity tag');
    }
    const checksums: Partial<Record<ChecksumAlgorithm, string>> = {};
    for (const [name, algorithm] of Object.entries(checksumNames)) {
      const value = childText(element, name);
      if (value !== undefined) checksums[algorithm] = value.trim();
    }
    parts.push({ partNumber: number, etag: tag.replace(/^"|"$/gu, '').toLowerCase(),
      ...(Object.keys(checksums).length ? { checksums } : {}) });
  }
  const info = await context.store.completeMultipartUpload(bucket, key, id, parts, conditions, suppliedChecksum(context), requestedChecksumType(context));
  const host = requestHeader(context.headers, 'host') ?? '';
  const scheme = 'encrypted' in context.request.socket && context.request.socket.encrypted ? 'https' : 'http';
  for (const [name, value] of Object.entries(checksumResponse(info))) context.response.setHeader(name, value);
  const checksums = Object.entries(checksumNames).map(([name, algorithm]) => {
    const value = info.checksums?.[algorithm];
    return value === undefined ? '' : xmlElement(name, value);
  }).join('');
  xmlResponse(context, 'CompleteMultipartUploadResult', xmlElement('Location', scheme + '://' + host + context.target.path) +
    xmlElement('Bucket', bucket) + xmlElement('Key', key) + xmlElement('ETag', quoteEtag(info.etag)) +
    checksums + (info.checksumType ? xmlElement('ChecksumType', info.checksumType) : ''));
}

export async function abortMultipart(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:AbortMultipartUpload', bucket, key);
  await smallBody(context, 0);
  await context.store.abortMultipartUpload(bucket, key, uploadId(context));
  emptyResponse(context, 204);
}

export async function listParts(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:ListMultipartUploadParts', bucket, key);
  await smallBody(context, 0);
  const id = uploadId(context);
  const marker = integerQuery(context.target, 'part-number-marker', 0, 10_000);
  const limit = integerQuery(context.target, 'max-parts', 1000, 1000);
  const { parts } = await context.store.listParts(bucket, key, id);
  const remaining = parts.filter((part) => part.partNumber > marker);
  const page = remaining.slice(0, limit);
  const truncated = remaining.length > limit;
  let contents = xmlElement('Bucket', bucket) + xmlElement('Key', key) + xmlElement('UploadId', id) +
    xmlElement('PartNumberMarker', marker) + xmlElement('MaxParts', limit) + xmlElement('IsTruncated', truncated) +
    xmlElement('StorageClass', 'STANDARD') + ownerXml(context).replaceAll('Owner>', 'Initiator>') + ownerXml(context);
  if (truncated && page.length) contents += xmlElement('NextPartNumberMarker', page[page.length - 1]!.partNumber);
  for (const part of page) {
    contents += '<Part>' + xmlElement('PartNumber', part.partNumber) +
      xmlElement('LastModified', new Date(part.lastModified).toISOString()) + xmlElement('ETag', quoteEtag(part.etag)) +
      xmlElement('Size', part.size) + checksumXml(part) + '</Part>';
  }
  xmlResponse(context, 'ListPartsResult', contents);
}

export async function listMultipart(context: RequestContext, bucket: string): Promise<void> {
  const target = context.target;
  const prefix = queryValue(target, 'prefix') ?? '';
  const delimiter = queryValue(target, 'delimiter') ?? '';
  const keyMarker = queryValue(target, 'key-marker') ?? '';
  const idMarker = queryValue(target, 'upload-id-marker') ?? '';
  const encoding = queryValue(target, 'encoding-type');
  if (encoding !== undefined && encoding !== 'url') throw new S3Error('InvalidArgument', 'Invalid encoding type');
  const encode = (value: string) => encoding === 'url' ? awsEncode(value) : value;
  const limit = integerQuery(target, 'max-uploads', 1000, 1000);
  await requirePermission(context, 's3:ListBucketMultipartUploads', bucket, undefined, prefix);
  await smallBody(context, 0);
  await context.store.headBucket(bucket);
  const entries: ({ kind: 'upload'; key: string; id: string; time: number } | { kind: 'prefix'; key: string })[] = [];
  let lastPrefix: string | undefined;
  let truncated = false;
  if (limit) {
    for await (const upload of context.store.listMultipartUploads(bucket)) {
      if (!upload.key.startsWith(prefix)) continue;
      const split = delimiter ? upload.key.indexOf(delimiter, prefix.length) : -1;
      const key = split < 0 ? upload.key : upload.key.slice(0, split + delimiter.length);
      if (split >= 0 && key === lastPrefix) continue;
      lastPrefix = split < 0 ? undefined : key;
      const comparison = compareKeys(key, keyMarker);
      if (keyMarker && (comparison < 0 || comparison === 0 && (split >= 0 || !idMarker || upload.uploadId <= idMarker))) continue;
      if (entries.length === limit) { truncated = true; break; }
      entries.push(split < 0
        ? { kind: 'upload', key, id: upload.uploadId, time: upload.initiatedAt }
        : { kind: 'prefix', key });
    }
  }
  let contents = xmlElement('Bucket', bucket) + xmlElement('KeyMarker', encode(keyMarker)) +
    xmlElement('UploadIdMarker', idMarker) + xmlElement('MaxUploads', limit) + xmlElement('IsTruncated', truncated) +
    xmlElement('Prefix', encode(prefix)) + (delimiter ? xmlElement('Delimiter', encode(delimiter)) : '') +
    (encoding ? xmlElement('EncodingType', encoding) : '');
  const last = entries[entries.length - 1];
  if (truncated && last) {
    contents += xmlElement('NextKeyMarker', encode(last.key));
    if (last.kind === 'upload') contents += xmlElement('NextUploadIdMarker', last.id);
  }
  for (const entry of entries) {
    contents += entry.kind === 'prefix'
      ? '<CommonPrefixes>' + xmlElement('Prefix', encode(entry.key)) + '</CommonPrefixes>'
      : '<Upload>' + xmlElement('Key', encode(entry.key)) + xmlElement('UploadId', entry.id) +
        ownerXml(context).replaceAll('Owner>', 'Initiator>') + ownerXml(context) +
        xmlElement('StorageClass', 'STANDARD') + xmlElement('Initiated', new Date(entry.time).toISOString()) + '</Upload>';
  }
  xmlResponse(context, 'ListMultipartUploadsResult', contents);
}
