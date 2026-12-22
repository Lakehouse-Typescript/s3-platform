import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { validateHeaderValue } from 'node:http';
import { byteRange, quoteEtag, readConditions, writeConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { objectLocation, parseRequestTarget, queryValue, requestHeader } from '../protocol/request.js';
import { xmlElement } from '../protocol/xml.js';
import type { ObjectInfo, ObjectMetadata } from '../storage/types.js';
import {
  body, checksumResponse, checkUnsupportedObjectOptions, headerOrQuery, objectMetadata, requestedChecksum, requirePermission, smallBody, xmlResponse,
  type RequestContext,
} from './context.js';
import { validateBucket, validateKey } from './validation.js';

export const maxSinglePutBytes = 5 * 1024 ** 3;

function safeHeader(name: string, value: string): string {
  try {
    validateHeaderValue(name, value);
    return value;
  } catch {
    throw new S3Error('InvalidArgument', 'Invalid response header value');
  }
}

function objectHeaders(context: RequestContext, info: ObjectInfo, overrides: boolean): Record<string, string> {
  const result: Record<string, string> = {
    etag: quoteEtag(info.etag), 'last-modified': new Date(info.lastModified).toUTCString(),
    'accept-ranges': 'bytes', 'content-type': info.contentType ?? 'application/octet-stream',
  };
  const values = {
    'content-encoding': info.contentEncoding, 'content-disposition': info.contentDisposition,
    'content-language': info.contentLanguage, 'cache-control': info.cacheControl, expires: info.expires,
  };
  for (const [name, value] of Object.entries(values)) {
    if (value !== undefined) result[name] = safeHeader(name, value);
  }
  for (const [name, value] of Object.entries(info.userMetadata)) {
    result['x-amz-meta-' + name] = safeHeader('x-amz-meta-' + name, value);
  }
  if (overrides) {
    for (const name of ['content-type', 'content-encoding', 'content-disposition', 'content-language', 'cache-control', 'expires']) {
      const value = queryValue(context.target, 'response-' + name);
      if (value !== undefined) result[name] = safeHeader(name, value);
    }
  }
  if (headerOrQuery(context, 'x-amz-checksum-mode') === 'ENABLED' && info.checksums) {
    Object.assign(result, checksumResponse(info));
  }
  if (info.partCount !== undefined) result['x-amz-mp-parts-count'] = String(info.partCount);
  return result;
}

export async function readObject(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:GetObject', bucket, key);
  checkUnsupportedObjectOptions(context);
  await smallBody(context, 0);
  const opened = await context.store.openObject(bucket, key);
  try {
    const info = opened.info;
    const headers = objectHeaders(context, info, true);
    if (readConditions(info, context.headers)) {
      context.response.writeHead(304, { etag: headers.etag!, 'last-modified': headers['last-modified']! });
      context.response.end();
      return;
    }
    const rangeHeader = requestHeader(context.headers, 'range');
    const range = rangeHeader === undefined ? undefined : byteRange(rangeHeader, info.size);
    headers['content-length'] = String(range ? range.end - range.start : info.size);
    if (range && context.request.method !== 'HEAD') {
      headers['content-range'] = `bytes ${range.start}-${range.end - 1}/${info.size}`;
      for (const name of Object.keys(headers)) {
        if (name.startsWith('x-amz-checksum-')) delete headers[name];
      }
    }
    context.response.writeHead(range && context.request.method !== 'HEAD' ? 206 : 200, headers);
    if (context.request.method === 'HEAD') {
      context.response.end();
    } else {
      await pipeline(Readable.from(opened.read(range)), context.response);
    }
  } finally {
    await opened.close();
  }
}

export async function copySource(context: RequestContext) {
  const source = requestHeader(context.headers, 'x-amz-copy-source');
  if (!source) throw new S3Error('InvalidArgument', 'A copy source is required');
  const target = parseRequestTarget(source.startsWith('/') ? source : '/' + source);
  if (target.query.length) throw new S3Error('NotImplemented', 'Versioned copy sources are not supported');
  const location = objectLocation(target, '');
  if (!location.bucket || !location.key) throw new S3Error('InvalidArgument', 'Invalid copy source');
  validateBucket(location.bucket);
  validateKey(location.key);
  await requirePermission(context, 's3:GetObject', location.bucket, location.key);
  const opened = await context.store.openObject(location.bucket, location.key);
  try {
    if (readConditions(opened.info, context.headers, 'x-amz-copy-source-')) {
      throw new S3Error('PreconditionFailed', 'The copy source precondition failed');
    }
    return opened;
  } catch (error) {
    await opened.close();
    throw error;
  }
}

export async function putObject(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:PutObject', bucket, key);
  checkUnsupportedObjectOptions(context);
  const conditions = writeConditions(context.headers);
  if (conditions.ifMatch !== undefined) await requirePermission(context, 's3:GetObject', bucket, key);
  const source = requestHeader(context.headers, 'x-amz-copy-source');
  let info: ObjectInfo;
  if (source !== undefined) {
    await smallBody(context, 0);
    const directive = requestHeader(context.headers, 'x-amz-metadata-directive') ?? 'COPY';
    if (directive !== 'COPY' && directive !== 'REPLACE') {
      throw new S3Error('InvalidArgument', 'Invalid metadata directive');
    }
    const opened = await copySource(context);
    try {
      const metadata: ObjectMetadata = directive === 'COPY' ? opened.info : objectMetadata(context);
      const checksum = requestedChecksum(context) ?? Object.keys(opened.info.checksums ?? {})[0] as
        Parameters<typeof context.store.putObject>[5];
      info = await context.store.putObject(bucket, key, opened.read(), metadata, conditions, checksum);
    } finally {
      await opened.close();
    }
    context.response.setHeader('etag', quoteEtag(info.etag));
    xmlResponse(context, 'CopyObjectResult',
      xmlElement('LastModified', new Date(info.lastModified).toISOString()) + xmlElement('ETag', quoteEtag(info.etag)));
  } else {
    info = await context.store.putObject(bucket, key, body(context, maxSinglePutBytes), objectMetadata(context), conditions,
      requestedChecksum(context));
    context.response.writeHead(200, { etag: quoteEtag(info.etag), ...checksumResponse(info) });
    context.response.end();
  }
}

export async function deleteObject(context: RequestContext, bucket: string, key: string): Promise<void> {
  await requirePermission(context, 's3:DeleteObject', bucket, key);
  const conditions = writeConditions(context.headers, true);
  if (conditions.ifMatch !== undefined && conditions.ifMatch !== '*') {
    await requirePermission(context, 's3:GetObject', bucket, key);
  }
  await smallBody(context, 0);
  await context.store.deleteObject(bucket, key, conditions);
  context.response.writeHead(204);
  context.response.end();
}
