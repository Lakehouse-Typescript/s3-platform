import { randomBytes, createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { ObjectStore } from '../storage/types.js';
import { S3Error } from '../protocol/errors.js';
import { UnsatisfiableRange } from '../protocol/conditions.js';
import { objectLocation, parseRequestTarget, queryValue, requestHeader, type RequestTarget } from '../protocol/request.js';
import { verifySignatureV4, type SignatureOptions } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement } from '../protocol/xml.js';
import { bucketLocation, createBucket, deleteBucket, headBucket, listBuckets, listObjects } from './buckets.js';
import { checkUnsupportedRequestOptions, type RequestContext, type S3AuthorizationRequest } from './context.js';
import { deleteObjects } from './delete-objects.js';
import { abortMultipart, completeMultipart, initiateMultipart, listMultipart, listParts, uploadPart } from './multipart.js';
import { deleteObject, putObject, readObject } from './objects.js';
import { validateBucket, validateKey } from './validation.js';

export interface S3ServerOptions extends SignatureOptions {
  readonly store: ObjectStore;
  readonly authorize: (request: S3AuthorizationRequest) => boolean | Promise<boolean>;
  /** Host suffix for virtual-hosted bucket requests, such as s3.example.com. */
  readonly virtualHostSuffix?: string;
  readonly ownerId?: string;
  readonly onError?: (error: unknown, requestId: string) => void;
}

const globalQuery = new Set([
  'x-id', 'x-amz-algorithm', 'x-amz-credential', 'x-amz-date', 'x-amz-expires',
  'x-amz-signedheaders', 'x-amz-signature', 'x-amz-security-token', 'x-amz-content-sha256',
  'x-amz-sdk-checksum-algorithm', 'x-amz-checksum-type', 'x-amz-checksum-mode',
]);

function allowedQuery(target: RequestTarget, allowed: readonly string[]): void {
  for (const { name } of target.query) {
    const lower = name.toLowerCase();
    if (!globalQuery.has(lower) && !lower.startsWith('x-amz-checksum-') &&
      !lower.startsWith('x-amz-meta-') && !allowed.includes(name)) {
      throw new S3Error('NotImplemented', 'The requested S3 subresource is not supported');
    }
  }
}

function has(target: RequestTarget, name: string): boolean {
  return queryValue(target, name) !== undefined;
}

async function dispatch(context: RequestContext, virtualHostSuffix?: string): Promise<void> {
  checkUnsupportedRequestOptions(context);
  const { target, request } = context;
  const host = requestHeader(context.headers, 'host')!;
  const { bucket, key } = objectLocation(target, host, virtualHostSuffix);
  const method = request.method ?? '';
  if (!bucket) {
    allowedQuery(target, []);
    if (method === 'GET') return listBuckets(context);
    throw new S3Error('MethodNotAllowed', 'The requested method is not supported');
  }
  validateBucket(bucket);
  if (!key) {
    if (method === 'GET' && has(target, 'location')) {
      allowedQuery(target, ['location']);
      return bucketLocation(context, bucket);
    }
    if (method === 'GET' && has(target, 'uploads')) {
      allowedQuery(target, ['uploads', 'prefix', 'delimiter', 'key-marker', 'upload-id-marker', 'max-uploads', 'encoding-type']);
      return listMultipart(context, bucket);
    }
    if (method === 'GET') {
      allowedQuery(target, ['list-type', 'prefix', 'delimiter', 'max-keys', 'marker', 'continuation-token',
        'start-after', 'encoding-type', 'fetch-owner']);
      return listObjects(context, bucket);
    }
    if (method === 'POST' && has(target, 'delete')) {
      allowedQuery(target, ['delete']);
      return deleteObjects(context, bucket);
    }
    allowedQuery(target, []);
    if (method === 'PUT') return createBucket(context, bucket);
    if (method === 'HEAD') return headBucket(context, bucket);
    if (method === 'DELETE') return deleteBucket(context, bucket);
    throw new S3Error('MethodNotAllowed', 'The requested bucket method is not supported');
  }
  validateKey(key);
  if (has(target, 'uploadId')) {
    if (method === 'PUT') {
      allowedQuery(target, ['uploadId', 'partNumber']);
      return uploadPart(context, bucket, key);
    }
    if (method === 'POST') {
      allowedQuery(target, ['uploadId']);
      return completeMultipart(context, bucket, key);
    }
    if (method === 'GET') {
      allowedQuery(target, ['uploadId', 'part-number-marker', 'max-parts']);
      return listParts(context, bucket, key);
    }
    if (method === 'DELETE') {
      allowedQuery(target, ['uploadId']);
      return abortMultipart(context, bucket, key);
    }
    throw new S3Error('MethodNotAllowed', 'The requested multipart method is not supported');
  }
  if (method === 'POST' && has(target, 'uploads')) {
    allowedQuery(target, ['uploads']);
    return initiateMultipart(context, bucket, key);
  }
  if (method === 'GET' || method === 'HEAD') {
    allowedQuery(target, ['response-content-type', 'response-content-encoding', 'response-content-disposition',
      'response-content-language', 'response-cache-control', 'response-expires']);
    return readObject(context, bucket, key);
  }
  allowedQuery(target, []);
  if (method === 'PUT') return putObject(context, bucket, key);
  if (method === 'DELETE') return deleteObject(context, bucket, key);
  throw new S3Error('MethodNotAllowed', 'The requested object method is not supported');
}

function sendError(
  request: IncomingMessage, response: ServerResponse, error: S3Error, requestId: string, resource: string,
): void {
  if (response.headersSent || response.destroyed) {
    response.destroy();
    return;
  }
  for (const name of response.getHeaderNames()) response.removeHeader(name);
  response.setHeader('x-amz-request-id', requestId);
  if (!request.complete) response.shouldKeepAlive = false;
  if (error instanceof UnsatisfiableRange) response.setHeader('content-range', `bytes */${error.size}`);
  const value = xmlDocument('Error', xmlElement('Code', error.code) + xmlElement('Message', error.message) +
    xmlElement('Resource', resource) + xmlElement('RequestId', requestId));
  response.writeHead(error.status, { 'content-type': 'application/xml', 'content-length': Buffer.byteLength(value) });
  response.end(request.method === 'HEAD' ? undefined : value);
}

export interface S3RequestHandler {
  (request: IncomingMessage, response: ServerResponse): void;
  waitForIdle(): Promise<void>;
}

export function createS3RequestHandler(options: S3ServerOptions): S3RequestHandler {
  if (!/^[a-z0-9-]+$/u.test(options.region)) throw new TypeError('Invalid S3 region');
  const ownerId = options.ownerId ?? createHash('sha256').update('s3-platform').digest('hex');
  const active = new Set<Promise<void>>();
  const handler = (request: IncomingMessage, response: ServerResponse) => {
    const requestId = randomBytes(12).toString('hex').toUpperCase();
    response.setHeader('x-amz-request-id', requestId);
    let resource = '/';
    const task = (async () => {
      const target = parseRequestTarget(request.url ?? '/');
      resource = target.path;
      const headers = request.headersDistinct;
      const signature = await verifySignatureV4(request.method ?? '', target, headers, options);
      const context: RequestContext = {
        request, response, target, headers, signature, store: options.store, region: options.region,
        ownerId, authorize: options.authorize,
      };
      await dispatch(context, options.virtualHostSuffix);
    })().catch((error: unknown) => {
      if (!(error instanceof S3Error)) {
        try { options.onError?.(error, requestId); } catch { /* Error reporting must not interrupt the response. */ }
      }
      sendError(request, response, error instanceof S3Error ? error :
        new S3Error('InternalError', 'An internal error occurred'), requestId, resource);
    });
    active.add(task);
    void task.then(() => active.delete(task), () => active.delete(task));
  };
  handler.waitForIdle = async () => {
    while (active.size) await Promise.allSettled([...active]);
  };
  return handler;
}

export function createS3Server(options: S3ServerOptions): Server {
  return createServer(createS3RequestHandler(options));
}
