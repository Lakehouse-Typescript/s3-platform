import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ObjectMetadata, ObjectStore } from '../storage/types.js';
import { verifiedRequestBody } from '../protocol/body.js';
import { checksumAlgorithm, type ChecksumAlgorithm } from '../protocol/checksums.js';
import { S3Error } from '../protocol/errors.js';
import { requestHeader, type RequestTarget } from '../protocol/request.js';
import type { RequestHeaders, VerifiedSignature } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement } from '../protocol/xml.js';

export type S3Action =
  | 's3:ListAllMyBuckets' | 's3:CreateBucket' | 's3:DeleteBucket' | 's3:ListBucket'
  | 's3:GetObject' | 's3:PutObject' | 's3:DeleteObject'
  | 's3:ListBucketMultipartUploads' | 's3:ListMultipartUploadParts' | 's3:AbortMultipartUpload';

export interface S3AuthorizationRequest {
  readonly accessKeyId: string;
  readonly action: S3Action;
  readonly bucket?: string;
  readonly key?: string;
  readonly prefix?: string;
}

export interface RequestContext {
  readonly request: IncomingMessage;
  readonly response: ServerResponse;
  readonly headers: RequestHeaders;
  readonly target: RequestTarget;
  readonly signature: VerifiedSignature;
  readonly store: ObjectStore;
  readonly region: string;
  readonly ownerId: string;
  readonly authorize: (request: S3AuthorizationRequest) => boolean | Promise<boolean>;
}

export async function requirePermission(
  context: RequestContext, action: S3Action, bucket?: string, key?: string, prefix?: string,
): Promise<void> {
  const allowed = await context.authorize({
    accessKeyId: context.signature.accessKeyId, action,
    ...(bucket === undefined ? {} : { bucket }),
    ...(key === undefined ? {} : { key }),
    ...(prefix === undefined ? {} : { prefix }),
  });
  if (!allowed) throw new S3Error('AccessDenied', 'Access denied');
}

export function body(context: RequestContext, maximumBytes: number, includeObjectChecksums = true): AsyncGenerator<Buffer> {
  return verifiedRequestBody(context.request.iterator({ destroyOnReturn: false }) as AsyncIterable<Uint8Array>,
    context.signature, context.headers, context.target, maximumBytes, includeObjectChecksums);
}

export async function smallBody(context: RequestContext, maximumBytes: number, includeObjectChecksums = true): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of body(context, maximumBytes, includeObjectChecksums)) chunks.push(chunk);
  return Buffer.concat(chunks);
}

export function headerOrQuery(context: RequestContext, name: string): string | undefined {
  const header = requestHeader(context.headers, name);
  const values = context.target.query.filter((item) => item.name.toLowerCase() === name).map((item) => item.value);
  if (values.length > 1 || header !== undefined && values[0] !== undefined && header !== values[0]) {
    throw new S3Error('InvalidRequest', 'Conflicting checksum parameters');
  }
  return header ?? values[0];
}

export function requestedChecksum(context: RequestContext): ChecksumAlgorithm | undefined {
  const names = ['crc32', 'crc32c', 'crc64nvme', 'sha1', 'sha256', 'md5'] as const;
  const supplied = names.filter((name) => headerOrQuery(context, 'x-amz-checksum-' + name) !== undefined);
  const requested = headerOrQuery(context, 'x-amz-sdk-checksum-algorithm') ??
    headerOrQuery(context, 'x-amz-checksum-algorithm');
  const algorithm = requested === undefined ? supplied[0] : checksumAlgorithm(requested);
  if (requested !== undefined && algorithm === undefined) {
    throw new S3Error('NotImplemented', 'The checksum algorithm is not supported');
  }
  if (supplied.length > 1 || algorithm !== undefined && supplied[0] !== undefined && supplied[0] !== algorithm) {
    throw new S3Error('InvalidRequest', 'Conflicting checksum algorithms');
  }
  return algorithm;
}

export function requestedChecksumType(context: RequestContext): 'FULL_OBJECT' | 'COMPOSITE' | undefined {
  const value = headerOrQuery(context, 'x-amz-checksum-type');
  if (value !== undefined && value !== 'FULL_OBJECT' && value !== 'COMPOSITE') {
    throw new S3Error('InvalidArgument', 'Invalid checksum type');
  }
  return value;
}

export function suppliedChecksum(context: RequestContext): { algorithm: ChecksumAlgorithm; value: string } | undefined {
  const algorithm = requestedChecksum(context);
  if (!algorithm) return;
  const value = headerOrQuery(context, 'x-amz-checksum-' + algorithm);
  return value === undefined ? undefined : { algorithm, value };
}

export function checksumResponse(info: { readonly checksums?: Readonly<Partial<Record<ChecksumAlgorithm, string>>>; readonly checksumType?: string }): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [algorithm, value] of Object.entries(info.checksums ?? {})) result['x-amz-checksum-' + algorithm] = value;
  if (info.checksumType) result['x-amz-checksum-type'] = info.checksumType;
  return result;
}

export function xmlResponse(context: RequestContext, root: string, contents: string, status = 200): void {
  const value = xmlDocument(root, contents, true);
  context.response.writeHead(status, { 'content-type': 'application/xml', 'content-length': Buffer.byteLength(value) });
  context.response.end(value);
}

export function emptyResponse(context: RequestContext, status = 200): void {
  context.response.writeHead(status);
  context.response.end();
}

export function ownerXml(context: RequestContext): string {
  return '<Owner>' + xmlElement('ID', context.ownerId) + xmlElement('DisplayName', 'owner') + '</Owner>';
}

export function objectMetadata(context: RequestContext): ObjectMetadata {
  const header = (name: string) => requestHeader(context.headers, name);
  const metadata: Record<string, string> = Object.create(null) as Record<string, string>;
  const add = (name: string, value: string) => {
    const key = name.slice('x-amz-meta-'.length).toLowerCase();
    if (!key || !/^[a-z0-9_-]+$/u.test(key) || /[\r\n\0]/u.test(value)) {
      throw new S3Error('InvalidArgument', 'Invalid object metadata');
    }
    if (metadata[key] !== undefined && metadata[key] !== value) {
      throw new S3Error('InvalidRequest', 'Conflicting object metadata');
    }
    metadata[key] = value;
  };
  for (const name of Object.keys(context.headers)) {
    if (name.toLowerCase().startsWith('x-amz-meta-')) {
      const value = header(name.toLowerCase());
      if (value !== undefined) add(name.toLowerCase(), value);
    }
  }
  for (const { name, value } of context.target.query) {
    if (name.toLowerCase().startsWith('x-amz-meta-')) add(name.toLowerCase(), value);
  }
  if (Object.entries(metadata).reduce((size, [key, value]) => size + Buffer.byteLength(key + value), 0) > 2048) {
    throw new S3Error('InvalidArgument', 'Object metadata exceeds 2 KiB');
  }
  const encoding = header('content-encoding')?.split(',')
    .map((value) => value.trim()).filter((value) => value.toLowerCase() !== 'aws-chunked').join(',');
  const values = {
    contentType: header('content-type'), contentEncoding: encoding || undefined,
    contentDisposition: header('content-disposition'), contentLanguage: header('content-language'),
    cacheControl: header('cache-control'), expires: header('expires'),
  };
  return { userMetadata: metadata, ...Object.fromEntries(Object.entries(values).filter(([, value]) => value !== undefined)) };
}

export function checkUnsupportedObjectOptions(context: RequestContext): void {
  const header = (name: string) => requestHeader(context.headers, name);
  const unsupported = [
    'x-amz-server-side-encryption', 'x-amz-server-side-encryption-aws-kms-key-id',
    'x-amz-server-side-encryption-context', 'x-amz-server-side-encryption-bucket-key-enabled',
    'x-amz-server-side-encryption-customer-algorithm', 'x-amz-server-side-encryption-customer-key',
    'x-amz-server-side-encryption-customer-key-md5', 'x-amz-copy-source-server-side-encryption-customer-algorithm',
    'x-amz-copy-source-server-side-encryption-customer-key', 'x-amz-copy-source-server-side-encryption-customer-key-md5',
    'x-amz-tagging', 'x-amz-object-lock-mode', 'x-amz-object-lock-retain-until-date',
    'x-amz-object-lock-legal-hold', 'x-amz-website-redirect-location',
    'x-amz-grant-read', 'x-amz-grant-write-acp', 'x-amz-grant-read-acp', 'x-amz-grant-full-control',
  ];
  if (unsupported.some((name) => headerOrQuery(context, name) !== undefined) ||
    header('x-amz-acl') !== undefined && header('x-amz-acl') !== 'private' ||
    header('x-amz-storage-class') !== undefined && header('x-amz-storage-class') !== 'STANDARD') {
    throw new S3Error('NotImplemented', 'The requested object option is not supported');
  }
}

export function checkUnsupportedRequestOptions(context: RequestContext): void {
  for (const name of ['x-amz-expected-bucket-owner', 'x-amz-source-expected-bucket-owner', 'x-amz-request-payer']) {
    if (headerOrQuery(context, name) !== undefined) {
      throw new S3Error('NotImplemented', 'The requested account option is not supported');
    }
  }
}
