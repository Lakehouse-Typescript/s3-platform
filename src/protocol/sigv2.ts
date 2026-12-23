import { createHmac, timingSafeEqual } from 'node:crypto';
import { S3Error } from './errors.js';
import { queryValue, type RequestHeaders, type RequestTarget } from './request.js';
import { resolveAccessKey, unsignedPayload, type S3Credential, type SignatureOptions, type VerifiedSignature } from './sigv4.js';

/** Query parameters that are part of the signed resource, in the order AWS documents them. */
const signedSubresources = new Set([
  'accelerate', 'acl', 'analytics', 'cors', 'delete', 'encryption', 'intelligent-tiering', 'inventory', 'legal-hold', 'lifecycle', 'location',
  'logging', 'metrics', 'notification', 'object-lock', 'ownershipControls', 'partNumber', 'policy', 'policyStatus',
  'publicAccessBlock', 'replication', 'requestPayment', 'restore', 'retention', 'tagging', 'torrent', 'uploadId', 'uploads',
  'versionId', 'versioning', 'versions', 'website', 'select', 'select-type', 'attributes',
  'response-content-type', 'response-content-language', 'response-expires', 'response-cache-control',
  'response-content-disposition', 'response-content-encoding',
]);

export function signV2(secret: string, value: string): string {
  return createHmac('sha1', secret).update(value).digest('base64');
}

export function equalSignatureV2(expected: string, supplied: string): boolean {
  const left = Buffer.from(expected, 'base64');
  const right = Buffer.from(supplied, 'base64');
  return left.length === right.length && timingSafeEqual(left, right);
}

function canonicalResource(target: RequestTarget, path: string, virtualBucket: string | undefined): string {
  const parameters = target.query.filter(({ name }) => signedSubresources.has(name))
    .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
    .map(({ name, value }) => value === '' ? name : `${name}=${value}`);
  return (virtualBucket === undefined ? '' : '/' + virtualBucket) + path + (parameters.length ? '?' + parameters.join('&') : '');
}

export function isSignatureV2(target: RequestTarget, headers: RequestHeaders): boolean {
  return (headers.get('authorization')?.startsWith('AWS ') ?? false) ||
    queryValue(target, 'AWSAccessKeyId') !== undefined && queryValue(target, 'Signature') !== undefined;
}

/** Verifies the legacy HMAC-SHA1 scheme. It covers neither the payload nor most query parameters. */
export async function verifySignatureV2<T extends S3Credential>(
  method: string, target: RequestTarget, headers: RequestHeaders, options: SignatureOptions<T>, virtualBucket?: string,
): Promise<VerifiedSignature<T>> {
  const authorization = headers.get('authorization');
  const now = (options.now ?? Date.now)();
  let accessKeyId: string;
  let signature: string;
  let date: string;
  let signedAt = now;
  if (authorization?.startsWith('AWS ')) {
    const match = /^AWS ([^:\s]+):([A-Za-z0-9+/=]+)$/u.exec(authorization);
    if (!match) throw new S3Error('InvalidArgument', 'AWS authorization header is invalid. Expected AwsAccessKeyId:signature');
    [, accessKeyId, signature] = match as unknown as [string, string, string];
    const amzDate = headers.get('x-amz-date');
    date = amzDate === undefined ? headers.get('date') ?? '' : '';
    signedAt = Date.parse(amzDate ?? date);
    if (!(signedAt >= 0)) {
      throw new S3Error('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header');
    }
    if (Math.abs(now - signedAt) > (options.clockSkewMs ?? 15 * 60 * 1000)) {
      throw new S3Error('RequestTimeTooSkewed', 'The difference between the request time and the current time is too large.');
    }
  } else {
    accessKeyId = queryValue(target, 'AWSAccessKeyId')!;
    signature = queryValue(target, 'Signature')!;
    date = queryValue(target, 'Expires') ?? '';
    if (!/^\d+$/u.test(date)) throw new S3Error('AccessDenied', 'Invalid date (should be seconds since epoch)');
    if (Number(date) * 1000 < now) throw new S3Error('AccessDenied', 'Request has expired');
  }
  const token = headers.get('x-amz-security-token') ?? queryValue(target, 'x-amz-security-token');
  const credential = await resolveAccessKey(accessKeyId, token, options.resolveCredential);
  // A presigned URL carries headers as query parameters, and signs them like headers.
  const signed = new Map([...headers.names()].map((name) => [name, headers.all(name)!]));
  if (authorization === undefined) {
    for (const { name, value } of target.query) {
      const lower = name.toLowerCase();
      if (/^(?:x-amz-.+|content-type|content-md5)$/u.test(lower) && !signed.has(lower)) signed.set(lower, [value]);
    }
  }
  const amazonHeaders = [...signed.keys()].filter((name) => name.startsWith('x-amz-')).sort()
    .map((name) => `${name}:${signed.get(name)!.map((value) => value.trim().replace(/\s+/gu, ' ')).join(',')}\n`).join('');
  const matches = (path: string) => equalSignatureV2(signV2(credential.secretAccessKey, [
    method, signed.get('content-md5')?.[0] ?? '', signed.get('content-type')?.[0] ?? '', date, amazonHeaders + canonicalResource(target, path, virtualBucket),
  ].join('\n')), signature);
  // Some clients sign "/bucket/" although they send "/bucket".
  if (!matches(target.path) && !(/^\/[^/]+$/u.test(target.path) && matches(target.path + '/'))) {
    throw new S3Error('SignatureDoesNotMatch',
      'The request signature we calculated does not match the signature you provided. Check your key and signing method.');
  }
  return {
    accessKeyId, credential, signedAt, service: 's3', payloadHash: headers.get('x-amz-content-sha256') ?? unsignedPayload,
    type: authorization === undefined ? 'REST-QUERY-STRING' : 'REST-HEADER', version: 'AWS', seedSignature: '',
    verifyChunk: () => false, verifyTrailer: () => false,
  };
}
