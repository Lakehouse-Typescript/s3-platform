import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { S3Error } from './errors.js';
import { canonicalQuery, queryValue, type RequestTarget } from './request.js';

export type RequestHeaders = Readonly<Record<string, string | readonly string[] | undefined>>;

export interface S3Credential {
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

export interface SignatureOptions {
  readonly region: string;
  readonly resolveCredential: (accessKeyId: string) =>
    S3Credential | undefined | Promise<S3Credential | undefined>;
  readonly now?: () => number;
  readonly clockSkewMs?: number;
}

export interface VerifiedSignature {
  readonly accessKeyId: string;
  readonly payloadHash: string;
  readonly seedSignature: string;
  verifyChunk(previousSignature: string, chunkHash: string, signature: string): boolean;
  verifyTrailer(previousSignature: string, trailerHash: string, signature: string): boolean;
}

export const emptySha256 = createHash('sha256').update('').digest('hex');

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function hmac(key: string | Buffer, value: string): Buffer {
  return createHmac('sha256', key).update(value).digest();
}

function equalHex(expected: Buffer, supplied: string): boolean {
  return /^[a-fA-F0-9]{64}$/u.test(supplied) &&
    timingSafeEqual(expected, Buffer.from(supplied, 'hex'));
}

function equalSecret(left: string, right: string): boolean {
  const digest = (value: string) => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(left), digest(right));
}

function normalizeHeaders(input: RequestHeaders): Map<string, string[]> {
  const result = new Map<string, string[]>();
  for (const [name, value] of Object.entries(input)) {
    if (value === undefined) continue;
    const key = name.toLowerCase();
    const values = typeof value === 'string' ? [value] : [...value];
    result.set(key, [...(result.get(key) ?? []), ...values]);
  }
  return result;
}

function singleHeader(headers: Map<string, string[]>, name: string): string | undefined {
  const values = headers.get(name);
  if (values && values.length !== 1) {
    throw new S3Error('InvalidRequest', `Duplicate ${name} header`);
  }
  return values?.[0];
}

function authFailure(): never {
  throw new S3Error('SignatureDoesNotMatch', 'The request signature does not match');
}

function parseTimestamp(value: string): number {
  const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/u.exec(value);
  if (!match) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Invalid signing date');
  }
  const [, year, month, day, hour, minute, second] = match;
  const date = new Date(`${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  if (!Number.isFinite(date.getTime()) ||
    date.toISOString().replace(/[-:]/gu, '').replace('.000', '') !== value) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Invalid signing date');
  }
  return date.getTime();
}

function authorizationFields(value: string): Map<string, string> {
  const match = /^AWS4-HMAC-SHA256\s+(.+)$/u.exec(value);
  if (!match) {
    throw new S3Error('AccessDenied', 'AWS Signature Version 4 is required');
  }
  const fields = new Map<string, string>();
  for (const entry of match[1]!.split(',')) {
    const separator = entry.indexOf('=');
    if (separator < 1) {
      throw new S3Error('AuthorizationHeaderMalformed', 'Invalid authorization header');
    }
    const name = entry.slice(0, separator).trim();
    if (fields.has(name)) {
      throw new S3Error('AuthorizationHeaderMalformed', 'Duplicate authorization field');
    }
    fields.set(name, entry.slice(separator + 1).trim());
  }
  if (fields.size !== 3 || !fields.has('Credential') ||
    !fields.has('SignedHeaders') || !fields.has('Signature')) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Incomplete authorization header');
  }
  return fields;
}

export async function verifySignatureV4(
  method: string,
  target: RequestTarget,
  inputHeaders: RequestHeaders,
  options: SignatureOptions,
): Promise<VerifiedSignature> {
  const headers = normalizeHeaders(inputHeaders);
  const authorization = singleHeader(headers, 'authorization');
  const presigned = queryValue(target, 'X-Amz-Algorithm') !== undefined;
  if (authorization && presigned) {
    throw new S3Error('InvalidRequest', 'Multiple authentication methods');
  }
  if (!authorization && !presigned) {
    throw new S3Error('AccessDenied', 'AWS Signature Version 4 is required');
  }
  const fields = authorization ? authorizationFields(authorization) : undefined;
  const algorithm = presigned ? queryValue(target, 'X-Amz-Algorithm') : 'AWS4-HMAC-SHA256';
  const credential = fields?.get('Credential') ?? queryValue(target, 'X-Amz-Credential');
  const signedHeaders = fields?.get('SignedHeaders') ?? queryValue(target, 'X-Amz-SignedHeaders');
  const signature = fields?.get('Signature') ?? queryValue(target, 'X-Amz-Signature');
  const timestamp = presigned
    ? queryValue(target, 'X-Amz-Date')
    : singleHeader(headers, 'x-amz-date');
  if (algorithm !== 'AWS4-HMAC-SHA256' || !credential || !signedHeaders ||
    !signature || !timestamp || !/^[a-fA-F0-9]{64}$/u.test(signature)) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Incomplete signature parameters');
  }
  const scope = /^([A-Za-z0-9_-]{1,128})\/(\d{8})\/([a-z0-9-]+)\/s3\/aws4_request$/u.exec(credential);
  if (!scope || scope[2] !== timestamp.slice(0, 8) || scope[3] !== options.region) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Invalid credential scope');
  }
  const signedAt = parseTimestamp(timestamp);
  const now = (options.now ?? Date.now)();
  const skew = options.clockSkewMs ?? 15 * 60 * 1000;
  if (presigned) {
    const expires = queryValue(target, 'X-Amz-Expires');
    if (!expires || !/^\d+$/u.test(expires) || Number(expires) < 1 || Number(expires) > 604800) {
      throw new S3Error('AuthorizationHeaderMalformed', 'Invalid presigned URL expiry');
    }
    if (signedAt > now + skew || now > signedAt + Number(expires) * 1000) {
      throw new S3Error('AccessDenied', 'The presigned URL is outside its validity period');
    }
  } else if (Math.abs(now - signedAt) > skew) {
    throw new S3Error('RequestTimeTooSkewed', 'The request time is too far from the server time');
  }
  const names = signedHeaders.split(';');
  if (!names.includes('host') || names.some((name, index) =>
    !/^[a-z0-9!#$%&'*+.^_`|~-]+$/u.test(name) || name === 'authorization' ||
    (index > 0 && name <= names[index - 1]!))) {
    throw new S3Error('AuthorizationHeaderMalformed', 'Invalid signed headers');
  }
  if (!presigned && !names.includes('x-amz-date')) {
    throw new S3Error('AuthorizationHeaderMalformed', 'The signing date must be signed');
  }
  for (const name of headers.keys()) {
    if (name.startsWith('x-amz-') && name !== 'x-amz-content-sha256' &&
      name !== 'x-amz-user-agent' && !names.includes(name)) {
      throw new S3Error('AuthorizationHeaderMalformed', 'An Amazon request header is not signed');
    }
  }
  const canonicalHeaders = names.map((name) => {
    const values = headers.get(name);
    if (!values?.length) authFailure();
    return name + ':' + values.map((value) => value.trim().replace(/\s+/gu, ' ')).join(',') + '\n';
  }).join('');
  const payloadHash = singleHeader(headers, 'x-amz-content-sha256') ??
    (presigned ? queryValue(target, 'X-Amz-Content-Sha256') ?? 'UNSIGNED-PAYLOAD' : undefined);
  if (!payloadHash || !(
    /^[a-fA-F0-9]{64}$/u.test(payloadHash) ||
    ['UNSIGNED-PAYLOAD', 'STREAMING-UNSIGNED-PAYLOAD-TRAILER',
      'STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER']
      .includes(payloadHash)
  )) {
    throw new S3Error('InvalidRequest', 'Unsupported or missing payload hash');
  }
  const credentialValue = await options.resolveCredential(scope[1]!);
  if (!credentialValue) {
    throw new S3Error('InvalidAccessKeyId', 'The access key does not exist');
  }
  const headerToken = singleHeader(headers, 'x-amz-security-token');
  const queryToken = queryValue(target, 'X-Amz-Security-Token');
  if (headerToken !== undefined && queryToken !== undefined) {
    throw new S3Error('InvalidToken', 'Multiple security tokens');
  }
  const token = headerToken ?? queryToken;
  if (credentialValue.sessionToken === undefined
    ? token !== undefined
    : token === undefined || !equalSecret(token, credentialValue.sessionToken)) {
    throw new S3Error('InvalidToken', 'The security token is invalid');
  }
  const canonicalRequest = [
    method, target.path, canonicalQuery(target, presigned), canonicalHeaders,
    signedHeaders, payloadHash,
  ].join('\n');
  const credentialScope = `${scope[2]}/${scope[3]}/s3/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', timestamp, credentialScope, sha256(canonicalRequest)].join('\n');
  const signingKey = hmac(hmac(hmac(hmac('AWS4' + credentialValue.secretAccessKey, scope[2]!), scope[3]!), 's3'), 'aws4_request');
  if (!equalHex(hmac(signingKey, stringToSign), signature)) authFailure();
  return {
    accessKeyId: scope[1]!,
    payloadHash,
    seedSignature: signature.toLowerCase(),
    verifyChunk(previousSignature, chunkHash, chunkSignature) {
      const value = ['AWS4-HMAC-SHA256-PAYLOAD', timestamp, credentialScope,
        previousSignature, emptySha256, chunkHash].join('\n');
      return equalHex(hmac(signingKey, value), chunkSignature);
    },
    verifyTrailer(previousSignature, trailerHash, trailerSignature) {
      const value = ['AWS4-HMAC-SHA256-TRAILER', timestamp, credentialScope,
        previousSignature, trailerHash].join('\n');
      return equalHex(hmac(signingKey, value), trailerSignature);
    },
  };
}
