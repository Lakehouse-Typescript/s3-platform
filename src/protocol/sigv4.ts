import { createHash, createHmac, hash, timingSafeEqual } from 'node:crypto';
import { S3Error } from './errors.js';
import { canonicalPath, canonicalQuery, queryValue, type RequestHeaders, type RequestTarget } from './request.js';

/** The secret of an access key. */
export interface S3Credential {
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

/** Finds the secret of an access key. Returns undefined for a key that does not exist. */
export type CredentialResolver<T extends S3Credential = S3Credential> =
  (accessKeyId: string, sessionToken?: string) => T | undefined | Promise<T | undefined>;

/** Settings for checking signatures. */
export interface SignatureOptions<T extends S3Credential = S3Credential> {
  readonly region: string;
  readonly resolveCredential: CredentialResolver<T>;
  readonly now?: () => number;
  readonly clockSkewMs?: number;
}

/** Where a request carried its signature. */
export type AuthenticationType = 'REST-HEADER' | 'REST-QUERY-STRING' | 'POST';

/** A signature that was checked, with what is needed to check the body. */
export interface VerifiedSignature<T extends S3Credential = S3Credential> {
  readonly accessKeyId: string;
  readonly credential: T;
  readonly type: AuthenticationType;
  readonly version: 'AWS4-HMAC-SHA256' | 'AWS';
  /** The claimed payload hash, or the marker for an unsigned or streamed payload. */
  readonly payloadHash: string;
  readonly signedAt: number;
  readonly service: string;
  readonly seedSignature: string;
  verifyChunk(previousSignature: string, chunkHash: string, signature: string): boolean;
  verifyTrailer(previousSignature: string, trailerHash: string, signature: string): boolean;
}

export const emptySha256 = createHash('sha256').update('').digest('hex');
export const unsignedPayload = 'UNSIGNED-PAYLOAD';
const algorithmName = 'AWS4-HMAC-SHA256';
const maxPresignedSeconds = 604_800;
const payloadMarkers = new Set([
  unsignedPayload, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER',
  'STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER',
]);

function hmac(key: string | Buffer, value: string): Buffer {
  return createHmac('sha256', key).update(value).digest();
}

const signingKeys = new Map<string, Buffer>();

/** Derived keys stay valid for a day, so keep recent ones instead of repeating four HMACs per request. */
export function signingKey(secret: string, date: string, region: string, service: string): Buffer {
  const id = `${date}\0${region}\0${service}\0${secret}`;
  const cached = signingKeys.get(id);
  if (cached) return cached;
  const key = hmac(hmac(hmac(hmac('AWS4' + secret, date), region), service), 'aws4_request');
  if (signingKeys.size >= 1024) signingKeys.delete(signingKeys.keys().next().value!);
  signingKeys.set(id, key);
  return key;
}

function equalHex(expected: Buffer, supplied: string): boolean {
  return /^[a-fA-F0-9]{64}$/u.test(supplied) && timingSafeEqual(expected, Buffer.from(supplied, 'hex'));
}

export function equalSecret(left: string, right: string): boolean {
  const digest = (value: string) => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(left), digest(right));
}

function parseTimestamp(value: string, fail: () => never): number {
  const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/u.exec(value);
  if (!match) return fail();
  const [, year, month, day, hour, minute, second] = match;
  const time = Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  return Number.isFinite(time) ? time : fail();
}

function headerFailure(message: string): never {
  throw new S3Error('AuthorizationHeaderMalformed', `The authorization header is malformed; ${message}`);
}

function queryFailure(message: string): never {
  throw new S3Error('AuthorizationQueryParametersError', message);
}

interface SignatureFields {
  readonly credential: string;
  readonly signedHeaders: string;
  readonly signature: string;
}

function authorizationFields(value: string): SignatureFields {
  const match = /^AWS4-HMAC-SHA256\s+(.+)$/u.exec(value);
  if (!match) {
    if (/^AWS4-/u.test(value)) return headerFailure('only AWS4-HMAC-SHA256 is supported.');
    throw new S3Error('InvalidArgument', 'Unsupported Authorization Type', {
      details: { ArgumentName: 'Authorization' },
    });
  }
  const fields = new Map<string, string>();
  for (const entry of match[1]!.split(',')) {
    const separator = entry.indexOf('=');
    if (separator < 1) return headerFailure('a component has no value.');
    const name = entry.slice(0, separator).trim();
    if (fields.has(name)) return headerFailure(`${name} appears more than once.`);
    fields.set(name, entry.slice(separator + 1).trim());
  }
  const [credential, signedHeaders, signature] = ['Credential', 'SignedHeaders', 'Signature'].map((name) => fields.get(name));
  if (!credential || !signedHeaders || !signature || fields.size !== 3) {
    return headerFailure('the authorization component Credential, SignedHeaders or Signature is missing.');
  }
  return { credential, signedHeaders, signature };
}

export interface CredentialScope {
  readonly accessKeyId: string;
  readonly date: string;
  readonly region: string;
  readonly service: string;
  readonly scope: string;
}

export function parseCredentialScope(
  value: string, region: string, services: readonly string[], fail: (message: string) => never,
): CredentialScope {
  const match = /^([^/\s]{1,128})\/(\d{8})\/([A-Za-z0-9-]+)\/([a-z0-9-]+)\/aws4_request$/u.exec(value);
  if (!match) return fail('the Credential is mal-formed; expecting "<YOUR-AKID>/YYYYMMDD/REGION/SERVICE/aws4_request".');
  const [, accessKeyId, date, scopeRegion, service] = match as unknown as [string, string, string, string, string];
  if (!services.includes(service)) return fail(`incorrect service "${service}". This endpoint belongs to "${services[0]}".`);
  if (scopeRegion !== region && !(service !== 's3' && scopeRegion === 'us-east-1')) {
    throw new S3Error('AuthorizationHeaderMalformed',
      `The authorization header is malformed; the region '${scopeRegion}' is wrong; expecting '${region}'`,
      { details: { Region: region }, headers: { 'x-amz-bucket-region': region } });
  }
  return { accessKeyId, date, region: scopeRegion, service, scope: `${date}/${scopeRegion}/${service}/aws4_request` };
}

/** Resolves an access key and checks the session token that must accompany temporary credentials. */
export async function resolveAccessKey<T extends S3Credential>(
  accessKeyId: string, token: string | undefined, resolve: CredentialResolver<T>,
): Promise<T> {
  const credential = await resolve(accessKeyId, token);
  if (!credential) {
    throw new S3Error('InvalidAccessKeyId', 'The AWS Access Key Id you provided does not exist in our records.',
      { details: { AWSAccessKeyId: accessKeyId } });
  }
  const matches = credential.sessionToken === undefined
    ? token === undefined : token !== undefined && equalSecret(token, credential.sessionToken);
  if (!matches) throw new S3Error('InvalidToken', 'The provided token is malformed or otherwise invalid.');
  return credential;
}

export function isSignatureV4(target: RequestTarget, headers: RequestHeaders): boolean {
  return queryValue(target, 'X-Amz-Algorithm') !== undefined || (headers.get('authorization')?.startsWith('AWS4') ?? false);
}

/** The complete body of a request to a service that has the signature cover it. */
export interface SignedBody {
  readonly content: Uint8Array;
  /** Accept a client that leaves the body out of its signature, because something else protects it. */
  readonly maybeUnsigned?: boolean;
}

/**
 * Verifies a header or presigned signature. S3 clients declare the payload hash in a
 * header, which the body reader checks later. Other services sign the hash without
 * sending it, so their callers must pass the complete body here.
 */
export async function verifySignatureV4<T extends S3Credential>(
  method: string, target: RequestTarget, headers: RequestHeaders, options: SignatureOptions<T>,
  services: readonly string[] = ['s3'], body?: SignedBody,
): Promise<VerifiedSignature<T>> {
  const authorization = headers.get('authorization');
  const presigned = queryValue(target, 'X-Amz-Algorithm');
  if (authorization !== undefined && presigned !== undefined) {
    throw new S3Error('InvalidArgument', 'Only one auth mechanism allowed; only the X-Amz-Algorithm query parameter, ' +
      'Signature query string parameter or the Authorization header should be specified');
  }
  const fail: (message: string) => never = presigned === undefined ? headerFailure : queryFailure;
  let fields: SignatureFields;
  let timestamp: string | undefined;
  if (presigned === undefined) {
    fields = authorizationFields(authorization ?? '');
    timestamp = headers.get('x-amz-date');
    if (timestamp === undefined) {
      const date = headers.get('date');
      const parsed = date === undefined ? NaN : Date.parse(date);
      if (!Number.isFinite(parsed)) {
        throw new S3Error('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header');
      }
      timestamp = new Date(parsed).toISOString().replace(/[-:]|\.\d{3}/gu, '');
    }
  } else {
    if (presigned !== algorithmName) return queryFailure('X-Amz-Algorithm only supports "AWS4-HMAC-SHA256"');
    const [credential, signedHeaders, signature] = ['X-Amz-Credential', 'X-Amz-SignedHeaders', 'X-Amz-Signature']
      .map((name) => queryValue(target, name));
    timestamp = queryValue(target, 'X-Amz-Date');
    if (!credential || !signedHeaders || !signature || !timestamp || queryValue(target, 'X-Amz-Expires') === undefined) {
      return queryFailure('Query-string authentication version 4 requires the X-Amz-Algorithm, X-Amz-Credential, ' +
        'X-Amz-Signature, X-Amz-Date, X-Amz-SignedHeaders, and X-Amz-Expires parameters.');
    }
    fields = { credential, signedHeaders, signature };
  }
  const scope = parseCredentialScope(fields.credential, options.region, services, fail);
  const signedAt = parseTimestamp(timestamp, () => {
    if (presigned !== undefined) return queryFailure('X-Amz-Date must be in the ISO8601 Long Format "yyyyMMdd\'T\'HHmmss\'Z\'"');
    throw new S3Error('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header');
  });
  if (scope.date !== timestamp.slice(0, 8)) fail(`Invalid credential date "${scope.date}". This date is not the same as X-Amz-Date.`);
  const now = (options.now ?? Date.now)();
  const skew = options.clockSkewMs ?? 15 * 60 * 1000;
  if (presigned !== undefined) {
    const expires = queryValue(target, 'X-Amz-Expires')!;
    if (!/^-?\d+$/u.test(expires)) queryFailure('X-Amz-Expires should be a number');
    if (Number(expires) < 0) queryFailure('X-Amz-Expires must be non-negative');
    if (Number(expires) > maxPresignedSeconds) {
      queryFailure('X-Amz-Expires must be less than a week (in seconds); that is, the given X-Amz-Expires must be less than 604800 seconds');
    }
    if (signedAt > now + skew) throw new S3Error('AccessDenied', 'Request is not yet valid');
    if (now >= signedAt + Number(expires) * 1000) {
      throw new S3Error('AccessDenied', 'Request has expired', {
        details: { 'X-Amz-Expires': expires, Expires: new Date(signedAt + Number(expires) * 1000).toISOString(),
          ServerTime: new Date(now).toISOString() },
      });
    }
  } else if (Math.abs(now - signedAt) > skew) {
    throw new S3Error('RequestTimeTooSkewed', 'The difference between the request time and the current time is too large.', {
      details: { RequestTime: timestamp, ServerTime: new Date(now).toISOString(), MaxAllowedSkewMilliseconds: skew },
    });
  }
  const names = fields.signedHeaders.split(';');
  if (!names.includes('host') || names.some((name) => !/^[a-z0-9!#$%&'*+.^_`|~-]+$/u.test(name))) {
    fail('the SignedHeaders component must list lowercase header names, including host.');
  }
  for (const name of headers.names()) {
    const meaningful = name.startsWith('x-amz-') && name !== 'x-amz-content-sha256' && name !== 'x-amz-user-agent' || name.startsWith('x-s3-platform-');
    if (meaningful && !names.includes(name)) {
      throw new S3Error('AccessDenied', 'There were headers present in the request which were not signed',
        { details: { HeadersNotSigned: name } });
    }
  }
  const bodyHash = body && hash('sha256', body.content, 'hex');
  const payloadHash = headers.get('x-amz-content-sha256') ?? bodyHash ??
    (presigned === undefined ? undefined : queryValue(target, 'X-Amz-Content-Sha256') ?? unsignedPayload);
  if (payloadHash === undefined) {
    throw new S3Error('InvalidRequest', 'Missing required header for this request: x-amz-content-sha256');
  }
  if (!/^[a-fA-F0-9]{64}$/u.test(payloadHash) && !payloadMarkers.has(payloadHash)) {
    throw new S3Error('InvalidArgument', 'x-amz-content-sha256 must be UNSIGNED-PAYLOAD, STREAMING-UNSIGNED-PAYLOAD-TRAILER, ' +
      'STREAMING-AWS4-HMAC-SHA256-PAYLOAD, STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER or a valid sha256 value.',
    { details: { ArgumentName: 'x-amz-content-sha256', ArgumentValue: payloadHash } });
  }
  if (bodyHash !== undefined && payloadHash === unsignedPayload && !body!.maybeUnsigned) {
    throw new S3Error('AccessDenied', `Calls to ${scope.service} must sign their body, unless the connection is encrypted`);
  }
  if (bodyHash !== undefined && payloadHash !== unsignedPayload && payloadHash.toLowerCase() !== bodyHash) {
    throw new S3Error('XAmzContentSHA256Mismatch', "The provided 'x-amz-content-sha256' header does not match what was computed.");
  }
  const token = headers.get('x-amz-security-token') ?? queryValue(target, 'X-Amz-Security-Token');
  const credential = await resolveAccessKey(scope.accessKeyId, token, options.resolveCredential);
  const canonicalHeaders = names.map((name) =>
    `${name}:${(headers.all(name) ?? ['']).map((value) => value.trim().replace(/\s+/gu, ' ')).join(',')}\n`).join('');
  // Header values hold one character per byte, so this restores the bytes that the client sent.
  const sentHeaders = Buffer.from(canonicalHeaders, 'latin1').toString('utf8');
  const key = signingKey(credential.secretAccessKey, scope.date, scope.region, scope.service);
  const queryString = canonicalQuery(target, presigned !== undefined);
  const stringToSign = (path: string, signedHeaders = sentHeaders) => [algorithmName, timestamp, scope.scope,
    hash('sha256', [method, path, queryString, signedHeaders, fields.signedHeaders, payloadHash].join('\n'), 'hex')].join('\n');
  const encoded = canonicalPath(target.path);
  const matches = equalHex(hmac(key, stringToSign(encoded)), fields.signature) ||
    // Some clients sign the path exactly as they send it, without S3's encoding rules.
    encoded !== target.path && equalHex(hmac(key, stringToSign(target.path)), fields.signature) ||
    // Others sign header values as UTF-8 but send them as Latin-1.
    sentHeaders !== canonicalHeaders && equalHex(hmac(key, stringToSign(encoded, canonicalHeaders)), fields.signature);
  if (!matches) {
    throw new S3Error('SignatureDoesNotMatch',
      'The request signature we calculated does not match the signature you provided. Check your key and signing method.', {
        details: { AWSAccessKeyId: scope.accessKeyId, SignatureProvided: fields.signature, StringToSign: stringToSign(encoded) },
      });
  }
  const chunk = (label: string, values: readonly string[], signature: string) =>
    equalHex(hmac(key, [label, timestamp, scope.scope, ...values].join('\n')), signature);
  return {
    accessKeyId: scope.accessKeyId, credential, payloadHash, signedAt, service: scope.service,
    type: presigned === undefined ? 'REST-HEADER' : 'REST-QUERY-STRING', version: algorithmName,
    seedSignature: fields.signature.toLowerCase(),
    verifyChunk: (previous, chunkHash, signature) =>
      chunk('AWS4-HMAC-SHA256-PAYLOAD', [previous, emptySha256, chunkHash], signature),
    verifyTrailer: (previous, trailerHash, signature) =>
      chunk('AWS4-HMAC-SHA256-TRAILER', [previous, trailerHash], signature),
  };
}
