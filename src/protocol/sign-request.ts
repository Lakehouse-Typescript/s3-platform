import { createHash, createHmac } from 'node:crypto';
import { awsEncode, canonicalQuery } from './request.js';
import { signingKey } from './sigv4.js';

/** An access key that signs requests to another server. */
export interface SigningCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

export interface UnsignedRequest {
  readonly method: string;
  /** Host with the port, unless it is the usual one. */
  readonly host: string;
  /** The path before encoding. */
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly headers?: Readonly<Record<string, string>>;
  /** SHA-256 of the body in hex, or UNSIGNED-PAYLOAD. */
  readonly payloadHash: string;
}

/** Signs a request with Signature Version 4. Gives the target for the request line and all headers. */
export function signRequest(
  { method, host, path, query = {}, headers = {}, payloadHash }: UnsignedRequest, credentials: SigningCredentials, region: string, at = new Date(),
): { readonly target: string; readonly headers: Record<string, string> } {
  const timestamp = at.toISOString().replace(/[-:]|\.\d{3}/gu, '');
  const date = timestamp.slice(0, 8);
  const encodedPath = path.split('/').map(awsEncode).join('/');
  const parameters = canonicalQuery({ path, query: Object.entries(query).map(([name, value]) => ({ name, value })) });
  const all: Record<string, string> = {
    ...headers, host, 'x-amz-date': timestamp, 'x-amz-content-sha256': payloadHash,
    ...(credentials.sessionToken === undefined ? {} : { 'x-amz-security-token': credentials.sessionToken }),
  };
  const names = Object.keys(all).sort();
  const canonicalHeaders = names.map((name) => `${name}:${all[name]!.trim().replace(/\s+/gu, ' ')}\n`).join('');
  // Header values hold one character per byte, and the signature covers the bytes.
  const signed = Buffer.from(canonicalHeaders, 'latin1').toString('utf8');
  const request = [method, encodedPath, parameters, signed, names.join(';'), payloadHash].join('\n');
  const scope = `${date}/${region}/s3/aws4_request`;
  const text = ['AWS4-HMAC-SHA256', timestamp, scope, createHash('sha256').update(request).digest('hex')].join('\n');
  const signature = createHmac('sha256', signingKey(credentials.secretAccessKey, date, region, 's3')).update(text).digest('hex');
  return {
    target: encodedPath + (parameters ? '?' + parameters : ''),
    headers: { ...all, authorization: `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope},SignedHeaders=${names.join(';')},Signature=${signature}` },
  };
}
