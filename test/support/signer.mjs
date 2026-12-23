// A Signature Version 4 signer that shares no code with the server, so the two check each other.
import { createHash, createHmac } from 'node:crypto';

export const sha256 = (value) => createHash('sha256').update(value).digest('hex');
export const hmac = (key, value) => createHmac('sha256', key).update(value).digest();
export const encode = (value) => encodeURIComponent(value).replace(/[!'()*]/gu, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
export const stamp = (time) => new Date(time).toISOString().replace(/[-:]|\.\d{3}/gu, '');

export function signingKey(secret, date, region, service = 's3') {
  return hmac(hmac(hmac(hmac('AWS4' + secret, date), region), service), 'aws4_request');
}

function canonicalQuery(search) {
  return search.split('&').filter(Boolean).map((item) => {
    const [name, ...value] = item.split('=');
    return [name, value.join('=')].map((part) => encode(decodeURIComponent(part.replaceAll('+', ' '))));
  }).sort(([a, x], [b, y]) => a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0).map((pair) => pair.join('=')).join('&');
}

const canonicalPath = (path) => path.split('/').map((part) => encode(decodeURIComponent(part))).join('/');

/** Returns the headers to send, including the signature. */
export function sign({ method, path, headers = {}, body = '', credentials, region = 'us-east-1', service = 's3', now = Date.now(), payloadHash, signedHeaders }) {
  const [pathname, search = ''] = path.split('?');
  const all = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), String(value)]));
  all['x-amz-date'] ??= stamp(now);
  all['x-amz-content-sha256'] ??= payloadHash ?? sha256(body);
  if (credentials.sessionToken) all['x-amz-security-token'] ??= credentials.sessionToken;
  const names = (signedHeaders ?? Object.keys(all)).slice().sort();
  const date = all['x-amz-date'].slice(0, 8);
  const scope = `${date}/${region}/${service}/aws4_request`;
  const canonical = [method, canonicalPath(pathname), canonicalQuery(search),
    names.map((name) => `${name}:${(all[name] ?? '').replace(/[ \t]+/gu, ' ').replace(/^ | $/gu, '')}\n`).join(''), names.join(';'), all['x-amz-content-sha256']].join('\n');
  const key = signingKey(credentials.secretAccessKey, date, region, service);
  const signature = hmac(key, ['AWS4-HMAC-SHA256', all['x-amz-date'], scope, sha256(canonical)].join('\n')).toString('hex');
  all.authorization = `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}`;
  return { headers: all, signature, key, scope, timestamp: all['x-amz-date'] };
}

/** Returns the path with a presigned query string. */
export function presign({ method, path, host, credentials, region = 'us-east-1', now = Date.now(), expires = 60, headers = {}, query = {} }) {
  const [pathname, search = ''] = path.split('?');
  const timestamp = stamp(now);
  const scope = `${timestamp.slice(0, 8)}/${region}/s3/aws4_request`;
  const all = { host, ...headers };
  const names = Object.keys(all).sort();
  const parameters = { 'X-Amz-Algorithm': 'AWS4-HMAC-SHA256', 'X-Amz-Credential': `${credentials.accessKeyId}/${scope}`,
    'X-Amz-Date': timestamp, 'X-Amz-Expires': String(expires), 'X-Amz-SignedHeaders': names.join(';'),
    ...(credentials.sessionToken ? { 'X-Amz-Security-Token': credentials.sessionToken } : {}), ...query };
  const full = [search, ...Object.entries(parameters).map(([name, value]) => `${encode(name)}=${encode(value)}`)].filter(Boolean).join('&');
  const canonical = [method, canonicalPath(pathname), canonicalQuery(full), names.map((name) => `${name}:${all[name]}\n`).join(''),
    names.join(';'), 'UNSIGNED-PAYLOAD'].join('\n');
  const key = signingKey(credentials.secretAccessKey, timestamp.slice(0, 8), region);
  const signature = hmac(key, ['AWS4-HMAC-SHA256', timestamp, scope, sha256(canonical)].join('\n')).toString('hex');
  return `${pathname}?${full}&X-Amz-Signature=${signature}`;
}

/** Encodes a body in the aws-chunked format, signed when a signature from sign() is given. */
export function chunked(chunks, { signed, trailers = {}, corrupt } = {}) {
  let previous = signed?.signature;
  const empty = sha256('');
  const parts = [];
  const signature = (label, ...values) => hmac(signed.key, [label, signed.timestamp, signed.scope, previous, ...values].join('\n')).toString('hex');
  for (const [index, chunk] of [...chunks, Buffer.alloc(0)].entries()) {
    const bytes = Buffer.from(chunk);
    let extension = '';
    if (signed) {
      previous = signature('AWS4-HMAC-SHA256-PAYLOAD', empty, sha256(bytes));
      if (corrupt === index) previous = previous.replace(/^./u, (c) => c === '0' ? '1' : '0');
      extension = `;chunk-signature=${previous}`;
    }
    parts.push(Buffer.from(`${bytes.length.toString(16)}${extension}\r\n`), bytes);
    if (bytes.length) parts.push(Buffer.from('\r\n'));
  }
  const names = Object.keys(trailers).sort();
  for (const name of names) parts.push(Buffer.from(`${name}:${trailers[name]}\r\n`));
  if (signed && names.length) {
    const digest = sha256(names.map((name) => `${name}:${trailers[name]}\n`).join(''));
    parts.push(Buffer.from(`x-amz-trailer-signature:${corrupt === 'trailer' ? '0'.repeat(64) : signature('AWS4-HMAC-SHA256-TRAILER', digest)}\r\n`));
  }
  parts.push(Buffer.from('\r\n'));
  return Buffer.concat(parts);
}
