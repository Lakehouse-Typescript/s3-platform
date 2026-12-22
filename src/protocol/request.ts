import { S3Error } from './errors.js';
import type { RequestHeaders } from './sigv4.js';

export interface QueryParameter {
  readonly name: string;
  readonly value: string;
}

export interface RequestTarget {
  readonly path: string;
  readonly query: readonly QueryParameter[];
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new S3Error('InvalidArgument', 'Invalid percent encoding in request target');
  }
}

export function parseRequestTarget(target: string): RequestTarget {
  if (target.length > 16_384 || !target.startsWith('/') || /[\r\n\0#]/u.test(target)) {
    throw new S3Error('InvalidArgument', 'Invalid request target');
  }
  const separator = target.indexOf('?');
  const path = separator < 0 ? target : target.slice(0, separator);
  const queryString = separator < 0 ? '' : target.slice(separator + 1);
  // Validate the path without normalizing repeated slashes or dot segments.
  decode(path);
  const query = queryString === '' ? [] : queryString.split('&').map((entry) => {
    const equals = entry.indexOf('=');
    return {
      name: decode(equals < 0 ? entry : entry.slice(0, equals)),
      value: decode(equals < 0 ? '' : entry.slice(equals + 1)),
    };
  });
  return { path, query };
}

export function queryValue(target: RequestTarget, name: string): string | undefined {
  const values = target.query.filter((item) => item.name === name);
  if (values.length > 1) {
    throw new S3Error('InvalidArgument', `Duplicate query parameter: ${name}`);
  }
  return values[0]?.value;
}

export function requestHeader(headers: RequestHeaders, name: string): string | undefined {
  const values = Object.entries(headers)
    .filter(([key]) => key.toLowerCase() === name)
    .flatMap(([, value]) => value === undefined ? [] : typeof value === 'string' ? [value] : [...value]);
  if (values.length > 1) throw new S3Error('InvalidRequest', `Duplicate ${name} header`);
  return values[0];
}

export function awsEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/gu, (character) =>
    '%' + character.charCodeAt(0).toString(16).toUpperCase());
}

export function canonicalQuery(target: RequestTarget, omitSignature = false): string {
  return target.query
    .filter(({ name }) => !omitSignature || name !== 'X-Amz-Signature')
    .map(({ name, value }) => [awsEncode(name), awsEncode(value)] as const)
    .sort(([a, av], [b, bv]) => a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
}

export function objectLocation(
  target: RequestTarget,
  host: string,
  virtualHostSuffix?: string,
): { bucket?: string; key?: string } {
  const hostname = host.toLowerCase().replace(/:\d+$/u, '');
  const suffix = virtualHostSuffix?.toLowerCase().replace(/^\./u, '');
  if (suffix && hostname.endsWith('.' + suffix)) {
    const bucket = hostname.slice(0, -suffix.length - 1);
    const key = decode(target.path.slice(1));
    return key === '' ? { bucket } : { bucket, key };
  }
  const path = target.path.slice(1);
  if (path === '') {
    return {};
  }
  const slash = path.indexOf('/');
  const bucket = decode(slash < 0 ? path : path.slice(0, slash));
  const key = slash < 0 ? '' : decode(path.slice(slash + 1));
  return key === '' ? { bucket } : { bucket, key };
}
