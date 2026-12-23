import { S3Error } from './errors.js';

export interface QueryParameter {
  readonly name: string;
  readonly value: string;
}

export interface RequestTarget {
  /** The path exactly as it was sent, still percent encoded. */
  readonly path: string;
  readonly query: readonly QueryParameter[];
}

/** Request headers with lowercase names. Repeated headers keep every value for signature checks. */
export class RequestHeaders {
  private readonly entries = new Map<string, string[]>();

  static fromRaw(raw: readonly string[]): RequestHeaders {
    const result = new RequestHeaders();
    for (let index = 0; index + 1 < raw.length; index += 2) result.append(raw[index]!, raw[index + 1]!);
    return result;
  }

  static from(values: Readonly<Record<string, string | readonly string[] | undefined>>): RequestHeaders {
    const result = new RequestHeaders();
    for (const [name, value] of Object.entries(values)) {
      if (typeof value === 'string') result.append(name, value);
      else for (const item of value ?? []) result.append(name, item);
    }
    return result;
  }

  append(name: string, value: string): void {
    const key = name.toLowerCase();
    const existing = this.entries.get(key);
    if (existing) existing.push(value); else this.entries.set(key, [value]);
  }

  has(name: string): boolean { return this.entries.has(name); }
  names(): IterableIterator<string> { return this.entries.keys(); }
  all(name: string): readonly string[] | undefined { return this.entries.get(name); }

  /** The value of a header that may appear only once. */
  get(name: string): string | undefined {
    const values = this.entries.get(name);
    if (values === undefined) return;
    if (values.length > 1) {
      if (values.every((value) => value === values[0])) return values[0];
      throw new S3Error('InvalidRequest', `Duplicate ${name} header`);
    }
    return values[0];
  }
}

function decode(value: string): string {
  if (!value.includes('%')) return value;
  try {
    return decodeURIComponent(value);
  } catch {
    throw new S3Error('InvalidURI', "Couldn't parse the specified URI.");
  }
}

/** Query strings use + for a space, as HTML forms do. Paths keep it as a literal plus sign. */
function decodeQuery(value: string): string {
  return decode(value.includes('+') ? value.replaceAll('+', ' ') : value);
}

export function parseRequestTarget(input: string): RequestTarget {
  let target = input;
  // Absolute form, which clients use when they treat this server as a proxy.
  if (!target.startsWith('/')) {
    const absolute = /^https?:\/\/[^/?#]*/iu.exec(target);
    if (absolute) target = target.slice(absolute[0].length) || '/';
    if (target.startsWith('?')) target = '/' + target;
  }
  if (target.length > 16_384 || !target.startsWith('/') || /[\r\n\0#]/u.test(target)) {
    throw new S3Error('InvalidURI', "Couldn't parse the specified URI.");
  }
  const separator = target.indexOf('?');
  const path = separator < 0 ? target : target.slice(0, separator);
  const queryString = separator < 0 ? '' : target.slice(separator + 1);
  // Validate the path without normalizing repeated slashes or dot segments.
  decode(path);
  const query: QueryParameter[] = [];
  if (queryString !== '') {
    for (const entry of queryString.split('&')) {
      if (entry === '') continue;
      const equals = entry.indexOf('=');
      query.push({
        name: decodeQuery(equals < 0 ? entry : entry.slice(0, equals)),
        value: equals < 0 ? '' : decodeQuery(entry.slice(equals + 1)),
      });
    }
  }
  return { path, query };
}

export function queryValue(target: RequestTarget, name: string): string | undefined {
  let result: string | undefined;
  let found = false;
  for (const item of target.query) {
    if (item.name !== name) continue;
    if (found) throw new S3Error('InvalidArgument', `Duplicate query parameter: ${name}`);
    found = true;
    result = item.value;
  }
  return result;
}

const unreserved = /^[A-Za-z0-9_.~-]*$/u;

export function awsEncode(value: string): string {
  if (unreserved.test(value)) return value;
  return encodeURIComponent(value).replace(/[!'()*]/gu, (character) =>
    '%' + character.charCodeAt(0).toString(16).toUpperCase());
}

/** The encoding used by encoding-type=url in listings, which leaves slashes readable. */
export function listingEncode(value: string): string {
  return awsEncode(value).replaceAll('%2F', '/');
}

export function canonicalPath(path: string): string {
  return path.split('/').map((segment) => awsEncode(decode(segment))).join('/');
}

export function canonicalQuery(target: RequestTarget, omitSignature = false): string {
  return target.query
    .filter(({ name }) => !omitSignature || name !== 'X-Amz-Signature')
    .map(({ name, value }) => [awsEncode(name), awsEncode(value)] as const)
    .sort(([a, av], [b, bv]) => a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0)
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
}

export interface ObjectLocation {
  readonly bucket?: string;
  readonly key?: string;
  /** Set when the bucket came from the Host header. */
  readonly virtualHost?: boolean;
}

export function objectLocation(target: RequestTarget, host: string, virtualHostSuffixes: readonly string[] = []): ObjectLocation {
  const hostname = host.toLowerCase().replace(/:\d+$/u, '');
  for (const suffix of virtualHostSuffixes) {
    if (!hostname.endsWith('.' + suffix)) continue;
    const bucket = hostname.slice(0, -suffix.length - 1);
    const key = decode(target.path.slice(1));
    return key === '' ? { bucket, virtualHost: true } : { bucket, key, virtualHost: true };
  }
  const path = target.path.slice(1);
  if (path === '') return {};
  const slash = path.indexOf('/');
  const bucket = decode(slash < 0 ? path : path.slice(0, slash));
  const key = slash < 0 ? '' : decode(path.slice(slash + 1));
  return key === '' ? { bucket } : { bucket, key };
}

/** The value of a header as it is signed. Other white space, such as the byte A0, can be a part of a letter in UTF-8. */
export function foldSpaces(value: string): string { return value.replace(/[ \t]+/gu, ' ').replace(/^ | $/gu, ''); }
