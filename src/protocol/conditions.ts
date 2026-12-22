import type { ObjectInfo, WriteConditions } from '../storage/types.js';
import { S3Error } from './errors.js';
import { requestHeader } from './request.js';
import type { RequestHeaders } from './sigv4.js';

export function quoteEtag(etag: string): string {
  return '"' + etag + '"';
}

function matchesEtag(value: string, etag: string, weak: boolean): boolean {
  return value.split(',').some((item) => {
    const tag = item.trim();
    if (tag === '*') return true;
    const normalized = weak && tag.startsWith('W/') ? tag.slice(2) : tag;
    return normalized === quoteEtag(etag) || normalized === etag;
  });
}

export function writeConditions(headers: RequestHeaders, deleting = false): WriteConditions {
  const ifMatch = requestHeader(headers, 'if-match');
  const ifNoneMatch = requestHeader(headers, 'if-none-match');
  if (ifNoneMatch !== undefined && (deleting || ifNoneMatch !== '*')) {
    throw new S3Error('InvalidArgument', 'If-None-Match must be * for writes');
  }
  if (ifMatch !== undefined && !/^(?:\*|[A-Za-z0-9-]+|"[A-Za-z0-9-]+")$/u.test(ifMatch)) {
    throw new S3Error('InvalidArgument', 'If-Match must contain an entity tag');
  }
  if (ifMatch !== undefined && ifNoneMatch !== undefined) {
    throw new S3Error('InvalidRequest', 'Conflicting write conditions');
  }
  return {
    ...(ifMatch === undefined ? {} : { ifMatch }),
    ...(ifNoneMatch === undefined ? {} : { ifNoneMatch }),
  };
}

/** Call while holding the same transaction or lock used to publish the write. */
export function assertWriteConditions(
  current: ObjectInfo | undefined,
  conditions: WriteConditions,
  deleting = false,
): void {
  if (conditions.ifMatch !== undefined) {
    if (!current) throw new S3Error('NoSuchKey', 'The object does not exist');
    if (!matchesEtag(conditions.ifMatch, current.etag, false)) {
      throw new S3Error('PreconditionFailed', 'The entity tag does not match');
    }
  }
  if (conditions.ifNoneMatch !== undefined && current) {
    throw new S3Error('PreconditionFailed', 'The object already exists');
  }
  if (deleting && conditions.ifNoneMatch !== undefined) {
    throw new S3Error('InvalidArgument', 'If-None-Match is not supported for deletion');
  }
}

export function readConditions(info: ObjectInfo, headers: RequestHeaders, prefix = ''): boolean {
  const ifMatch = requestHeader(headers, prefix + 'if-match');
  const ifNoneMatch = requestHeader(headers, prefix + 'if-none-match');
  const modifiedSince = requestHeader(headers, prefix + 'if-modified-since');
  const unmodifiedSince = requestHeader(headers, prefix + 'if-unmodified-since');
  const modified = Math.floor(info.lastModified / 1000) * 1000;
  const date = (value: string | undefined) => value === undefined ? NaN : Date.parse(value);
  if (ifMatch !== undefined && !matchesEtag(ifMatch, info.etag, false) ||
    ifMatch === undefined && modified > date(unmodifiedSince)) {
    throw new S3Error('PreconditionFailed', 'The read precondition failed');
  }
  return ifNoneMatch !== undefined
    ? matchesEtag(ifNoneMatch, info.etag, true)
    : modified <= date(modifiedSince);
}

export class UnsatisfiableRange extends S3Error {
  constructor(readonly size: number) {
    super('InvalidRange', 'The requested range is not satisfiable');
  }
}

export function byteRange(value: string, size: number): { start: number; end: number } {
  const match = /^bytes=(\d*)-(\d*)$/u.exec(value);
  const invalid = (): never => { throw new UnsatisfiableRange(size); };
  if (!match || !match[1] && !match[2] || size === 0) return invalid();
  const left = match[1] === '' ? undefined : Number(match[1]);
  const right = match[2] === '' ? undefined : Number(match[2]);
  if (left !== undefined && !Number.isSafeInteger(left) ||
    right !== undefined && !Number.isSafeInteger(right)) return invalid();
  if (left === undefined) {
    if (!right) return invalid();
    return { start: Math.max(0, size - right), end: size };
  }
  if (left >= size || right !== undefined && right < left) return invalid();
  return { start: left, end: right === undefined ? size : Math.min(size, right + 1) };
}
