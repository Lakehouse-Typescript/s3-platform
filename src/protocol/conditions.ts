import { S3Error } from './errors.js';
import type { RequestHeaders } from './request.js';

/** What must be true of the current object for a write or deletion to happen. */
export interface WriteConditions {
  readonly ifMatch?: string;
  readonly ifNoneMatch?: string;
  /** Deletions only: the expected modification time in milliseconds, compared at second precision. */
  readonly ifLastModified?: number;
  /** Deletions only: the expected size in bytes. */
  readonly ifSize?: number;
}

/** The properties of an object that conditions look at. */
export interface ConditionTarget {
  readonly etag: string;
  readonly lastModified: number;
  readonly size?: number;
}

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

function preconditionFailed(condition: string): S3Error {
  return new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold', {
    details: { Condition: condition },
  });
}

export function writeConditions(headers: RequestHeaders): WriteConditions {
  const ifMatch = headers.get('if-match');
  const ifNoneMatch = headers.get('if-none-match');
  if (ifMatch !== undefined && ifNoneMatch !== undefined) {
    throw new S3Error('NotImplemented', 'If-Match and If-None-Match cannot be combined');
  }
  return { ...(ifMatch === undefined ? {} : { ifMatch }), ...(ifNoneMatch === undefined ? {} : { ifNoneMatch }) };
}

export function deleteConditions(headers: RequestHeaders): WriteConditions {
  const ifMatch = headers.get('if-match');
  const modified = headers.get('x-amz-if-match-last-modified-time');
  const size = headers.get('x-amz-if-match-size');
  return parseDeleteConditions(ifMatch, modified, size);
}

export function parseDeleteConditions(ifMatch?: string, modified?: string, size?: string): WriteConditions {
  const ifLastModified = modified === undefined ? undefined : Date.parse(modified);
  if (ifLastModified !== undefined && !Number.isFinite(ifLastModified)) {
    throw new S3Error('InvalidArgument', 'Invalid last modified time condition');
  }
  if (size !== undefined && !/^\d{1,15}$/u.test(size)) throw new S3Error('InvalidArgument', 'Invalid size condition');
  return {
    ...(ifMatch === undefined ? {} : { ifMatch }),
    ...(ifLastModified === undefined ? {} : { ifLastModified }),
    ...(size === undefined ? {} : { ifSize: Number(size) }),
  };
}

export function hasConditions(conditions: WriteConditions): boolean {
  return conditions.ifMatch !== undefined || conditions.ifNoneMatch !== undefined ||
    conditions.ifLastModified !== undefined || conditions.ifSize !== undefined;
}

/** Call while holding the same transaction or lock used to publish the write. */
export function assertWriteConditions(current: ConditionTarget | undefined, conditions: WriteConditions): void {
  const { ifMatch, ifNoneMatch, ifLastModified, ifSize } = conditions;
  if (!current) {
    // A size or time compares only with an object that exists. An entity tag insists that there is one.
    if (ifMatch !== undefined) throw new S3Error('NoSuchKey', 'The specified key does not exist.');
    return;
  }
  if (ifNoneMatch !== undefined && matchesEtag(ifNoneMatch, current.etag, false)) throw preconditionFailed('If-None-Match');
  if (ifMatch !== undefined && !matchesEtag(ifMatch, current.etag, false)) throw preconditionFailed('If-Match');
  if (ifLastModified !== undefined && Math.floor(ifLastModified / 1000) !== Math.floor(current.lastModified / 1000)) {
    throw preconditionFailed('x-amz-if-match-last-modified-time');
  }
  if (ifSize !== undefined && ifSize !== current.size) throw preconditionFailed('x-amz-if-match-size');
}

/** A deletion that expects an object fails when it finds a delete marker in its place. */
export function assertNoMarker(conditions: WriteConditions): void {
  if (hasConditions(conditions)) throw preconditionFailed(conditions.ifMatch === undefined ? 'x-amz-if-match-size' : 'If-Match');
}

/** Evaluates read conditions. Returns true when the client's copy is current (304 Not Modified). */
export function readConditions(info: ConditionTarget, headers: RequestHeaders, prefix = ''): boolean {
  const ifMatch = headers.get(prefix + 'if-match');
  const ifNoneMatch = headers.get(prefix + 'if-none-match');
  const modifiedSince = headers.get(prefix + 'if-modified-since');
  const unmodifiedSince = headers.get(prefix + 'if-unmodified-since');
  const modified = Math.floor(info.lastModified / 1000) * 1000;
  // An unparseable date is NaN, which makes every comparison false, as HTTP requires.
  const date = (value: string | undefined) => value === undefined ? NaN : Date.parse(value);
  if (ifMatch !== undefined ? !matchesEtag(ifMatch, info.etag, false) : modified > date(unmodifiedSince)) {
    throw preconditionFailed(ifMatch === undefined ? 'If-Unmodified-Since' : 'If-Match');
  }
  return ifNoneMatch !== undefined ? matchesEtag(ifNoneMatch, info.etag, true) : modified <= date(modifiedSince);
}

/** A part of an object. The end is not included. */
export interface ByteRange {
  readonly start: number;
  /** Exclusive end, following the usual JavaScript range convention. */
  readonly end: number;
}

function unsatisfiable(value: string, size: number): S3Error {
  return new S3Error('InvalidRange', 'The requested range is not satisfiable', {
    details: { RangeRequested: value, ActualObjectSize: size }, headers: { 'content-range': `bytes */${size}` },
  });
}

/** Parses a Range header. Returns undefined for a header that HTTP says to ignore. */
export function byteRange(value: string, size: number): ByteRange | undefined {
  const match = /^bytes=\s*(\d*)\s*-\s*(\d*)\s*$/u.exec(value);
  if (!match || match[1] === '' && match[2] === '') return;
  const left = match[1] === '' ? undefined : Number(match[1]);
  const right = match[2] === '' ? undefined : Number(match[2]);
  if (left === undefined) {
    if (right === 0 || size === 0) throw unsatisfiable(value, size);
    return { start: Math.max(0, size - right!), end: size };
  }
  if (right !== undefined && right < left) return;
  if (left >= size) throw unsatisfiable(value, size);
  return { start: left, end: right === undefined ? size : Math.min(size, right + 1) };
}

/** Parses x-amz-copy-source-range, which must name both ends inside the source. */
export function copyRange(value: string, size: number): ByteRange {
  const match = /^bytes=(\d+)-(\d+)$/u.exec(value);
  if (!match || Number(match[2]) < Number(match[1])) {
    throw new S3Error('InvalidArgument', 'The x-amz-copy-source-range value must be of the form bytes=first-last where first and last ' +
      'are the zero-based offsets of the first and last bytes to copy', { details: { ArgumentName: 'x-amz-copy-source-range', ArgumentValue: value } });
  }
  if (Number(match[2]) >= size) {
    throw new S3Error('InvalidRange', `Range specified is not valid for source object of size: ${size}`,
      { details: { ArgumentName: 'x-amz-copy-source-range', ArgumentValue: value } });
  }
  return { start: Number(match[1]), end: Number(match[2]) + 1 };
}
