import { isIP } from 'node:net';
import { S3Error } from '../protocol/errors.js';
import { queryValue, type RequestTarget } from '../protocol/request.js';

export function validateBucket(bucket: string): void {
  if (bucket.length < 3 || bucket.length > 63 || !/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/u.test(bucket) ||
    bucket.includes('..') || bucket.includes('.-') || bucket.includes('-.') || isIP(bucket) ||
    /^(?:xn--|sthree-|amzn-s3-demo-)/u.test(bucket) || /(?:-s3alias|--ol-s3|--x-s3|--table-s3)$/u.test(bucket)) {
    throw new S3Error('InvalidArgument', 'The bucket name is invalid');
  }
}

export function validateKey(key: string): void {
  if (key.length === 0 || Buffer.byteLength(key, 'utf8') > 1024) {
    throw new S3Error('InvalidArgument', 'The object key must be between 1 and 1024 bytes');
  }
}

export function integerQuery(target: RequestTarget, name: string, fallback: number, maximum: number): number {
  const value = queryValue(target, name);
  if (value === undefined) return fallback;
  if (!/^\d+$/u.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new S3Error('InvalidArgument', `Invalid ${name}`);
  }
  return Math.min(Number(value), maximum);
}

export function compareKeys(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left), Buffer.from(right));
}
