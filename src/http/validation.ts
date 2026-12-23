import { S3Error } from '../protocol/errors.js';

/** The rules for buckets that are created today. */
export function validateNewBucketName(name: string): void {
  const valid = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u.test(name) && !/\.\.|\.-|-\./u.test(name) && !/^\d+\.\d+\.\d+\.\d+$/u.test(name) &&
    !/^(?:xn--|sthree-|amzn-s3-demo-)|(?:-s3alias|--ol-s3|\.mrap|--x-s3|--table-s3)$/u.test(name);
  if (!valid) throw new S3Error('InvalidBucketName', 'The specified bucket is not valid.', { details: { BucketName: name } });
}

/** Names that cannot belong to any bucket are refused before the store sees them. */
export function validateBucketName(name: string): void {
  if (!/^[A-Za-z0-9._:-]{1,255}$/u.test(name)) {
    throw new S3Error('InvalidBucketName', 'The specified bucket is not valid.', { details: { BucketName: name } });
  }
}

export function validateKey(key: string): void {
  const size = Buffer.byteLength(key);
  if (size > 1024) throw new S3Error('KeyTooLongError', 'Your key is too long', { details: { Size: size, MaxSizeAllowed: 1024 } });
}

export function validateTags(tags: readonly (readonly [string, string])[], maximum: number): Record<string, string> {
  if (tags.length > maximum) {
    throw new S3Error(maximum === 10 ? 'BadRequest' : 'InvalidTag', maximum === 10
      ? 'Object tags cannot be greater than 10' : 'Bucket tag count cannot be greater than 50');
  }
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [key, value] of tags) {
    if (!key || [...key].length > 128 || !/^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$/u.test(key)) {
      throw new S3Error('InvalidTag', 'The TagKey you have provided is invalid', { details: { TagKey: key } });
    }
    if ([...value].length > 256 || !/^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$/u.test(value)) {
      throw new S3Error('InvalidTag', 'The TagValue you have provided is invalid', { details: { TagKey: key, TagValue: value } });
    }
    if (result[key] !== undefined) {
      throw new S3Error('InvalidTag', 'Cannot provide multiple Tags with the same key', { details: { TagKey: key } });
    }
    if (/^aws:/iu.test(key)) throw new S3Error('InvalidTag', 'System tags cannot be added/updated by requester', { details: { TagKey: key } });
    result[key] = value;
  }
  return { ...result };
}

/** Parses the query-string form of tags that the x-amz-tagging header carries. */
export function parseTagHeader(value: string): Record<string, string> {
  const pairs: [string, string][] = [];
  for (const entry of value.split('&')) {
    if (entry === '') continue;
    const at = entry.indexOf('=');
    let pair: [string, string];
    try {
      const decode = (text: string) => decodeURIComponent(text.replaceAll('+', ' '));
      pair = at < 0 ? [decode(entry), ''] : [decode(entry.slice(0, at)), decode(entry.slice(at + 1))];
    } catch { throw new S3Error('InvalidArgument', 'The header \'x-amz-tagging\' shall be encoded as UTF-8 then URLEncoded URL query parameters without tag name duplicates.'); }
    if (pairs.some(([key]) => key === pair[0])) {
      throw new S3Error('InvalidArgument', 'The header \'x-amz-tagging\' shall be encoded as UTF-8 then URLEncoded URL query parameters without tag name duplicates.',
        { details: { ArgumentName: 'x-amz-tagging', ArgumentValue: value } });
    }
    pairs.push(pair);
  }
  return validateTags(pairs, 10);
}

/** An integer query parameter, limited to a maximum like S3 does. */
export function limitParameter(value: string | undefined, name: string, maximum = 1000): number {
  if (value === undefined || value === '') return maximum;
  if (!/^\d{1,10}$/u.test(value) || Number(value) > 2_147_483_647) {
    throw new S3Error('InvalidArgument', /^-\d+$/u.test(value)
      ? `Argument ${name} must be an integer between 0 and 2147483647` : `Provided ${name} not an integer or within integer range`,
    { details: { ArgumentName: name, ArgumentValue: value } });
  }
  return Math.min(Number(value), maximum);
}
