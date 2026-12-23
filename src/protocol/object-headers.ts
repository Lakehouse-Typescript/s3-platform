import type { ObjectMetadata } from '../storage/types.js';

export const metadataPrefix = 'x-amz-meta-';

export function metadataHeaders(metadata: ObjectMetadata): Record<string, string> {
  const result: Record<string, string> = { 'content-type': metadata.contentType ?? 'binary/octet-stream' };
  if (metadata.contentEncoding !== undefined) result['content-encoding'] = metadata.contentEncoding;
  if (metadata.contentDisposition !== undefined) result['content-disposition'] = metadata.contentDisposition;
  if (metadata.contentLanguage !== undefined) result['content-language'] = metadata.contentLanguage;
  if (metadata.cacheControl !== undefined) result['cache-control'] = metadata.cacheControl;
  if (metadata.expires !== undefined) result.expires = metadata.expires;
  if (metadata.websiteRedirectLocation !== undefined) result['x-amz-website-redirect-location'] = metadata.websiteRedirectLocation;
  for (const [name, value] of Object.entries(metadata.userMetadata)) result[metadataPrefix + name] = value;
  return result;
}
