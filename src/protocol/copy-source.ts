import { S3Error } from './errors.js';

/** The object that a copy starts from. */
export interface CopySource { readonly bucket: string; readonly key: string; readonly versionId?: string }

/** Reads the x-amz-copy-source header. */
export function parseCopySource(value: string): CopySource {
  const invalid = (): never => {
    throw new S3Error('InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey', {
      details: { ArgumentName: 'x-amz-copy-source', ArgumentValue: value },
    });
  };
  // Only an unescaped question mark can separate the version. Everything else may be part of the key.
  const query = value.lastIndexOf('?versionId=');
  const path = query < 0 ? value : value.slice(0, query);
  const versionId = query < 0 ? undefined : value.slice(query + '?versionId='.length);
  if (versionId === '') throw new S3Error('InvalidArgument', 'Version id cannot be the empty string');
  let decoded: string;
  // Terraform relies on S3 reading a plus sign as a space here, and other clients escape it for that reason.
  try { decoded = decodeURIComponent(Buffer.from(path, 'latin1').toString('utf8').replaceAll('+', ' ')); } catch { return invalid(); }
  if (decoded.startsWith('/')) decoded = decoded.slice(1);
  const slash = decoded.indexOf('/');
  if (slash < 1 || slash === decoded.length - 1) return invalid();
  return { bucket: decoded.slice(0, slash), key: decoded.slice(slash + 1), ...(versionId === undefined ? {} : { versionId }) };
}
