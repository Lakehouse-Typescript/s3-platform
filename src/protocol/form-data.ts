import { S3Error } from './errors.js';

export interface FormUpload {
  /** The fields in front of the file, in the order they were sent. */
  readonly fields: readonly (readonly [string, string])[];
  readonly fileName: string;
  /** The content type that the browser gave the file. */
  readonly fileType?: string;
  /** The data of the file. Everything that follows it is ignored, as in S3. */
  readonly file: AsyncIterable<Uint8Array>;
}

const maximumHeaderBytes = 8192;

function malformed(message = "The body of your POST request is not well-formed multipart/form-data."): never {
  throw new S3Error('MalformedPOSTRequest', message);
}

function boundaryOf(contentType: string): string {
  const match = /;\s*boundary=(?:"([^"]{1,200})"|([^\s;"]{1,200}))/iu.exec(contentType);
  return match?.[1] ?? match?.[2] ?? malformed();
}

interface PartHeader { readonly name: string; readonly fileName: string | undefined; readonly type: string | undefined }

function parsePartHeader(source: string): PartHeader {
  const headers = new Map(source.split('\r\n').filter(Boolean).map((line) => {
    const colon = line.indexOf(':');
    return colon < 1 ? malformed() : [line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()] as const;
  }));
  const disposition = headers.get('content-disposition') ?? '';
  if (!/^form-data\s*(?:;|$)/iu.test(disposition)) return malformed();
  const parameter = (name: string) => {
    const match = new RegExp(`;\\s*${name}=(?:"((?:[^"\\\\]|\\\\.)*)"|([^;\\s]*))`, 'iu').exec(disposition);
    return match && (match[1] ?? match[2]!).replace(/\\(["\\])/gu, '$1').replace(/%22/gu, '"').replace(/%0D%0A/gu, '\r\n');
  };
  const name = parameter('name');
  if (name === null) return malformed();
  return { name, fileName: parameter('filename') ?? undefined, type: headers.get('content-type') };
}

/** Reads an HTML form up to its file, and gives the file as a stream. */
export async function readFormUpload(source: AsyncIterable<Uint8Array>, contentType: string, maximumFieldBytes = 20_480): Promise<FormUpload> {
  const delimiter = Buffer.from('\r\n--' + boundaryOf(contentType), 'latin1');
  const iterator = source[Symbol.asyncIterator]();
  // The first delimiter may stand at the very start, without a line break in front of it.
  let pending: Buffer = Buffer.from('\r\n');
  const more = async () => {
    const next = await iterator.next();
    if (next.done) return false;
    pending = pending.length ? Buffer.concat([pending, next.value]) : Buffer.from(next.value.buffer, next.value.byteOffset, next.value.byteLength);
    return true;
  };
  /** Takes everything in front of a marker, and the marker itself. */
  const until = async (marker: Buffer, limit: number, tooLong: () => S3Error): Promise<Buffer> => {
    for (let from = 0; ;) {
      const at = pending.indexOf(marker, from);
      if (at > limit || at < 0 && pending.length > limit + marker.length) throw tooLong();
      if (at >= 0) {
        const value = pending.subarray(0, at);
        pending = pending.subarray(at + marker.length);
        return value;
      }
      from = Math.max(0, pending.length - marker.length + 1);
      if (!await more()) return malformed();
    }
  };
  const tooLarge = () => new S3Error('MaxPostPreDataLengthExceededError', 'Your POST request fields preceding the upload file were too large.', {
    details: { MaxPostPreDataLengthBytes: maximumFieldBytes },
  });
  await until(delimiter, 0, () => new S3Error('MalformedPOSTRequest', 'The body of your POST request does not start with its boundary.'));
  const fields: (readonly [string, string])[] = [];
  let used = 0;
  for (;;) {
    const lineEnd = await until(Buffer.from('\r\n'), 256, tooLarge);
    if (lineEnd.toString('latin1').startsWith('--')) {
      throw new S3Error('InvalidArgument', 'POST requires exactly one file upload per request.', { details: { ArgumentName: 'file', ArgumentValue: '0' } });
    }
    const header = parsePartHeader((await until(Buffer.from('\r\n\r\n'), maximumHeaderBytes, tooLarge)).toString('utf8'));
    if (header.name.toLowerCase() === 'file') {
      return {
        fields, fileName: header.fileName ?? '', ...(header.type === undefined ? {} : { fileType: header.type }),
        file: { [Symbol.asyncIterator]: () => fileData() },
      };
    }
    const value = await until(delimiter, maximumFieldBytes - used, tooLarge);
    used += value.length + header.name.length;
    fields.push([header.name, value.toString('utf8')]);
  }

  async function* fileData(): AsyncGenerator<Uint8Array> {
    for (;;) {
      const at = pending.indexOf(delimiter);
      if (at >= 0) {
        if (at > 0) yield pending.subarray(0, at);
        pending = Buffer.alloc(0);
        // Read to the end, so the connection can serve the next request.
        while (!(await iterator.next()).done);
        return;
      }
      const safe = pending.length - delimiter.length + 1;
      if (safe > 0) {
        const chunk = pending.subarray(0, safe);
        pending = pending.subarray(safe);
        yield chunk;
      }
      if (!await more()) throw new S3Error('IncompleteBody', 'The request body ended before the form was complete.');
    }
  }
}
