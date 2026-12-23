import { crc32 } from 'node:zlib';
import type { QueryProgress } from './query-threads.js';
import { xmlDocument, xmlElement } from '../protocol/xml.js';

/** Puts a message into the binary format that AWS uses for streams of events. */
function message(headers: Readonly<Record<string, string>>, payload: Uint8Array): Buffer {
  const parts: Buffer[] = [];
  for (const [name, value] of Object.entries(headers)) {
    const text = Buffer.from(value);
    const head = Buffer.alloc(name.length + 4);
    head.writeUInt8(name.length);
    head.write(name, 1, 'latin1');
    head.writeUInt8(7, name.length + 1);
    head.writeUInt16BE(text.length, name.length + 2);
    parts.push(head, text);
  }
  const headerBytes = Buffer.concat(parts);
  const length = 16 + headerBytes.length + payload.byteLength;
  const prelude = Buffer.alloc(12);
  prelude.writeUInt32BE(length);
  prelude.writeUInt32BE(headerBytes.length, 4);
  prelude.writeUInt32BE(crc32(prelude.subarray(0, 8)), 8);
  const result = Buffer.concat([prelude, headerBytes, payload, Buffer.alloc(4)], length);
  result.writeUInt32BE(crc32(result.subarray(0, length - 4)), length - 4);
  return result;
}

const event = (type: string, payload: Uint8Array = Buffer.alloc(0), contentType?: string) =>
  message({ ':message-type': 'event', ':event-type': type, ...(contentType ? { ':content-type': contentType } : {}) }, payload);

const numbers = (root: string, { scanned, processed, returned }: QueryProgress) => Buffer.from(xmlDocument(root,
  xmlElement('BytesScanned', scanned) + xmlElement('BytesProcessed', processed) + xmlElement('BytesReturned', returned)));

export const recordsEvent = (bytes: Uint8Array): Buffer => event('Records', bytes, 'application/octet-stream');
export const progressEvent = (progress: QueryProgress): Buffer => event('Progress', numbers('Progress', progress), 'text/xml');
export const statsEvent = (progress: QueryProgress): Buffer => event('Stats', numbers('Stats', progress), 'text/xml');
export const continuationEvent = (): Buffer => event('Cont');
export const endEvent = (): Buffer => event('End');
/** Says why there is no more, after the response has begun. */
export const errorMessage = (code: string, text: string): Buffer => message({ ':message-type': 'error', ':error-code': code, ':error-message': text.slice(0, 1000) }, Buffer.alloc(0));
