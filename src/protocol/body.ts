import { createHash } from 'node:crypto';
import { createChecksum, checksumAlgorithm, verifyChecksum, type Checksum, type ChecksumAlgorithm } from './checksums.js';
import { S3Error } from './errors.js';
import { requestHeader as header, type RequestTarget } from './request.js';
import type { RequestHeaders, VerifiedSignature } from './sigv4.js';

function sizeValue(value: string | undefined, name: string): number | undefined {
  if (value === undefined) return;
  if (!/^\d+$/u.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new S3Error('InvalidArgument', `Invalid ${name}`);
  }
  return Number(value);
}

class ByteReader {
  private readonly iterator: AsyncIterator<Uint8Array>;
  private current: Buffer = Buffer.alloc(0);

  constructor(source: AsyncIterable<Uint8Array>) {
    this.iterator = source[Symbol.asyncIterator]();
  }

  private async available(): Promise<boolean> {
    while (this.current.length === 0) {
      const next = await this.iterator.next();
      if (next.done) return false;
      this.current = Buffer.from(next.value.buffer, next.value.byteOffset, next.value.byteLength);
    }
    return true;
  }

  async take(maximum: number): Promise<Buffer> {
    if (!await this.available()) throw new S3Error('InvalidRequest', 'Incomplete chunked body');
    const value = this.current.subarray(0, maximum);
    this.current = this.current.subarray(value.length);
    return value;
  }

  async line(): Promise<string> {
    const parts: Buffer[] = [];
    let length = 0;
    while (await this.available()) {
      const newline = this.current.indexOf(10);
      const part = await this.take(newline < 0 ? this.current.length : newline + 1);
      parts.push(part);
      length += part.length;
      if (length > 8192) throw new S3Error('InvalidRequest', 'Chunk metadata is too large');
      if (newline >= 0) {
        const line = Buffer.concat(parts, length);
        if (line.length < 2 || line[line.length - 2] !== 13) {
          throw new S3Error('InvalidRequest', 'Invalid chunk line ending');
        }
        return line.subarray(0, -2).toString('ascii');
      }
    }
    throw new S3Error('InvalidRequest', 'Incomplete chunk metadata');
  }

  async end(): Promise<void> {
    if (await this.available()) throw new S3Error('InvalidRequest', 'Unexpected data after the final chunk');
  }
}

interface ExpectedChecksum {
  readonly checksum: Checksum;
  expected?: string;
}

function checksumHeaders(
  headers: RequestHeaders,
  target: RequestTarget,
  includeObjectChecksums: boolean,
): Map<ChecksumAlgorithm, string> {
  const result = new Map<ChecksumAlgorithm, string>();
  const add = (name: string, value: string) => {
    const algorithm = name === 'content-md5'
      ? 'md5' : checksumAlgorithm(name.slice('x-amz-checksum-'.length));
    if (!algorithm) throw new S3Error('NotImplemented', 'The checksum algorithm is not supported');
    const previous = result.get(algorithm);
    if (previous !== undefined && previous !== value) {
      throw new S3Error('InvalidRequest', 'Conflicting checksum values');
    }
    result.set(algorithm, value);
  };
  const names = new Set<string>();
  for (const name of Object.keys(headers)) {
    const lower = name.toLowerCase();
    if (lower === 'content-md5' || includeObjectChecksums && lower.startsWith('x-amz-checksum-') &&
      !['x-amz-checksum-mode', 'x-amz-checksum-type', 'x-amz-checksum-algorithm'].includes(lower)) names.add(lower);
  }
  for (const { name, value } of target.query) {
    const lower = name.toLowerCase();
    if (includeObjectChecksums && lower.startsWith('x-amz-checksum-') &&
      !['x-amz-checksum-mode', 'x-amz-checksum-type', 'x-amz-checksum-algorithm'].includes(lower)) add(lower, value);
  }
  for (const name of names) {
    const value = header(headers, name);
    if (value !== undefined) add(name, value);
  }
  return result;
}

function trailerAlgorithm(name: string): ChecksumAlgorithm {
  if (!name.startsWith('x-amz-checksum-')) {
    throw new S3Error('InvalidRequest', 'Invalid trailer name');
  }
  const algorithm = checksumAlgorithm(name.slice('x-amz-checksum-'.length));
  if (!algorithm || algorithm === 'md5') {
    throw new S3Error('NotImplemented', 'The trailer checksum algorithm is not supported');
  }
  return algorithm;
}

export async function* verifiedRequestBody(
  source: AsyncIterable<Uint8Array>,
  signature: VerifiedSignature,
  headers: RequestHeaders,
  target: RequestTarget,
  maximumBytes: number,
  includeObjectChecksums = true,
): AsyncGenerator<Buffer> {
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0) {
    throw new RangeError('Invalid body size limit');
  }
  const payload = signature.payloadHash;
  const streaming = payload.startsWith('STREAMING-');
  const signedChunks = payload.startsWith('STREAMING-AWS4-HMAC-SHA256-PAYLOAD');
  const hasTrailers = streaming && payload.endsWith('-TRAILER');
  const length = sizeValue(header(headers, streaming ? 'x-amz-decoded-content-length' : 'content-length'),
    streaming ? 'decoded content length' : 'content length');
  if (streaming && (length === undefined ||
    !header(headers, 'content-encoding')?.split(',').some((value) => value.trim().toLowerCase() === 'aws-chunked'))) {
    throw new S3Error('InvalidRequest', 'Chunked uploads require a decoded length and aws-chunked encoding');
  }
  if (length !== undefined && length > maximumBytes) {
    throw new S3Error('EntityTooLarge', 'The request body exceeds the size limit');
  }
  const expected = checksumHeaders(headers, target, includeObjectChecksums);
  const checksums = new Map<ChecksumAlgorithm, ExpectedChecksum>();
  for (const [algorithm, value] of expected) {
    checksums.set(algorithm, { checksum: createChecksum(algorithm), expected: value });
  }
  const trailerNames = hasTrailers
    ? (header(headers, 'x-amz-trailer') ?? '').split(',').map((name) => name.trim().toLowerCase())
    : [];
  if (hasTrailers && (trailerNames.some((name) => !name) ||
    new Set(trailerNames).size !== trailerNames.length)) {
    throw new S3Error('InvalidRequest', 'Invalid trailer declaration');
  }
  for (const name of trailerNames) {
    const algorithm = trailerAlgorithm(name);
    if (!checksums.has(algorithm)) checksums.set(algorithm, { checksum: createChecksum(algorithm) });
  }
  const payloadDigest = /^[a-fA-F0-9]{64}$/u.test(payload) ? createHash('sha256') : undefined;
  let total = 0;
  const accept = (bytes: Uint8Array): Buffer => {
    if (bytes.byteLength > maximumBytes - total || length !== undefined && bytes.byteLength > length - total) {
      throw new S3Error('EntityTooLarge', 'The request body exceeds its declared size');
    }
    total += bytes.byteLength;
    payloadDigest?.update(bytes);
    for (const { checksum } of checksums.values()) checksum.update(bytes);
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  };
  if (!streaming) {
    for await (const bytes of source) yield accept(bytes);
  } else {
    const reader = new ByteReader(source);
    let previous = signature.seedSignature;
    for (;;) {
      const line = await reader.line();
      const match = /^([a-fA-F0-9]+)(?:;chunk-signature=([a-fA-F0-9]{64}))?$/u.exec(line);
      if (!match || signedChunks !== (match[2] !== undefined)) {
        throw new S3Error('InvalidRequest', 'Invalid chunk header');
      }
      const size = Number.parseInt(match[1]!, 16);
      if (!Number.isSafeInteger(size) || size > maximumBytes - total ||
        length !== undefined && size > length - total) {
        throw new S3Error('EntityTooLarge', 'The chunk exceeds the declared size');
      }
      const chunkDigest = signedChunks ? createHash('sha256') : undefined;
      let remaining = size;
      while (remaining > 0) {
        const bytes = await reader.take(remaining);
        remaining -= bytes.length;
        chunkDigest?.update(bytes);
        yield accept(bytes);
      }
      if (signedChunks) {
        if (!signature.verifyChunk(previous, chunkDigest!.digest('hex'), match[2]!)) {
          throw new S3Error('SignatureDoesNotMatch', 'The chunk signature does not match');
        }
        previous = match[2]!.toLowerCase();
      }
      if (size === 0) break;
      if (await reader.line() !== '') throw new S3Error('InvalidRequest', 'Invalid chunk terminator');
    }
    const trailers = new Map<string, string>();
    for (;;) {
      const line = await reader.line();
      if (line === '') break;
      if (!hasTrailers) throw new S3Error('InvalidRequest', 'Unexpected trailer');
      const colon = line.indexOf(':');
      if (colon < 1) throw new S3Error('InvalidRequest', 'Invalid trailer');
      const name = line.slice(0, colon).toLowerCase();
      if (trailers.has(name) || !trailerNames.includes(name) && name !== 'x-amz-trailer-signature') {
        throw new S3Error('InvalidRequest', 'Unexpected or duplicate trailer');
      }
      trailers.set(name, line.slice(colon + 1).trim());
    }
    if (hasTrailers) {
      for (const name of trailerNames) {
        const value = trailers.get(name);
        if (value === undefined) throw new S3Error('InvalidRequest', 'A declared trailer is missing');
        const entry = checksums.get(trailerAlgorithm(name))!;
        if (entry.expected !== undefined && entry.expected !== value) {
          throw new S3Error('InvalidRequest', 'Conflicting checksum values');
        }
        entry.expected = value;
      }
      const trailerSignature = trailers.get('x-amz-trailer-signature');
      if (signedChunks) {
        const canonical = [...trailerNames].sort().map((name) => `${name}:${trailers.get(name)}\n`).join('');
        const hash = createHash('sha256').update(canonical).digest('hex');
        if (!trailerSignature || !signature.verifyTrailer(previous, hash, trailerSignature)) {
          throw new S3Error('SignatureDoesNotMatch', 'The trailer signature does not match');
        }
      } else if (trailerSignature !== undefined) {
        throw new S3Error('InvalidRequest', 'Unexpected trailer signature');
      }
    }
    await reader.end();
  }
  if (length !== undefined && total !== length) {
    throw new S3Error('InvalidRequest', 'The request body does not match its declared size');
  }
  if (payloadDigest && payloadDigest.digest('hex') !== payload.toLowerCase()) {
    throw new S3Error('XAmzContentSHA256Mismatch', 'The payload hash does not match the received data');
  }
  for (const { checksum, expected: value } of checksums.values()) {
    if (value !== undefined) verifyChecksum(checksum.digest(), value);
  }
}
