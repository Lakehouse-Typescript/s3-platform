import { createHash } from 'node:crypto';
import { assertChecksumFormat, checksumAlgorithm, verifyChecksum, type ChecksumAlgorithm, type Checksums } from './checksums.js';
import { digestStream, type DigestStream, type FinalChecksums } from './digest-stream.js';
import { S3Error } from './errors.js';
import type { RequestHeaders, RequestTarget } from './request.js';
import type { VerifiedSignature } from './sigv4.js';

/** The digests of a body that was read to its end. */
export interface BodyDigests {
  /** Hexadecimal MD5 of the data. */
  readonly md5: string;
  readonly checksums: Checksums;
}

/**
 * Data on its way into the store. Iterating it to the end verifies it, and only
 * then are the digests available. Every byte is hashed once, however many of the
 * signature, the client and the store need the same digest.
 */
export interface ObjectBody extends AsyncIterable<Uint8Array> {
  /** The size, when the sender declared it. */
  readonly size?: number | undefined;
  digests(): BodyDigests;
}

function bodyDigests(values: FinalChecksums): BodyDigests {
  const checksums = Object.fromEntries([...values].filter(([name]) => name !== 'md5').map(([name, value]) => [name, value.toString('base64')]));
  return { md5: values.get('md5')?.toString('hex') ?? '', checksums };
}

/** Wraps plain data, such as a copy source or a library caller's stream. */
export function objectBody(
  source: AsyncIterable<Uint8Array> | Uint8Array | string, algorithms: readonly ChecksumAlgorithm[] = ['crc64nvme'], size?: number,
): ObjectBody {
  const bytes = typeof source === 'string' ? Buffer.from(source) : source;
  const known = bytes instanceof Uint8Array ? bytes.byteLength : size;
  let digests: BodyDigests | undefined;
  return {
    size: known,
    async *[Symbol.asyncIterator]() {
      const stream = digestStream({ size: known, algorithms: [...new Set([...algorithms, 'md5'] as const)], sections: false });
      try {
        for await (const chunk of bytes instanceof Uint8Array ? [bytes] : bytes) {
          await stream.update(chunk);
          yield chunk;
        }
        digests = bodyDigests(await stream.finish());
      } finally { stream.close(); }
    },
    digests() {
      if (!digests) throw new Error('The body has not been read completely');
      return digests;
    },
  };
}

function sizeValue(value: string | undefined, name: string): number | undefined {
  if (value === undefined) return;
  if (!/^\d+$/u.test(value) || !Number.isSafeInteger(Number(value))) throw new S3Error('InvalidArgument', `Invalid ${name}`);
  return Number(value);
}

class ByteReader {
  private readonly iterator: AsyncIterator<Uint8Array>;
  private current: Buffer = Buffer.alloc(0);

  constructor(source: AsyncIterable<Uint8Array>) { this.iterator = source[Symbol.asyncIterator](); }

  private async available(): Promise<boolean> {
    while (this.current.length === 0) {
      const next = await this.iterator.next();
      if (next.done) return false;
      this.current = Buffer.from(next.value.buffer, next.value.byteOffset, next.value.byteLength);
    }
    return true;
  }

  async take(maximum: number): Promise<Buffer> {
    if (!await this.available()) throw incompleteBody();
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
        if (line.length < 2 || line[line.length - 2] !== 13) throw new S3Error('InvalidRequest', 'Invalid chunk line ending');
        return line.subarray(0, -2).toString('latin1');
      }
    }
    throw incompleteBody();
  }

  async end(): Promise<void> {
    if (await this.available()) throw new S3Error('InvalidRequest', 'Unexpected data after the final chunk');
  }
}

function incompleteBody(): S3Error {
  return new S3Error('IncompleteBody', 'You did not provide the number of bytes specified by the Content-Length HTTP header');
}

const checksumPrefix = 'x-amz-checksum-';
const checksumOptions = new Set(['x-amz-checksum-mode', 'x-amz-checksum-type', 'x-amz-checksum-algorithm']);

/** Checksums that the client declared in headers or presigned query parameters. */
export function declaredChecksums(headers: RequestHeaders, target: RequestTarget): Map<ChecksumAlgorithm, string> {
  const result = new Map<ChecksumAlgorithm, string>();
  const add = (name: string, value: string) => {
    const algorithm = checksumAlgorithm(name.slice(checksumPrefix.length));
    if (!algorithm || algorithm === 'md5') throw new S3Error('InvalidRequest', 'The checksum algorithm is not supported');
    const previous = result.get(algorithm);
    if (previous !== undefined && previous !== value) throw new S3Error('InvalidRequest', 'Conflicting checksum values');
    result.set(algorithm, value);
  };
  for (const name of headers.names()) {
    if (name.startsWith(checksumPrefix) && !checksumOptions.has(name)) add(name, headers.get(name)!);
  }
  for (const { name, value } of target.query) {
    const lower = name.toLowerCase();
    if (lower.startsWith(checksumPrefix) && !checksumOptions.has(lower)) add(lower, value);
  }
  return result;
}

export interface RequestBodyOptions {
  readonly maximumBytes: number;
  /** Digests the store needs for a new object. Leave it out for XML documents. */
  readonly algorithms?: readonly ChecksumAlgorithm[];
  /** Compute the MD5 that becomes the entity tag. */
  readonly etag?: boolean;
  /** Treat checksum headers as describing this body. Multipart completion uses them for the whole object. */
  readonly verifyDeclared?: boolean;
}

export class RequestBody implements ObjectBody {
  readonly size: number | undefined;
  private readonly streaming: boolean;
  private readonly signedChunks: boolean;
  private readonly trailers: readonly string[];
  private readonly algorithms = new Set<ChecksumAlgorithm>();
  private readonly expected = new Map<ChecksumAlgorithm, string>();
  /** The SHA-256 of the whole body was signed. */
  private readonly signedPayload: boolean;
  private received = 0;
  private result: BodyDigests | undefined;

  constructor(
    private readonly source: AsyncIterable<Uint8Array>,
    private readonly signature: Pick<VerifiedSignature, 'payloadHash' | 'seedSignature' | 'verifyChunk' | 'verifyTrailer'>,
    headers: RequestHeaders, target: RequestTarget, private readonly options: RequestBodyOptions,
  ) {
    const payload = signature.payloadHash;
    this.streaming = payload.startsWith('STREAMING-');
    this.signedChunks = payload.startsWith('STREAMING-AWS4-HMAC-SHA256-PAYLOAD');
    this.size = this.streaming
      ? sizeValue(headers.get('x-amz-decoded-content-length'), 'x-amz-decoded-content-length')
      : sizeValue(headers.get('content-length'), 'Content-Length');
    if (this.streaming && this.size === undefined) {
      throw new S3Error('MissingContentLength', 'You must provide the x-amz-decoded-content-length HTTP header.');
    }
    if (this.size !== undefined && this.size > options.maximumBytes) throw this.tooLarge(this.size);
    const md5 = headers.get('content-md5');
    if (md5 !== undefined) this.expect('md5', md5);
    if (options.verifyDeclared !== false) {
      const declared = declaredChecksums(headers, target);
      if (declared.size > 1) throw new S3Error('InvalidRequest', 'Expecting a single x-amz-checksum- header. Multiple checksum Types are not allowed.');
      for (const [algorithm, value] of declared) this.expect(algorithm, value);
    }
    this.trailers = this.streaming && payload.endsWith('-TRAILER')
      ? (headers.get('x-amz-trailer') ?? '').split(',').map((name) => name.trim().toLowerCase()).filter(Boolean) : [];
    if (new Set(this.trailers).size !== this.trailers.length) throw new S3Error('InvalidRequest', 'Invalid trailer declaration');
    for (const name of this.trailers) this.algorithms.add(trailerAlgorithm(name));
    if (options.etag) this.algorithms.add('md5');
    for (const algorithm of options.algorithms ?? []) this.algorithms.add(algorithm);
    this.signedPayload = /^[a-fA-F0-9]{64}$/u.test(payload);
  }

  private expect(algorithm: ChecksumAlgorithm, value: string): void {
    assertChecksumFormat(algorithm, value);
    this.algorithms.add(algorithm);
    this.expected.set(algorithm, value);
  }

  private tooLarge(size: number): S3Error {
    return new S3Error('EntityTooLarge', 'Your proposed upload exceeds the maximum allowed size', {
      details: { ProposedSize: size, MaxSizeAllowed: this.options.maximumBytes },
    });
  }

  private async accept(bytes: Uint8Array, digests: DigestStream): Promise<Uint8Array> {
    this.received += bytes.byteLength;
    if (this.received > this.options.maximumBytes) throw this.tooLarge(this.received);
    if (this.size !== undefined && this.received > this.size) {
      throw new S3Error('InvalidRequest', 'The request body exceeds its declared size');
    }
    await digests.update(bytes);
    return bytes;
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
    const digests = digestStream({ size: this.size, algorithms: [...this.algorithms], sections: this.signedPayload || this.signedChunks });
    try {
      if (this.streaming) yield* this.chunks(digests);
      else for await (const bytes of this.source) yield await this.accept(bytes, digests);
      if (this.size !== undefined && this.received !== this.size) throw incompleteBody();
      if (this.signedPayload) digests.endSection((sha256) => { this.verifyPayload(sha256); });
      this.verify(await digests.finish());
    } finally { digests.close(); }
  }

  private async *chunks(digests: DigestStream): AsyncGenerator<Uint8Array> {
    const reader = new ByteReader(this.source);
    let previous = this.signature.seedSignature;
    for (;;) {
      const match = /^([a-fA-F0-9]{1,13})(?:;chunk-signature=([a-fA-F0-9]{64}))?$/u.exec(await reader.line());
      if (!match || this.signedChunks !== (match[2] !== undefined)) throw new S3Error('InvalidRequest', 'Invalid chunk header');
      const size = Number.parseInt(match[1]!, 16);
      if (size > this.size! - this.received) throw new S3Error('InvalidRequest', 'The chunk exceeds the declared size');
      for (let remaining = size; remaining > 0;) {
        const bytes = await reader.take(remaining);
        remaining -= bytes.length;
        yield await this.accept(bytes, digests);
      }
      if (this.signedChunks) {
        const seed = previous;
        digests.endSection((sha256) => {
          if (!this.signature.verifyChunk(seed, sha256, match[2]!)) throw new S3Error('SignatureDoesNotMatch', 'The chunk signature does not match');
        });
        previous = match[2]!.toLowerCase();
      }
      if (size === 0) break;
      if (await reader.line() !== '') throw new S3Error('InvalidRequest', 'Invalid chunk terminator');
    }
    await this.readTrailers(reader, previous);
  }

  private async readTrailers(reader: ByteReader, previous: string): Promise<void> {
    const values = new Map<string, string>();
    for (;;) {
      const line = await reader.line();
      if (line === '') break;
      const colon = line.indexOf(':');
      const name = line.slice(0, Math.max(colon, 0)).trim().toLowerCase();
      if (colon < 1 || values.has(name) || !this.trailers.includes(name) && name !== 'x-amz-trailer-signature') {
        throw new S3Error('InvalidRequest', 'Unexpected, duplicate or malformed trailer');
      }
      values.set(name, line.slice(colon + 1).trim());
      // The signature is the last trailer, and some clients end the body without the empty line.
      if (name === 'x-amz-trailer-signature') { await this.finalLine(reader); break; }
    }
    for (const name of this.trailers) {
      const value = values.get(name);
      if (value === undefined) throw new S3Error('InvalidRequest', 'A declared trailer is missing');
      const algorithm = trailerAlgorithm(name);
      if (this.expected.has(algorithm) && this.expected.get(algorithm) !== value) {
        throw new S3Error('InvalidRequest', 'Conflicting checksum values');
      }
      this.expect(algorithm, value);
    }
    if (this.signedChunks && this.trailers.length) {
      const canonical = [...this.trailers].sort().map((name) => `${name}:${values.get(name)}\n`).join('');
      const digest = createHash('sha256').update(canonical).digest('hex');
      if (!this.signature.verifyTrailer(previous, digest, values.get('x-amz-trailer-signature') ?? '')) {
        throw new S3Error('SignatureDoesNotMatch', 'The trailer signature does not match');
      }
    }
    await reader.end();
  }

  private async finalLine(reader: ByteReader): Promise<void> {
    const line = await reader.line().catch((error: unknown) => {
      if (error instanceof S3Error && error.code === 'IncompleteBody') return '';
      throw error;
    });
    if (line !== '') throw new S3Error('InvalidRequest', 'Unexpected data after the trailer signature');
  }

  private verifyPayload(actual: string): void {
    if (actual === this.signature.payloadHash.toLowerCase()) return;
    throw new S3Error('XAmzContentSHA256Mismatch', "The provided 'x-amz-content-sha256' header does not match what was computed.", {
      details: { ClientComputedContentSHA256: this.signature.payloadHash, S3ComputedContentSHA256: actual },
    });
  }

  private verify(values: FinalChecksums): void {
    for (const [algorithm, expected] of this.expected) verifyChecksum(algorithm, values.get(algorithm)!, expected);
    this.result = bodyDigests(values);
  }

  digests(): BodyDigests {
    if (!this.result) throw new Error('The body has not been read completely');
    return this.result;
  }
}

function trailerAlgorithm(name: string): ChecksumAlgorithm {
  const algorithm = name.startsWith(checksumPrefix) ? checksumAlgorithm(name.slice(checksumPrefix.length)) : undefined;
  if (!algorithm || algorithm === 'md5') throw new S3Error('InvalidRequest', 'The value specified in the x-amz-trailer header is not supported');
  return algorithm;
}
