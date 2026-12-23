import { createHash, timingSafeEqual } from 'node:crypto';
import { crc32 as nativeCrc32 } from 'node:zlib';
import { crcModule } from './crc-wasm.js';
import { S3Error } from './errors.js';
import { loadModule } from './web-assembly.js';
import { createXxHash } from './xxhash.js';

/** The checksums that S3 knows, with the length of their digests in bytes. */
const digestBytes = {
  crc32: 4, crc32c: 4, crc64nvme: 8, sha1: 20, sha256: 32, sha512: 64, md5: 16, xxhash64: 8, xxhash3: 8, xxhash128: 16,
} as const;
export type ChecksumAlgorithm = keyof typeof digestBytes;
export const checksumAlgorithms = Object.keys(digestBytes) as readonly ChecksumAlgorithm[];
/** Whether a checksum covers the whole object or the checksums of its parts. */
export type ChecksumType = 'FULL_OBJECT' | 'COMPOSITE';
/** Checksums in Base64, by algorithm. */
export type Checksums = Readonly<Partial<Record<ChecksumAlgorithm, string>>>;

export interface Checksum {
  update(bytes: Uint8Array): void;
  digest(): Buffer;
}

interface CrcKernels {
  readonly memory: { readonly buffer: ArrayBuffer };
  crc64(state: bigint, pointer: number, length: number): bigint;
  crc32(table: number, state: number, pointer: number, length: number): number;
  multiply(a: bigint, b: bigint, polynomial: bigint, one: bigint): bigint;
}

const windowStart = 65_536;
const windowSize = 262_144;
const crc32cTable = 49_152;
const kernels = loadModule<CrcKernels>(crcModule)!;
const memory = new Uint8Array(kernels.memory.buffer, windowStart, windowSize);

function windows(bytes: Uint8Array, visit: (length: number) => void): void {
  for (let offset = 0; offset < bytes.byteLength; offset += windowSize) {
    const part = bytes.byteLength - offset <= windowSize && offset === 0 ? bytes : bytes.subarray(offset, offset + windowSize);
    memory.set(part);
    visit(part.byteLength);
  }
}

export function createChecksum(algorithm: ChecksumAlgorithm): Checksum {
  if (algorithm === 'crc32') {
    let value = 0;
    return {
      update(bytes) { value = nativeCrc32(bytes, value); },
      digest() { return uint32(value); },
    };
  }
  if (algorithm === 'crc32c') {
    let value = -1;
    return {
      update(bytes) { windows(bytes, (length) => { value = kernels.crc32(crc32cTable, value, windowStart, length); }); },
      digest() { return uint32(~value); },
    };
  }
  if (algorithm === 'crc64nvme') {
    let value = -1n;
    return {
      update(bytes) { windows(bytes, (length) => { value = kernels.crc64(value, windowStart, length); }); },
      digest() { return uint64(~value); },
    };
  }
  if (algorithm === 'xxhash64' || algorithm === 'xxhash3' || algorithm === 'xxhash128') return createXxHash(algorithm);
  const hash = createHash(algorithm);
  return {
    update(bytes) { hash.update(bytes); },
    digest() { return hash.digest(); },
  };
}

function uint32(value: number): Buffer {
  const result = Buffer.allocUnsafe(4);
  result.writeUInt32BE(value >>> 0);
  return result;
}

function uint64(value: bigint): Buffer {
  const result = Buffer.allocUnsafe(8);
  result.writeBigUInt64BE(BigInt.asUintN(64, value));
  return result;
}

const crcParameters = {
  crc32: { bits: 32, polynomial: 0xedb88320n },
  crc32c: { bits: 32, polynomial: 0x82f63b78n },
  crc64nvme: { bits: 64, polynomial: 0x9a6c9329ac4bc9b5n },
} as const;

export type CombinableAlgorithm = keyof typeof crcParameters;

export function isCombinable(algorithm: ChecksumAlgorithm): algorithm is CombinableAlgorithm {
  return Object.hasOwn(crcParameters, algorithm);
}

/**
 * Computes the checksum of concatenated parts from the checksum and length of
 * each part. The data itself is not needed: appending n bytes multiplies the
 * earlier checksum by x^8n modulo the polynomial.
 */
export function combineChecksums(
  algorithm: CombinableAlgorithm, parts: Iterable<{ readonly checksum: string; readonly size: number }>,
): string {
  const { bits, polynomial } = crcParameters[algorithm];
  const one = 1n << BigInt(bits - 1);
  const multiply = (a: bigint, b: bigint) => BigInt.asUintN(64, kernels.multiply(a, b, polynomial, one));
  const shifts = new Map<number, bigint>();
  const shift = (length: number): bigint => {
    const cached = shifts.get(length);
    if (cached !== undefined) return cached;
    let result = one;
    // x^8: one byte. Squaring it walks through the powers of two of the length.
    let power = one >> 8n;
    for (let rest = length; rest > 0; rest = Math.floor(rest / 2)) {
      if (rest % 2 === 1) result = multiply(result, power);
      power = multiply(power, power);
    }
    shifts.set(length, result);
    return result;
  };
  let combined = 0n;
  for (const { checksum, size } of parts) {
    const bytes = Buffer.from(checksum, 'base64');
    const value = bits === 32 ? BigInt(bytes.readUInt32BE()) : bytes.readBigUInt64BE();
    combined = (combined === 0n ? 0n : multiply(combined, shift(size))) ^ value;
  }
  return (bits === 32 ? uint32(Number(combined)) : uint64(combined)).toString('base64');
}

export function checksumAlgorithm(name: string): ChecksumAlgorithm | undefined {
  const lower = name.toLowerCase();
  return Object.hasOwn(digestBytes, lower) ? lower as ChecksumAlgorithm : undefined;
}

/** Digests that a client sent, in Base64. The MD5 can come as a checksum, and in the older header Content-MD5 too. */
export class ExpectedDigests {
  private readonly checksums = new Map<ChecksumAlgorithm, string>();
  private contentMd5: string | undefined;

  private assertFormat(algorithm: ChecksumAlgorithm, encoded: string, error: () => S3Error): void {
    const decoded = Buffer.from(encoded, 'base64');
    if (decoded.length !== digestBytes[algorithm] || decoded.toString('base64') !== encoded) throw error();
  }

  addContentMd5(encoded: string): void {
    this.assertFormat('md5', encoded, () => new S3Error('InvalidDigest', 'The Content-MD5 you specified was invalid'));
    this.contentMd5 = encoded;
  }

  add(algorithm: ChecksumAlgorithm, encoded: string): void {
    this.assertFormat(algorithm, encoded, () => new S3Error('InvalidRequest', `Value for x-amz-checksum-${algorithm} header is invalid`));
    if ((this.checksums.get(algorithm) ?? encoded) !== encoded) throw new S3Error('InvalidRequest', 'Conflicting checksum values');
    this.checksums.set(algorithm, encoded);
  }

  verify(actual: ReadonlyMap<ChecksumAlgorithm, Buffer>): void {
    const matches = (algorithm: ChecksumAlgorithm, encoded: string) => timingSafeEqual(actual.get(algorithm)!, Buffer.from(encoded, 'base64'));
    if (this.contentMd5 !== undefined && !matches('md5', this.contentMd5)) throw new S3Error('BadDigest', 'The Content-MD5 you specified did not match what we received');
    for (const [algorithm, encoded] of this.checksums) {
      if (!matches(algorithm, encoded)) throw new S3Error('BadDigest', `The ${algorithm.toUpperCase()} you specified did not match the calculated checksum`);
    }
  }
}

/** The checksum type S3 uses for a multipart upload, after checking that the algorithm supports it. */
export function multipartChecksumType(algorithm: ChecksumAlgorithm, requested?: ChecksumType): ChecksumType {
  const type = requested ?? (algorithm === 'crc64nvme' ? 'FULL_OBJECT' : 'COMPOSITE');
  if (type === 'FULL_OBJECT' && !isCombinable(algorithm) || type === 'COMPOSITE' && algorithm === 'crc64nvme') {
    throw new S3Error('InvalidRequest', `The ${type} checksum type cannot be used with the ${algorithm} checksum algorithm`);
  }
  return type;
}
