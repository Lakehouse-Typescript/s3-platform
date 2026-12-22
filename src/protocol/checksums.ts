import { createHash, timingSafeEqual } from 'node:crypto';
import { S3Error } from './errors.js';

export type ChecksumAlgorithm = 'crc32' | 'crc32c' | 'crc64nvme' | 'sha1' | 'sha256' | 'md5';

export interface Checksum {
  update(bytes: Uint8Array): void;
  digest(): Buffer;
}

function crcTable(polynomial: number): Uint32Array {
  const table = new Uint32Array(256);
  for (let index = 0; index < table.length; index++) {
    let value = index;
    for (let bit = 0; bit < 8; bit++) {
      value = (value >>> 1) ^ ((value & 1) ? polynomial : 0);
    }
    table[index] = value >>> 0;
  }
  return table;
}

const crc32Table = crcTable(0xedb88320);
const crc32cTable = crcTable(0x82f63b78);

function crc64Table(): { high: Uint32Array; low: Uint32Array } {
  const high = new Uint32Array(256);
  const low = new Uint32Array(256);
  for (let index = 0; index < 256; index++) {
    let value = BigInt(index);
    for (let bit = 0; bit < 8; bit++) {
      value = (value >> 1n) ^ ((value & 1n) ? 0x9a6c9329ac4bc9b5n : 0n);
    }
    high[index] = Number(value >> 32n);
    low[index] = Number(value & 0xffffffffn);
  }
  return { high, low };
}

const crc64 = crc64Table();

export function createChecksum(algorithm: ChecksumAlgorithm): Checksum {
  if (algorithm === 'crc32' || algorithm === 'crc32c') {
    const table = algorithm === 'crc32' ? crc32Table : crc32cTable;
    let value = 0xffffffff;
    return {
      update(bytes) {
        for (const byte of bytes) value = (value >>> 8) ^ table[(value ^ byte) & 0xff]!;
      },
      digest() {
        const result = Buffer.allocUnsafe(4);
        result.writeUInt32BE((value ^ 0xffffffff) >>> 0);
        return result;
      },
    };
  }
  if (algorithm === 'crc64nvme') {
    let high = 0xffffffff;
    let low = 0xffffffff;
    return {
      update(bytes) {
        for (const byte of bytes) {
          const index = (low ^ byte) & 0xff;
          low = ((low >>> 8) | (high << 24)) ^ crc64.low[index]!;
          high = (high >>> 8) ^ crc64.high[index]!;
        }
      },
      digest() {
        const result = Buffer.allocUnsafe(8);
        result.writeUInt32BE((high ^ 0xffffffff) >>> 0, 0);
        result.writeUInt32BE((low ^ 0xffffffff) >>> 0, 4);
        return result;
      },
    };
  }
  const hash = createHash(algorithm);
  return {
    update(bytes) { hash.update(bytes); },
    digest() { return hash.digest(); },
  };
}

export function checksumAlgorithm(name: string): ChecksumAlgorithm | undefined {
  switch (name.toLowerCase()) {
    case 'crc32': case 'crc32c': case 'crc64nvme': case 'sha1': case 'sha256': case 'md5':
      return name.toLowerCase() as ChecksumAlgorithm;
    default: return undefined;
  }
}

export function verifyChecksum(actual: Buffer, encoded: string): void {
  const expected = Buffer.from(encoded, 'base64');
  if (expected.length !== actual.length || expected.toString('base64') !== encoded) {
    throw new S3Error('InvalidDigest', 'The checksum is not a valid base64 digest');
  }
  if (!timingSafeEqual(actual, expected)) {
    throw new S3Error('BadDigest', 'The checksum does not match the received data');
  }
}
