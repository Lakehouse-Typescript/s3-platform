import assert from 'node:assert/strict';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { test } from 'node:test';
import {
  assertChecksumFormat, checksumAlgorithm, combineChecksums, createChecksum, isCombinable, multipartChecksumType, verifyChecksum,
} from '../dist/protocol/checksums.js';

const digest = (algorithm, ...chunks) => {
  const checksum = createChecksum(algorithm);
  for (const chunk of chunks) checksum.update(chunk);
  return checksum.digest();
};

/** The definition of a reflected CRC, one bit at a time. */
function slowCrc(bits, polynomial, bytes) {
  const mask = (1n << BigInt(bits)) - 1n;
  let value = mask;
  for (const byte of bytes) {
    value ^= BigInt(byte);
    for (let bit = 0; bit < 8; bit++) value = value & 1n ? value >> 1n ^ polynomial : value >> 1n;
  }
  return (value ^ mask).toString(16).padStart(bits / 4, '0');
}
const parameters = { crc32: [32, 0xedb88320n], crc32c: [32, 0x82f63b78n], crc64nvme: [64, 0x9a6c9329ac4bc9b5n] };

test('calculates the published check values', () => {
  for (const [algorithm, expected] of [['crc32', 'cbf43926'], ['crc32c', 'e3069283'], ['crc64nvme', 'ae8b14860a799888']]) {
    const result = digest(algorithm, Buffer.from('1234'), Buffer.from('56789'));
    assert.equal(result.toString('hex'), expected);
    verifyChecksum(algorithm, result, result.toString('base64'));
  }
  assert.equal(digest('md5', Buffer.from('a')).toString('hex'), '0cc175b9c0f1b6a831c399e269772661');
});

test('agrees with the definition of each CRC at every length and alignment', () => {
  const source = randomBytes(200);
  for (const [algorithm, [bits, polynomial]] of Object.entries(parameters)) {
    for (let length = 0; length < 80; length++) {
      const bytes = source.subarray(length % 9, length % 9 + length);
      assert.equal(digest(algorithm, bytes).toString('hex'), slowCrc(bits, polynomial, bytes), `${algorithm} ${length}`);
    }
    // Longer than the window that is copied into WebAssembly memory.
    const large = randomBytes(300_000);
    for (const length of [262_143, 262_144, 262_145, 300_000]) {
      const small = Array.from({ length: Math.ceil(length / 1000) }, (_, index) => large.subarray(index * 1000, Math.min(length, (index + 1) * 1000)));
      assert.equal(digest(algorithm, large.subarray(0, length)).toString('hex'), digest(algorithm, ...small).toString('hex'), `${algorithm} ${length}`);
    }
  }
});

test('combines the checksums of parts into the checksum of the whole', () => {
  for (const algorithm of Object.keys(parameters)) {
    for (let round = 0; round < 50; round++) {
      const parts = Array.from({ length: randomInt(1, 6) }, () => randomBytes(randomInt(0, 3000)));
      const combined = combineChecksums(algorithm, parts.map((part) => ({ checksum: digest(algorithm, part).toString('base64'), size: part.length })));
      assert.equal(combined, digest(algorithm, Buffer.concat(parts)).toString('base64'));
    }
  }
});

test('refuses wrong and malformed values', () => {
  const actual = createHash('sha256').update('data').digest();
  assert.throws(() => verifyChecksum('sha256', actual, Buffer.alloc(32).toString('base64')), { code: 'BadDigest', status: 400 });
  assert.throws(() => verifyChecksum('md5', Buffer.alloc(16, 1), Buffer.alloc(16).toString('base64')), { code: 'BadDigest', message: /Content-MD5/u });
  assert.throws(() => assertChecksumFormat('md5', 'invalid'), { code: 'InvalidDigest' });
  assert.throws(() => assertChecksumFormat('crc32', 'AAAA'), { code: 'InvalidRequest', message: /x-amz-checksum-crc32/u });
  assert.throws(() => assertChecksumFormat('crc32', 'AAAAAA'), { code: 'InvalidRequest' });
});

test('knows which checksum types an algorithm supports', () => {
  assert.equal(checksumAlgorithm('CRC64NVME'), 'crc64nvme');
  assert.equal(checksumAlgorithm('crc16'), undefined);
  assert.equal(isCombinable('sha256'), false);
  assert.equal(multipartChecksumType('crc32'), 'COMPOSITE');
  assert.equal(multipartChecksumType('crc64nvme'), 'FULL_OBJECT');
  assert.equal(multipartChecksumType('crc32c', 'FULL_OBJECT'), 'FULL_OBJECT');
  assert.throws(() => multipartChecksumType('sha1', 'FULL_OBJECT'), { code: 'InvalidRequest' });
  assert.throws(() => multipartChecksumType('crc64nvme', 'COMPOSITE'), { code: 'InvalidRequest' });
});
