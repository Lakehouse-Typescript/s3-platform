import assert from 'node:assert/strict';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { test } from 'node:test';
import {
  checksumAlgorithm, checksumAlgorithms, combineChecksums, createChecksum, ExpectedDigests, isCombinable, multipartChecksumType,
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
  for (const [algorithm, expected] of [
    ['crc32', 'cbf43926'], ['crc32c', 'e3069283'], ['crc64nvme', 'ae8b14860a799888'],
    ['xxhash64', '8cb841db40e6ae83'], ['xxhash3', '72dcb18b67a17dff'], ['xxhash128', '33119477ede5dcd5e9716427681d5860'],
  ]) assert.equal(digest(algorithm, Buffer.from('1234'), Buffer.from('56789')).toString('hex'), expected);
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

test('agrees with the original XXHash library at every length', () => {
  const source = Buffer.concat(Array.from({ length: 100 }, (_, index) => createHash('sha256').update(String(index)).digest()));
  // XXH3 has a formula for each of these ranges. The values are the SHA-256 of all digests in the range, as XXHash 0.8.4 computes them.
  const ranges = [[0, 3], [4, 8], [9, 16], [17, 128], [129, 240], [241, 3200]];
  for (const [algorithm, expected] of Object.entries({
    xxhash64: ['0a535471011629e0', 'e56af1cf2478a037', '1aa6bde514c5bba8', '855426b98eb63fc0', '9b5eb924afe23bef', '51907d489fcbdf6a'],
    xxhash3: ['dc2608daa96f5f8a', 'fc9d0a993f68527e', 'eb749759deb47d92', '37116ae31da1d7a0', 'd637bc1f6606191f', '44c547560ec485b6'],
    xxhash128: ['a10d6a9b0f275dfc', '958005ccaaefb78d', '97c8f650687b84e2', 'a04cb9e8d2e1b955', '0a4ed6e0e7f019d4', '4e9baa1f992a3aca'],
  })) {
    for (const [index, [first, last]] of ranges.entries()) {
      const all = createHash('sha256');
      for (let length = first; length <= last; length++) {
        const bytes = source.subarray(0, length);
        const result = digest(algorithm, bytes);
        all.update(result);
        const cut = randomInt(0, length + 1);
        assert.deepEqual(digest(algorithm, bytes.subarray(0, cut), bytes.subarray(cut)), result, `${algorithm} of ${length} bytes, cut at ${cut}`);
      }
      assert.equal(all.digest('hex').slice(0, 16), expected[index], `${algorithm} of ${first} to ${last} bytes`);
    }
    const large = randomBytes(700_000);
    const pieces = [];
    for (let from = 0; from < large.length;) pieces.push(large.subarray(from, from += randomInt(1, 5000)));
    assert.deepEqual(digest(algorithm, ...pieces), digest(algorithm, large), algorithm);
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
  const actual = new Map(checksumAlgorithms.map((algorithm) => [algorithm, digest(algorithm, Buffer.from('data'))]));
  const other = Object.fromEntries(checksumAlgorithms.map((algorithm) => [algorithm, digest(algorithm, Buffer.from('other')).toString('base64')]));
  const right = new ExpectedDigests();
  right.addContentMd5(actual.get('md5').toString('base64'));
  for (const [algorithm, value] of actual) right.add(algorithm, value.toString('base64'));
  right.verify(actual);
  for (const algorithm of checksumAlgorithms) {
    const wrong = new ExpectedDigests();
    wrong.add(algorithm, other[algorithm]);
    wrong.add(algorithm, other[algorithm]);
    assert.throws(() => wrong.verify(actual), { code: 'BadDigest', status: 400, message: `The ${algorithm.toUpperCase()} you specified did not match the calculated checksum` });
    const conflicting = () => wrong.add(algorithm, actual.get(algorithm).toString('base64'));
    assert.throws(conflicting, { code: 'InvalidRequest', message: /Conflicting/u });
    for (const value of ['AAAA', 'AAAAAA', other[algorithm].replaceAll('=', '') + '!', '']) {
      assert.throws(() => wrong.add(algorithm, value), { code: 'InvalidRequest', message: `Value for x-amz-checksum-${algorithm} header is invalid` });
    }
  }
  const header = new ExpectedDigests();
  assert.throws(() => header.addContentMd5('invalid'), { code: 'InvalidDigest' });
  header.addContentMd5(other.md5);
  assert.throws(() => header.verify(actual), { code: 'BadDigest', message: /Content-MD5/u });
});

test('knows which checksum types an algorithm supports', () => {
  assert.equal(checksumAlgorithm('CRC64NVME'), 'crc64nvme');
  assert.equal(checksumAlgorithm('crc16'), undefined);
  assert.equal(checksumAlgorithm('toString'), undefined);
  assert.equal(isCombinable('sha256'), false);
  assert.equal(multipartChecksumType('crc32'), 'COMPOSITE');
  assert.equal(multipartChecksumType('crc64nvme'), 'FULL_OBJECT');
  assert.equal(multipartChecksumType('crc32c', 'FULL_OBJECT'), 'FULL_OBJECT');
  for (const algorithm of ['sha1', 'sha256', 'sha512', 'md5', 'xxhash64', 'xxhash3', 'xxhash128']) {
    assert.equal(multipartChecksumType(algorithm), 'COMPOSITE');
    assert.throws(() => multipartChecksumType(algorithm, 'FULL_OBJECT'), { code: 'InvalidRequest' });
  }
  assert.throws(() => multipartChecksumType('crc64nvme', 'COMPOSITE'), { code: 'InvalidRequest' });
});
