import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createChecksum, verifyChecksum } from '../dist/protocol/checksums.js';

test('calculates standard CRC check values across chunks', () => {
  for (const [algorithm, expected] of [
    ['crc32', 'cbf43926'], ['crc32c', 'e3069283'], ['crc64nvme', 'ae8b14860a799888'],
  ]) {
    const checksum = createChecksum(algorithm);
    checksum.update(Buffer.from('1234'));
    checksum.update(Buffer.from('56789'));
    const digest = checksum.digest();
    assert.equal(digest.toString('hex'), expected);
    verifyChecksum(digest, digest.toString('base64'));
    assert.throws(() => verifyChecksum(digest, 'invalid'), (error) => error.code === 'InvalidDigest');
  }
});
