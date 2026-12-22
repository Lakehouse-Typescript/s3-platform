import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { verifiedRequestBody } from '../dist/protocol/body.js';
import { parseRequestTarget } from '../dist/protocol/request.js';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const good = 'a'.repeat(64);
const bad = 'b'.repeat(64);
const crc = 'NSRBwg=='; // CRC32 of abc
const signed = 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD';
const trailer = 'STREAMING-UNSIGNED-PAYLOAD-TRAILER';
const signedTrailer = signed + '-TRAILER';
const streaming = { 'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': '3' };
const declared = { ...streaming, 'x-amz-trailer': 'x-amz-checksum-crc32' };
const unsignedWire = `3\r\nabc\r\n0\r\nx-amz-checksum-crc32:${crc}\r\n\r\n`;
const signedWire = (end = '') => `3;chunk-signature=${good}\r\nabc\r\n0;chunk-signature=${good}\r\n${end}\r\n`;

async function read(payloadHash, wire, headers = {}, target = '/', maximum = 100) {
  const signature = { payloadHash, seedSignature: good, verifyChunk: (_previous, _hash, value) => value === good,
    verifyTrailer: (_previous, _hash, value) => value === 'valid' };
  const bytes = Buffer.from(wire);
  const source = (async function* () {
    for (let i = 0; i < bytes.length; i += 7) yield bytes.subarray(i, i + 7);
  })();
  const chunks = [];
  for await (const chunk of verifiedRequestBody(source, signature, headers, parseRequestTarget(target), maximum)) chunks.push(chunk);
  return Buffer.concat(chunks).toString();
}

test('verifies plain bodies, hashes and checksums', async () => {
  assert.equal(await read(hash('abc'), 'abc', { 'content-length': '3', 'x-amz-checksum-crc32': crc }), 'abc');
  assert.equal(await read('UNSIGNED-PAYLOAD', 'abc', {}, '/?x-amz-checksum-crc32=' + encodeURIComponent(crc)), 'abc');
  assert.equal(await read('UNSIGNED-PAYLOAD', '', {}), '');
  await assert.rejects(read('UNSIGNED-PAYLOAD', '', {}, '/', -1), RangeError);
  const cases = [
    ['UNSIGNED-PAYLOAD', '', { 'content-length': '-1' }, '/', 100, 'InvalidArgument'],
    ['UNSIGNED-PAYLOAD', '', { 'content-length': '101' }, '/', 100, 'EntityTooLarge'],
    ['UNSIGNED-PAYLOAD', 'abc', { 'content-length': '2' }, '/', 100, 'EntityTooLarge'],
    ['UNSIGNED-PAYLOAD', 'ab', { 'content-length': '3' }, '/', 100, 'InvalidRequest'],
    [hash('different'), 'abc', {}, '/', 100, 'XAmzContentSHA256Mismatch'],
    ['UNSIGNED-PAYLOAD', 'abc', { 'x-amz-checksum-unknown': 'AA==' }, '/', 100, 'NotImplemented'],
    ['UNSIGNED-PAYLOAD', 'abc', { 'x-amz-checksum-crc32': 'AAAAAA==' }, '/', 100, 'BadDigest'],
    ['UNSIGNED-PAYLOAD', 'abc', { 'content-md5': 'invalid' }, '/', 100, 'InvalidDigest'],
    ['UNSIGNED-PAYLOAD', 'abc', { 'x-amz-checksum-crc32': crc }, '/?x-amz-checksum-crc32=AAAAAA%3D%3D', 100, 'InvalidRequest'],
  ];
  for (const [payload, wire, headers, target, maximum, code] of cases) {
    await assert.rejects(read(payload, wire, headers, target, maximum), { code });
  }
});

test('decodes signed chunks and validates signed and unsigned trailers', async () => {
  assert.equal(await read(signed, signedWire(), streaming), 'abc');
  assert.equal(await read(trailer, unsignedWire, declared), 'abc');
  const end = `x-amz-checksum-crc32:${crc}\r\nx-amz-trailer-signature:valid\r\n`;
  assert.equal(await read(signedTrailer, signedWire(end), declared), 'abc');
});

test('rejects malformed, oversized and unauthenticated chunk streams', async () => {
  const cases = [
    [signed, '', {}, 'InvalidRequest'],
    [signed, '', { ...streaming, 'content-encoding': 'gzip' }, 'InvalidRequest'],
    [trailer, '', streaming, 'InvalidRequest'],
    [trailer, '', { ...streaming, 'x-amz-trailer': 'x-amz-checksum-crc32,x-amz-checksum-crc32' }, 'InvalidRequest'],
    [trailer, '', { ...streaming, 'x-amz-trailer': 'other' }, 'InvalidRequest'],
    [trailer, '', { ...streaming, 'x-amz-trailer': 'x-amz-checksum-md5' }, 'NotImplemented'],
    [signed, 'incomplete', streaming, 'InvalidRequest'],
    [signed, 'a'.repeat(8200), streaming, 'InvalidRequest'],
    [signed, '3\nabc', streaming, 'InvalidRequest'],
    [signed, '3\r\nabc\r\n', streaming, 'InvalidRequest'],
    [signed, `3;chunk-signature=${bad}\r\nabc\r\n`, streaming, 'SignatureDoesNotMatch'],
    [signed, `5;chunk-signature=${good}\r\nabc`, streaming, 'EntityTooLarge'],
    [signed, `3;chunk-signature=${good}\r\na`, streaming, 'InvalidRequest'],
    [signed, `3;chunk-signature=${good}\r\nabcBAD\r\n`, streaming, 'InvalidRequest'],
    [signed, signedWire('extra\r\n'), streaming, 'InvalidRequest'],
    [signed, signedWire() + 'extra', streaming, 'InvalidRequest'],
    [trailer, '3\r\nabc\r\n0\r\nbad\r\n\r\n', declared, 'InvalidRequest'],
    [trailer, '3\r\nabc\r\n0\r\nother:value\r\n\r\n', declared, 'InvalidRequest'],
    [trailer, `3\r\nabc\r\n0\r\nx-amz-checksum-crc32:${crc}\r\nx-amz-checksum-crc32:${crc}\r\n\r\n`, declared, 'InvalidRequest'],
    [trailer, '3\r\nabc\r\n0\r\n\r\n', declared, 'InvalidRequest'],
    [trailer, unsignedWire, { ...declared, 'x-amz-checksum-crc32': 'AAAAAA==' }, 'InvalidRequest'],
    [trailer, `3\r\nabc\r\n0\r\nx-amz-checksum-crc32:${crc}\r\nx-amz-trailer-signature:unexpected\r\n\r\n`, declared, 'InvalidRequest'],
    [signedTrailer, signedWire(`x-amz-checksum-crc32:${crc}\r\n`), declared, 'SignatureDoesNotMatch'],
    [signedTrailer, signedWire(`x-amz-checksum-crc32:${crc}\r\nx-amz-trailer-signature:bad\r\n`), declared, 'SignatureDoesNotMatch'],
  ];
  for (const [payload, wire, headers, code] of cases) await assert.rejects(read(payload, wire, headers), { code });
});
