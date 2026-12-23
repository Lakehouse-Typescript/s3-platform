import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { crc32 } from 'node:zlib';
import { objectBody, RequestBody } from '../dist/protocol/body.js';
import { parseRequestTarget, RequestHeaders } from '../dist/protocol/request.js';
import { verifySignatureV4 } from '../dist/protocol/sigv4.js';
import { chunked, sha256, sign } from './support/signer.mjs';

const credentials = { accessKeyId: 'TESTKEY', secretAccessKey: 'long-secret-for-body-tests' };
const unsigned = 'UNSIGNED-PAYLOAD';
const crc = (value) => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(crc32(value)); return bytes.toString('base64'); };
const md5 = (value, encoding = 'base64') => createHash('md5').update(value).digest(encoding);

async function* pieces(bytes, size) { for (let at = 0; at < bytes.length; at += size) yield bytes.subarray(at, at + size); }
function body(source, headers = {}, { payloadHash = unsigned, signature, size = 7, path = '/', ...options } = {}) {
  return new RequestBody(pieces(Buffer.from(source), size), signature ?? { payloadHash, seedSignature: '', verifyChunk: () => false, verifyTrailer: () => false },
    RequestHeaders.from(headers), parseRequestTarget(path), { maximumBytes: 1000, ...options });
}
async function read(value) {
  const chunks = [];
  for await (const chunk of value) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString();
}

test('computes digests while plain data passes through', async () => {
  const value = objectBody('hello', ['crc32', 'crc32']);
  assert.equal(value.size, 5);
  assert.throws(() => value.digests(), /not been read/u);
  assert.equal(await read(value), 'hello');
  assert.deepEqual(value.digests(), { md5: md5('hello', 'hex'), checksums: { crc32: crc('hello') } });
  // The MD5 is always there for the entity tag, but it is only a checksum if somebody wants it.
  const both = objectBody('hello', ['md5']);
  await read(both);
  assert.deepEqual(both.digests(), { md5: md5('hello', 'hex'), checksums: { md5: md5('hello') } });
  const stream = objectBody(pieces(Buffer.from('hello'), 2));
  assert.equal(stream.size, undefined);
  assert.equal(await read(stream), 'hello');
  assert.deepEqual(Object.keys(stream.digests().checksums), ['crc64nvme']);
});

test('verifies size, payload hash, MD5 and checksum headers', async () => {
  const headers = { 'content-length': '5', 'content-md5': md5('hello'), 'x-amz-checksum-crc32': crc('hello') };
  const value = body('hello', headers, { payloadHash: sha256('hello').toUpperCase(), etag: true, algorithms: ['sha1'] });
  assert.throws(() => value.digests(), /not been read/u);
  assert.equal(await read(value), 'hello');
  assert.deepEqual(value.digests(), { md5: md5('hello', 'hex'),
    checksums: { crc32: crc('hello'), sha1: createHash('sha1').update('hello').digest('base64') } });
  assert.equal(await read(body('hello', {}, { path: `/?x-amz-checksum-crc32=${encodeURIComponent(crc('hello'))}` })), 'hello');
  const reject = (source, changes, code, options) => assert.rejects(async () => read(body(source, { ...headers, ...changes }, options)), { code });
  await reject('hallo', {}, 'BadDigest');
  await reject('hallo', { 'content-md5': undefined }, 'BadDigest');
  await reject('hell', {}, 'IncompleteBody');
  await reject('hello!', {}, 'InvalidRequest');
  await reject('hello', {}, 'XAmzContentSHA256Mismatch', { payloadHash: sha256('other') });
  await reject('hello', { 'content-md5': 'bad' }, 'InvalidDigest');
  await reject('hello', { 'x-amz-checksum-crc32': 'bad' }, 'InvalidRequest');
  await reject('hello', { 'x-amz-checksum-sha1': 'bad' }, 'InvalidRequest');
  await reject('hello', { 'x-amz-checksum-crc32': undefined, 'x-amz-checksum-md5': 'bad' }, 'InvalidRequest');
  await reject('hello', { 'x-amz-checksum-crc32': undefined, 'x-amz-checksum-md5': md5('other') }, 'BadDigest');
  await reject('hello', { 'x-amz-checksum-other': 'bad' }, 'InvalidRequest');
  await reject('hello', { 'content-length': '-1' }, 'InvalidArgument');
  await reject('hello', { 'content-length': '1001' }, 'EntityTooLarge');
  await reject('hello', {}, 'InvalidRequest', { path: '/?x-amz-checksum-crc32=other' });
  await reject('x'.repeat(1001), { 'content-length': undefined }, 'EntityTooLarge');
  assert.equal(await read(body('hello', { 'x-amz-checksum-crc32': 'about the whole object', 'x-amz-checksum-type': 'x' }, { verifyDeclared: false })), 'hello');
});

async function streamed(chunks, { trailers, corrupt, changes = {}, payloadHash, size } = {}) {
  const decoded = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)));
  const marker = payloadHash ?? 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD' + (trailers ? '-TRAILER' : '');
  const signed = sign({ method: 'PUT', path: '/b/k', credentials, payloadHash: marker, headers: {
    host: 'localhost', 'x-amz-decoded-content-length': decoded.length, ...(trailers ? { 'x-amz-trailer': Object.keys(trailers).join(', ') } : {}), ...changes } });
  const signature = await verifySignatureV4('PUT', parseRequestTarget('/b/k'), RequestHeaders.from(signed.headers),
    { region: 'us-east-1', resolveCredential: () => credentials });
  const source = chunked(chunks, { ...(marker.includes('AWS4') ? { signed } : {}), trailers, corrupt });
  return { source, value: (from = source) => body(from, signed.headers, { signature, size: size ?? 7, etag: true }) };
}

test('decodes signed chunks however the network splits them', async () => {
  for (const size of [1, 5, 64, 10_000]) {
    const { value } = await streamed(['hello ', 'x'.repeat(300), 'world'], { size });
    const upload = value();
    assert.equal(await read(upload), 'hello ' + 'x'.repeat(300) + 'world');
    assert.equal(upload.digests().md5, md5('hello ' + 'x'.repeat(300) + 'world', 'hex'));
  }
  assert.equal(await read((await streamed([])).value()), '');
});

test('verifies trailers', async () => {
  const trailers = { 'x-amz-checksum-crc32': crc('hello') };
  const signed = await streamed(['hel', 'lo'], { trailers });
  assert.equal(await read(signed.value()), 'hello');
  // Some clients leave out the last empty line.
  assert.equal(await read(signed.value(signed.source.subarray(0, -2))), 'hello');
  const plain = await streamed(['hel', 'lo'], { trailers, payloadHash: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER' });
  const upload = plain.value();
  assert.equal(await read(upload), 'hello');
  assert.deepEqual(upload.digests().checksums, { crc32: crc('hello') });
  const withMd5 = (await streamed(['hel', 'lo'], { trailers: { 'x-amz-checksum-md5': md5('hello') } })).value();
  assert.equal(await read(withMd5), 'hello');
  assert.deepEqual(withMd5.digests().checksums, { md5: md5('hello') });
});

test('refuses streams that were changed', async () => {
  const trailers = { 'x-amz-checksum-crc32': crc('hello') };
  const unsignedTrailer = { trailers, payloadHash: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER' };
  const reject = async (options, code, change = (source) => source) => {
    const { source, value } = await streamed(['hel', 'lo'], options);
    await assert.rejects(async () => read(value(Buffer.from(change(source.toString('latin1')), 'latin1'))), { code }, change.toString());
  };
  await reject({ corrupt: 0 }, 'SignatureDoesNotMatch');
  await reject({ corrupt: 2 }, 'SignatureDoesNotMatch');
  await reject({ trailers, corrupt: 'trailer' }, 'SignatureDoesNotMatch');
  await reject({}, 'SignatureDoesNotMatch', (source) => source.replace('hel', 'hal'));
  await reject({ trailers: { 'x-amz-checksum-crc32': crc('other') } }, 'BadDigest');
  await reject({}, 'IncompleteBody', (source) => source.slice(0, 100));
  await reject({}, 'IncompleteBody', (source) => source.slice(0, 10));
  await reject({}, 'InvalidRequest', (source) => source + 'more');
  await reject({ trailers }, 'InvalidRequest', (source) => source + 'more');
  await reject({}, 'InvalidRequest', (source) => source.replace('\r\n', '\n'));
  await reject({}, 'InvalidRequest', (source) => source.replace(/^3/u, '6'));
  await reject({}, 'InvalidRequest', (source) => source.replace(/;chunk-signature=\w+/u, ''));
  await reject({}, 'InvalidRequest', (source) => source.replace('hel\r\n', 'helxx\r\n'));
  await reject({}, 'InvalidRequest', () => 'a'.repeat(9000));
  await reject(unsignedTrailer, 'InvalidRequest', (source) => source.replace('x-amz-checksum-crc32', 'x-amz-checksum-crc32c'));
  await reject(unsignedTrailer, 'InvalidRequest', (source) => source.replace(/(x-amz-checksum-crc32:.*\r\n)/u, '$1$1'));
  await reject(unsignedTrailer, 'InvalidRequest', (source) => source.replace(/x-amz-checksum-crc32:.*\r\n/u, ''));
  await reject(unsignedTrailer, 'InvalidRequest', (source) => source.replace(/x-amz-checksum-crc32:/u, ''));
  await reject({ changes: { 'x-amz-decoded-content-length': 9 } }, 'IncompleteBody');
  await reject({ trailers: { 'x-amz-checksum-md5': md5('other') } }, 'BadDigest');
  await reject({ trailers: { other: 'x' } }, 'InvalidRequest');
  await reject({ trailers, changes: { 'x-amz-trailer': 'x-amz-checksum-crc32,x-amz-checksum-crc32' } }, 'InvalidRequest');
  await reject({ trailers, changes: { 'x-amz-checksum-crc32': crc('other') } }, 'InvalidRequest');
  assert.throws(() => body('', {}, { payloadHash: 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD' }), { code: 'MissingContentLength', status: 411 });
});
