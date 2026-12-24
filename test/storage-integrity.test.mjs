import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readdir, readFile, truncate, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { errorCode, startServer } from './support/server.mjs';

const mib = 1024 ** 2;
let s3;
before(async () => { s3 = await startServer(); });
after(() => s3.stop());

async function files() {
  const root = join(s3.store.directory, 'blobs');
  return new Set((await Promise.all((await readdir(root)).map(async (name) => (await readdir(join(root, name))).map((file) => join(root, name, file))))).flat());
}
/** Runs something, and gives the files that it created. */
async function created(action) {
  const known = await files();
  await action();
  return [...await files()].filter((file) => !known.has(file));
}
async function flip(file, position) {
  const bytes = await readFile(file);
  bytes[position] ^= 1;
  await writeFile(file, bytes);
}
const get = (Bucket, Key, headers = {}) => s3.raw('GET', `/${Bucket}/${Key}`, { headers });
/** The error is in the log, for the operator. */
function logged(pattern) {
  const errors = s3.errors.splice(0);
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, pattern);
}

test('detects truncated and modified stored objects on full reads', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(200_000);
  const [file] = await created(() => s3.put(Bucket, 'a', body));
  await flip(file, 77_777);
  const { status, text } = await get(Bucket, 'a');
  assert.deepEqual([status, errorCode(text)], [500, 'InternalError']);
  logged(/integrity check: the \w+ checksum of "a" does not match/u);
  await assert.rejects(s3.run('CopyObject', { Bucket, Key: 'copy', CopySource: `${Bucket}/a`, ChecksumAlgorithm: 'SHA256' }));
  logged(/integrity check/u);
  // A range has no checksum of its own.
  assert.equal((await get(Bucket, 'a', { range: 'bytes=0-9' })).status, 206);
  await flip(file, 77_777);
  assert.ok((await get(Bucket, 'a')).bytes.equals(body));
  await writeFile(file, Buffer.concat([body, Buffer.from('extra')]));
  assert.ok((await get(Bucket, 'a')).bytes.equals(body));
  await truncate(file, 100_000);
  assert.equal((await get(Bucket, 'a')).status, 500);
  logged(/shorter/u);
});

test('never completes the download of a large object that is damaged', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(5 * mib);
  for (const ChecksumAlgorithm of ['CRC32', 'CRC32C', 'CRC64NVME', 'SHA1', 'SHA256']) {
    const [file] = await created(() => s3.put(Bucket, ChecksumAlgorithm, body, { ChecksumAlgorithm }));
    assert.ok((await get(Bucket, ChecksumAlgorithm)).bytes.equals(body));
    await flip(file, 5);
    await assert.rejects(get(Bucket, ChecksumAlgorithm));
    logged(/integrity check/u);
  }
});

test('checks the parts of an object, also when a range covers only some', async () => {
  const Bucket = await s3.bucket();
  for (const ChecksumType of ['COMPOSITE', 'FULL_OBJECT']) {
    const upload = { Bucket, Key: ChecksumType };
    const { UploadId } = await s3.run('CreateMultipartUpload', { ...upload, ChecksumAlgorithm: 'CRC32C', ChecksumType });
    const bodies = [randomBytes(5 * mib), randomBytes(100_000)];
    const Parts = [];
    let second;
    for (const [index, Body] of bodies.entries()) {
      [second] = await created(async () => {
        const { ETag, ChecksumCRC32C } = await s3.run('UploadPart', { ...upload, UploadId, PartNumber: index + 1, Body, ChecksumAlgorithm: 'CRC32C' });
        Parts.push({ ETag, ChecksumCRC32C, PartNumber: index + 1 });
      });
    }
    await s3.run('CompleteMultipartUpload', { ...upload, UploadId, MultipartUpload: { Parts } });
    assert.ok((await get(Bucket, ChecksumType)).bytes.equals(Buffer.concat(bodies)));
    await flip(second, 99_999);
    await assert.rejects(get(Bucket, ChecksumType));
    logged(/crc32c checksum of part 2 of "\w+" does not match/u);
    assert.equal((await s3.raw('GET', `/${Bucket}/${ChecksumType}?partNumber=2`)).status, 500);
    logged(/part 2/u);
    assert.ok((await s3.raw('GET', `/${Bucket}/${ChecksumType}?partNumber=1`)).bytes.equals(bodies[0]));
  }
});

test('checks small objects in the database as well', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'small', 'original');
  const database = new DatabaseSync(join(s3.store.directory, 'metadata.sqlite'));
  try {
    database.exec('PRAGMA busy_timeout=30000');
    assert.equal(database.prepare('UPDATE inline_blobs SET data=? WHERE data=?').run(Buffer.from('originaX'), Buffer.from('original')).changes, 1);
  } finally { database.close(); }
  const { status, text } = await get(Bucket, 'small');
  assert.deepEqual([status, errorCode(text)], [500, 'InternalError']);
  logged(/integrity check/u);
});
