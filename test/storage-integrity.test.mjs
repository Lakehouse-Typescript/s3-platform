import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readdir, readFile, rm, truncate, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { LocalKeyProvider } from '../dist/index.js';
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
  logged(/integrity check: block 1 of "a" does not match its CRC-32/u);
  await assert.rejects(s3.run('CopyObject', { Bucket, Key: 'copy', CopySource: `${Bucket}/a`, ChecksumAlgorithm: 'SHA256' }));
  logged(/integrity check/u);
  // A range is checked too, but only the blocks that it touches.
  assert.ok((await get(Bucket, 'a', { range: 'bytes=0-9' })).bytes.equals(body.subarray(0, 10)));
  assert.ok((await get(Bucket, 'a', { range: 'bytes=131072-131100' })).bytes.equals(body.subarray(131072, 131101)));
  for (const range of ['bytes=77777-77777', 'bytes=65535-65536', 'bytes=-150000']) {
    assert.equal((await get(Bucket, 'a', { range })).status, 500, range);
    logged(/block 1 of "a"/u);
  }
  await flip(file, 77_777);
  assert.ok((await get(Bucket, 'a')).bytes.equals(body));
  await writeFile(file, Buffer.concat([body, Buffer.from('extra')]));
  assert.ok((await get(Bucket, 'a')).bytes.equals(body));
  await truncate(file, 100_000);
  assert.equal((await get(Bucket, 'a')).status, 500);
  logged(/shorter/u);
});

test('never sends a damaged block of a large object', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(5 * mib);
  for (const ChecksumAlgorithm of ['CRC32', 'CRC32C', 'CRC64NVME', 'SHA1', 'SHA256']) {
    const [file] = await created(() => s3.put(Bucket, ChecksumAlgorithm, body, { ChecksumAlgorithm }));
    assert.ok((await get(Bucket, ChecksumAlgorithm)).bytes.equals(body));
    // In the first block, the client gets an error. Later, the answer breaks off before the block.
    await flip(file, 5);
    const { status, text } = await get(Bucket, ChecksumAlgorithm);
    assert.deepEqual([status, errorCode(text)], [500, 'InternalError']);
    logged(/block 0 of/u);
    await flip(file, 5);
    await flip(file, 4 * mib + 5);
    await assert.rejects(get(Bucket, ChecksumAlgorithm));
    logged(/block 64 of/u);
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
    logged(/block 1 of part 2 of "\w+" does not match/u);
    assert.equal((await s3.raw('GET', `/${Bucket}/${ChecksumType}?partNumber=2`)).status, 500);
    logged(/part 2/u);
    assert.ok((await s3.raw('GET', `/${Bucket}/${ChecksumType}?partNumber=1`)).bytes.equals(bodies[0]));
  }
});

test('checks ranges of every block, also the last one that is shorter', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(3 * 65_536 + 1000);
  const [file] = await created(() => s3.put(Bucket, 'a', body));
  for (const [start, end] of [[0, 0], [65_535, 65_536], [196_607, 197_607], [196_608, 197_607], [1, 197_000]]) {
    assert.ok((await get(Bucket, 'a', { range: `bytes=${start}-${end}` })).bytes.equals(body.subarray(start, end + 1)), `${start}-${end}`);
  }
  await flip(file, 197_600);
  assert.ok((await get(Bucket, 'a', { range: 'bytes=0-196607' })).bytes.equals(body.subarray(0, 196_608)));
  assert.equal((await get(Bucket, 'a', { range: 'bytes=196608-196608' })).status, 500);
  logged(/block 3 of "a"/u);
});

test('compares data from before there were CRCs of blocks with the checksum of the object', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(300_000);
  const [file] = await created(() => s3.put(Bucket, 'old', body));
  const database = new DatabaseSync(join(s3.store.directory, 'metadata.sqlite'));
  try {
    database.exec('PRAGMA busy_timeout=30000');
    assert.equal(database.prepare('DELETE FROM crcs WHERE blob=?').run('f:' + file.split('/blobs/')[1]).changes, 1);
  } finally { database.close(); }
  assert.ok((await get(Bucket, 'old')).bytes.equals(body));
  await flip(file, 5);
  assert.equal((await get(Bucket, 'old', { range: 'bytes=0-9' })).status, 206);
  assert.equal((await get(Bucket, 'old')).status, 500);
  logged(/the crc32 checksum of "old" does not match/u);
});

test('a copy keeps the CRCs of its source, and deleting data takes them away', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(300_000);
  await s3.put(Bucket, 'a', body);
  const count = () => {
    const database = new DatabaseSync(join(s3.store.directory, 'metadata.sqlite'), { readOnly: true });
    try { return database.prepare('SELECT count(*) AS n FROM crcs').get().n; } finally { database.close(); }
  };
  const before = count();
  const [copy] = await created(() => s3.run('CopyObject', { Bucket, Key: 'b', CopySource: `${Bucket}/a` }));
  assert.equal(count(), before + 1);
  assert.ok((await get(Bucket, 'b')).bytes.equals(body));
  await flip(copy, 200_000);
  assert.equal((await get(Bucket, 'b')).status, 500);
  logged(/block 3 of "b"/u);
  for (const Key of ['a', 'b']) await s3.run('DeleteObject', { Bucket, Key });
  assert.equal(count(), before - 1);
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


test('a range of a large object in the database is checked without all of it', async (t) => {
  const own = await startServer({}, { storeOptions: { inlineBytes: 2 * mib } });
  t.after(() => own.stop());
  const Bucket = await own.bucket();
  const body = randomBytes(1_500_000);
  await own.put(Bucket, 'big', body);
  const database = new DatabaseSync(join(own.store.directory, 'metadata.sqlite'));
  try {
    database.exec('PRAGMA busy_timeout=30000');
    const { id, data } = database.prepare('SELECT id, data FROM inline_blobs WHERE length(data)=?').get(body.byteLength);
    data[1_400_000] ^= 1;
    database.prepare('UPDATE inline_blobs SET data=? WHERE id=?').run(data, id);
    assert.equal(database.prepare("SELECT count(*) AS n FROM crcs WHERE blob=?").get(`i:${id}`).n, 1);
  } finally { database.close(); }
  const range = (text) => own.raw('GET', `/${Bucket}/big`, { headers: { range: text } });
  assert.ok((await range('bytes=0-9')).bytes.equals(body.subarray(0, 10)));
  assert.equal((await range('bytes=1399990-1400010')).status, 500);
  assert.match(own.errors.splice(0)[0].message, /block 21 of "big" does not match its CRC-32/u);
  assert.equal((await own.raw('GET', `/${Bucket}/big`)).status, 500);
  assert.match(own.errors.splice(0)[0].message, /integrity check/u);
});

test('the scrub compares every file with its CRCs, encrypted or not, and names the damaged ones', async (t) => {
  const own = await startServer({ keyProvider: new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64') }) });
  t.after(() => own.stop());
  const root = join(own.store.directory, 'blobs');
  const all = async () => new Set((await Promise.all((await readdir(root)).map(async (name) => (await readdir(join(root, name))).map((file) => join(root, name, file))))).flat());
  const make = async (action) => { const known = await all(); await action(); return [...await all()].filter((file) => !known.has(file)); };
  const Bucket = await own.bucket();
  const [plain] = await make(() => own.put(Bucket, 'plain', randomBytes(300_000)));
  const [secret] = await make(() => own.run('PutObject', { Bucket, Key: 'secret', Body: randomBytes(300_000), ServerSideEncryption: 'AES256' }));
  await own.put(Bucket, 'small', randomBytes(1000));
  const clean = await own.store.scrub();
  assert.equal(clean.files, 2);
  assert.ok(clean.bytes > 600_000);
  assert.deepEqual(own.errors, []);
  // It keeps to its speed.
  const started = performance.now();
  await own.store.scrub({ bytesPerSecond: 2 * mib });
  assert.ok(performance.now() - started > 200);
  await flip(plain, 1);
  await flip(secret, 250_000);
  assert.equal((await own.store.scrub()).files, 2);
  const messages = own.errors.splice(0).map(({ message }) => message);
  assert.equal(messages.length, 2);
  for (const key of ['plain', 'secret']) assert.ok(messages.some((message) => new RegExp(`integrity check: the file .+ of "${key}" does not match its CRCs`, 'u').test(message)), key);
  assert.equal(own.store.scrubCounts().damagedFiles, 2);
  // A file that is gone is left out.
  await rm(plain);
  assert.equal((await own.store.scrub()).files, 1);
  own.errors.splice(0);
  const stop = new AbortController();
  stop.abort();
  await assert.rejects(own.store.scrub({ signal: stop.signal }), { name: 'AbortError' });
});
