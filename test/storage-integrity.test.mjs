import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readdir, readFile, rm, truncate, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { crc32 } from 'node:zlib';
import { LocalKeyProvider } from '../dist/index.js';
import { BlockCrcs, InlineSource, readPlain } from '../dist/storage/blob-files.js';
import { readRange } from '../dist/storage/integrity.js';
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

test('open readers keep verified ranges across replacement and deletion', async () => {
  const Bucket = await s3.bucket();
  const collect = async (data) => { const chunks = []; for await (const chunk of data) chunks.push(Buffer.from(chunk)); return Buffer.concat(chunks); };
  const body = randomBytes(1_300_000);
  for (const damaged of [false, true]) {
    const [file] = await created(() => s3.put(Bucket, 'one', body));
    if (damaged) await flip(file, 70_005);
    const [whole, range] = [await s3.store.openObject({ bucket: Bucket, key: 'one' }), await s3.store.openObject({ bucket: Bucket, key: 'one' })];
    await s3.put(Bucket, 'one', randomBytes(10));
    await s3.store.collectGarbage();
    const slice = () => collect(range.read({ start: 70_000, end: 70_010 }));
    if (damaged) {
      await assert.rejects(collect(whole.read()), /integrity check/u);
      await assert.rejects(slice(), /integrity check/u);
    } else {
      assert.ok((await collect(whole.read())).equals(body));
      assert.deepEqual(await slice(), body.subarray(70_000, 70_010));
    }
    await Promise.all([whole.close(), range.close()]);
  }
  // The parts of an object are looked up when the read gets to them, and the object is replaced after its first piece.
  const upload = { Bucket, Key: 'parts' };
  const bodies = [randomBytes(5 * mib), randomBytes(1_000_000)];
  for (const range of [undefined, { start: 4 * mib, end: bodies[0].length + 400_000 }]) {
    const { UploadId } = await s3.run('CreateMultipartUpload', { ...upload, ChecksumAlgorithm: 'CRC32C' });
    const Parts = [];
    for (const [index, Body] of bodies.entries()) {
      const { ETag, ChecksumCRC32C } = await s3.run('UploadPart', { ...upload, UploadId, PartNumber: index + 1, Body, ChecksumAlgorithm: 'CRC32C' });
      Parts.push({ ETag, ChecksumCRC32C, PartNumber: index + 1 });
    }
    await s3.run('CompleteMultipartUpload', { ...upload, UploadId, MultipartUpload: { Parts } });
    const opened = await s3.store.openObject({ bucket: Bucket, key: 'parts' });
    const chunks = [];
    const reading = (async () => {
      for await (const chunk of opened.read(range)) {
        if (!chunks.length) await s3.put(Bucket, 'parts', randomBytes(10));
        chunks.push(Buffer.from(chunk));
      }
    })();
    await reading;
    assert.ok(Buffer.concat(chunks).equals(Buffer.concat(bodies).subarray(range?.start, range?.end)));
    await opened.close();
    assert.throws(() => opened.read(), /closed/u);
  }
  assert.deepEqual(s3.errors.splice(0), []);
});

test('a copy of data whose object was replaced meanwhile gets CRCs all the same', async () => {
  const Bucket = await s3.bucket();
  const body = randomBytes(1_300_000);
  const [file] = await created(() => s3.put(Bucket, 'source', body));
  const opened = await s3.store.openObject({ bucket: Bucket, key: 'source' });
  // As when the object is replaced, before its file is removed.
  const database = new DatabaseSync(join(s3.store.directory, 'metadata.sqlite'));
  try {
    database.exec('PRAGMA busy_timeout=30000');
    assert.equal(database.prepare('DELETE FROM crcs WHERE blob=?').run('f:' + file.split('/blobs/')[1]).changes, 1);
  } finally { database.close(); }
  // The kernel could copy the file, but its CRCs are gone. The data is read and proven with its checksum instead.
  await s3.store.copyObject({ bucket: Bucket, key: 'copy', metadata: { userMetadata: {} }, owner: opened.info.owner, source: opened, checksum: 'crc32' });
  await opened.close();
  assert.ok((await get(Bucket, 'copy')).bytes.equals(body));
  const reading = new DatabaseSync(join(s3.store.directory, 'metadata.sqlite'), { readOnly: true });
  try {
    assert.equal(reading.prepare("SELECT count(*) AS n FROM crcs WHERE blob=(SELECT blob FROM objects WHERE key=CAST('copy' AS BLOB))").get().n, 1);
  } finally { reading.close(); }
});

test('a missing CRC window is rebuilt only after the entire original part verifies', async () => {
  const bytes = randomBytes(2 * mib);
  const checksums = { sha256: createHash('sha256').update(bytes).digest('base64') };
  const range = { start: 123, end: 200 };
  const read = (checksums) => readRange(new InlineSource(bytes), bytes.length, range, undefined, {
    known: true, name: 'original', checksums, blocks: () => undefined,
  });
  const chunks = [];
  for await (const chunk of read(checksums)) chunks.push(chunk);
  assert.deepEqual(Buffer.concat(chunks), bytes.subarray(range.start, range.end));
  // Even damage outside the range invalidates the replacement CRCs.
  bytes[bytes.length - 1] ^= 1;
  await assert.rejects(read(checksums).next(), /sha256 checksum/u);
  await assert.rejects(read(undefined).next(), /Missing block checksums/u);
});

test('a long read looks up the CRCs of its blocks in windows, and CRCs of many blocks are collected', async () => {
  const block = 64 * 1024;
  const data = randomBytes(300 * block + 1000);
  const crcs = new BlockCrcs();
  for (let offset = 0; offset < data.length; offset += 100_000) crcs.update(data.subarray(offset, offset + 100_000));
  const all = Buffer.from(crcs.finish());
  assert.equal(all.length, 301 * 4);
  for (let index = 0; index <= 300; index++) assert.equal(all.readUInt32BE(index * 4), crc32(data.subarray(index * block, (index + 1) * block)));
  const collect = async (pieces) => { const chunks = []; for await (const piece of pieces) chunks.push(Buffer.from(piece)); return Buffer.concat(chunks); };
  const read = (bytes, more) => collect(readPlain(new InlineSource(bytes), block + 5, 20 * block, { size: bytes.length, name: '"long"', loaded: { first: 1, crcs: all.subarray(4, 12) }, more }));
  const asked = [];
  const more = (first, last) => { asked.push([first, last]); return all.subarray(first * 4, (last + 1) * 4); };
  assert.ok((await read(data, more)).equals(data.subarray(block + 5, 20 * block)));
  // The first piece has eight blocks, and only two are known. Then the window reaches to the end of the read.
  assert.deepEqual(asked, [[1, 19]]);
  const damaged = Buffer.from(data);
  damaged[15 * block + 7] ^= 1;
  await assert.rejects(read(damaged, more), /block 15 of "long" does not match/u);
  await assert.rejects(read(data, () => { throw new Error('gone'); }), /gone/u);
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
  // A pass ends with the file that was the last one when it began, so that new files cannot keep it from its end.
  const names = [plain, secret].map((file) => file.slice(root.length + 1)).sort();
  assert.equal(own.store.lastScrubFile(), names[1]);
  assert.equal((await own.store.scrub({ until: names[0] })).files, 1);
  assert.equal((await own.store.scrub({ after: names[0], until: names[1] })).files, 1);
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
