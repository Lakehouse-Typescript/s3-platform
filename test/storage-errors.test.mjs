import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, rmdir, unlink } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { FileObjectStore } from '../dist/storage/file-store.js';
import { SqliteClient } from '../dist/storage/sqlite-client.js';
import { serializeStorageError } from '../dist/storage/sqlite-errors.js';
import { assertWalVersion, enableWal } from '../dist/storage/sqlite-settings.js';
import { S3Error } from '../dist/protocol/errors.js';

const metadata = { userMetadata: {} };
const bucket = 'test-bucket';
const body = (...chunks) => (async function* () { for (const chunk of chunks) yield Buffer.from(chunk); })();
const rejects = (promise, code) => assert.rejects(promise, { code });
const requested = (part) => ({ partNumber: part.partNumber, etag: part.etag });

test('serializes metadata worker errors', () => {
  assert.equal(serializeStorageError('failure').message, 'Storage operation failed');
  assert.equal(serializeStorageError(new S3Error('NoSuchBucket', 'missing')).code, 'NoSuchBucket');
  assert.equal(serializeStorageError(new Error('database is busy')).code, 'SlowDown');
  const error = new Error('disk failure');
  error.stack = undefined;
  assert.deepEqual(serializeStorageError(error), { name: 'Error', message: 'disk failure' });
});

async function directory(t) {
  const path = await mkdtemp(join(tmpdir(), 's3-platform-storage-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

async function openStore(t, options = {}) {
  const path = await mkdtemp(join(tmpdir(), 's3-platform-store-'));
  const store = await FileObjectStore.open({ directory: path, ...options });
  t.after(async () => { await store.close(); await rm(path, { recursive: true, force: true }); });
  await store.createBucket(bucket);
  return { store, path, db: store.database };
}

test('checks SQLite WAL requirements and startup failures', async (t) => {
  for (const version of ['3.51.3', '3.52.0', '3.50.7', '3.44.6', '4.0.0']) assert.doesNotThrow(() => assertWalVersion(version));
  for (const version of ['3.51.2', '3.50.6', '3.44.5', '3.49.9', 'unknown']) {
    assert.throws(() => assertWalVersion(version), /SQLite/u);
  }
  const memory = new DatabaseSync(':memory:');
  try { assert.throws(() => enableWal(memory), /WAL/u); } finally { memory.close(); }
  const path = await directory(t);
  const disk = new DatabaseSync(join(path, 'metadata.sqlite'));
  try {
    enableWal(disk);
    disk.exec('PRAGMA user_version=2');
  } finally { disk.close(); }
  await assert.rejects(FileObjectStore.open({ directory: '' }), /directory/u);
  await assert.rejects(FileObjectStore.open({ directory: path }), /newer/u);
});

test('covers bucket and object lifecycle, ranges and metadata', async (t) => {
  const { store } = await openStore(t);
  await rejects(store.createBucket(bucket), 'BucketAlreadyOwnedByYou');
  await rejects(store.headBucket('missing'), 'NoSuchBucket');
  await rejects(store.deleteBucket('missing'), 'NoSuchBucket');
  await rejects(store.openObject(bucket, 'missing'), 'NoSuchKey');
  await store.deleteObject(bucket, 'missing', {});
  const info = await store.putObject(bucket, 'key', body('abcdef'), {
    userMetadata: { test: 'yes' }, contentType: 'text/plain', contentEncoding: 'gzip',
    contentDisposition: 'inline', contentLanguage: 'en', cacheControl: 'no-cache', expires: 'tomorrow',
  }, {});
  assert.equal(info.contentLanguage, 'en');
  await rejects(store.deleteBucket(bucket), 'BucketNotEmpty');
  const opened = await store.openObject(bucket, 'key');
  const read = async (range) => {
    const chunks = [];
    for await (const chunk of opened.read(range)) chunks.push(chunk);
    return Buffer.concat(chunks).toString();
  };
  assert.equal(await read({ start: 1, end: 4 }), 'bcd');
  assert.equal(await read({ start: 2, end: 2 }), '');
  for (const range of [{ start: -1, end: 2 }, { start: 3, end: 2 }, { start: 0, end: 7 },
    { start: 0.5, end: 2 }, { start: 0, end: 1.5 }]) {
    await assert.rejects(read(range), RangeError);
  }
  await opened.close();
  await opened.close();
  assert.throws(() => opened.read(), /closed/u);
  await store.deleteObject(bucket, 'key', {});
  const upload = await store.createMultipartUpload(bucket, 'key', metadata);
  await rejects(store.deleteBucket(bucket), 'BucketNotEmpty');
  await store.abortMultipartUpload(bucket, 'key', upload.uploadId);
  await store.deleteBucket(bucket);
  await store.close();
  await store.close();
});

test('cleans failed stages and publication races', async (t) => {
  const { store, db } = await openStore(t);
  await assert.rejects(store.stage((async function* () { yield 'invalid'; })(), ['crc32']), { code: 'EntityTooLarge' });
  await assert.rejects(store.stage(body('too large'), ['crc32'], 2), { code: 'EntityTooLarge' });
  await assert.rejects(store.stage((async function* () { yield Buffer.from('a'); throw new Error('input failed'); })(), ['crc32']), /input failed/u);
  await store.putObject(bucket, 'key', body('original'), metadata, {});
  await rejects(store.putObject(bucket, 'key', body('replacement'), metadata, { ifNoneMatch: '*' }), 'PreconditionFailed');
  const upload = await store.createMultipartUpload(bucket, 'key', metadata);
  for (const number of [0, 10001, 1.5]) await rejects(store.putPart(bucket, 'key', upload.uploadId, number, body('x')), 'InvalidArgument');
  const interrupted = (async function* () {
    yield Buffer.from('first');
    await store.abortMultipartUpload(bucket, 'key', upload.uploadId);
    yield Buffer.from('last');
  })();
  await rejects(store.putPart(bucket, 'key', upload.uploadId, 1, interrupted), 'NoSuchUpload');
  const current = await store.openObject(bucket, 'key');
  const chunks = [];
  for await (const chunk of current.read()) chunks.push(chunk);
  await current.close();
  assert.equal(Buffer.concat(chunks).toString(), 'original');
  await store.collectGarbage();
  assert.deepEqual(await db.call('staged', { host: hostname() }), []);
});

test('validates multipart checksums, replacement and stale parts', async (t) => {
  const { store, db } = await openStore(t);
  for (const checksum of [{ algorithm: 'crc64nvme', type: 'COMPOSITE' }, { algorithm: 'sha256', type: 'FULL_OBJECT' }]) {
    await rejects(store.createMultipartUpload(bucket, 'key', metadata, checksum), 'InvalidRequest');
  }
  const upload = await store.createMultipartUpload(bucket, 'key', metadata, { algorithm: 'sha256' });
  const id = upload.uploadId;
  const first = await store.putPart(bucket, 'key', id, 1, body('first'), 'crc32');
  const second = await store.putPart(bucket, 'key', id, 2, body('second'));
  const snapshot = await db.call('snapshotParts', { bucket, key: 'key', uploadId: id, parts: [requested(first)] });
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [], {}), 'InvalidPart');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(second), requested(first)], {}), 'InvalidPartOrder');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [{ partNumber: 10001, etag: '' }], {}), 'InvalidPartOrder');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [{ partNumber: 3, etag: '' }], {}), 'InvalidPart');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [{ ...requested(first), checksums: { sha256: 'wrong' } }], {}), 'InvalidPart');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(first), requested(second)], {}), 'EntityTooSmall');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(first)], {}, undefined, 'FULL_OBJECT'), 'BadDigest');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(first)], {}, { algorithm: 'crc32', value: '' }), 'InvalidRequest');
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(first)], {}, { algorithm: 'sha256', value: 'wrong' }), 'BadDigest');
  const replacement = await store.putPart(bucket, 'key', id, 1, body('replacement'));
  await rejects(db.call('pinPart', { bucket, key: 'key', uploadId: id, partNumber: 1, blobId: snapshot.parts[0].blobId,
    pinId: randomUUID(), pid: process.pid, host: hostname() }), 'ConditionalRequestConflict');
  await rejects(db.call('completeUpload', { bucket, key: 'key', uploadId: id, blobId: 'unused',
    info: {}, parts: snapshot.parts, conditions: {} }), 'ConditionalRequestConflict');
  await store.putObject(bucket, 'key', body('existing'), metadata, {});
  await rejects(store.completeMultipartUpload(bucket, 'key', id, [requested(replacement)], { ifNoneMatch: '*' }), 'PreconditionFailed');
  const result = await store.completeMultipartUpload(bucket, 'key', id, [requested(replacement)], {});
  assert.equal(result.checksumType, 'COMPOSITE');
  assert.match(result.checksums.sha256, /-1$/u);
  await rejects(store.listParts(bucket, 'key', id), 'NoSuchUpload');
  const full = await store.createMultipartUpload(bucket, 'full', metadata, { algorithm: 'crc32', type: 'FULL_OBJECT' });
  const part = await store.putPart(bucket, 'full', full.uploadId, 1, body('data'));
  const completed = await store.completeMultipartUpload(bucket, 'full', full.uploadId, [requested(part)], {},
    { algorithm: 'crc32', value: part.checksums.crc32 }, 'FULL_OBJECT');
  assert.equal(completed.checksums.crc32, part.checksums.crc32);
});

test('recovers abandoned blobs and pins and reports background failures', async (t) => {
  const errors = [];
  const { store, db, path } = await openStore(t, { onError: (error) => { errors.push(error); throw new Error('report failed'); } });
  const deadPid = 2147483647;
  const id = randomUUID();
  await db.call('reserveBlob', { id, pid: deadPid, host: hostname() });
  await store.putObject(bucket, 'pinned', body('pinned'), metadata, {});
  const pinId = randomUUID();
  await db.call('pinObject', { bucket, key: 'pinned', pinId, pid: deadPid, host: hostname() });
  await store.deleteObject(bucket, 'pinned', {});
  await store.recover();
  assert.deepEqual(await db.call('staged', { host: hostname() }), []);
  assert.deepEqual(await db.call('pins', { host: hostname() }), []);
  await store.collectGarbage();
  const recover = store.recover;
  store.recover = async () => { throw new Error('recovery failed'); };
  store.scheduleRecovery();
  store.scheduleRecovery();
  await store.recoveryFlight.catch(() => {});
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(errors[0].message, 'recovery failed');
  store.recover = recover;
  const bad = randomUUID();
  await db.call('reserveBlob', { id: bad, pid: process.pid, host: hostname() });
  await db.call('abandonBlob', { id: bad });
  await mkdir(join(path, 'blobs', bad + '.blob'));
  await assert.rejects(store.collectGarbage(), (error) => ['EISDIR', 'EPERM'].includes(error.code));
  await rmdir(join(path, 'blobs', bad + '.blob'));
  await store.collectGarbage();
});

test('unpins a missing file and handles a deletion during open', async (t) => {
  const { store, db, path } = await openStore(t);
  await store.putObject(bucket, 'key', body('data'), metadata, {});
  const call = db.call.bind(db);
  db.call = async (operation, args) => {
    const result = await call(operation, args);
    if (operation === 'pinObject') await store.deleteObject(bucket, 'key', {});
    return result;
  };
  const opened = await store.openObject(bucket, 'key');
  const chunks = [];
  for await (const chunk of opened.read()) chunks.push(chunk);
  await opened.close();
  assert.equal(Buffer.concat(chunks).toString(), 'data');
  db.call = call;
  await store.putObject(bucket, 'broken', body('data'), metadata, {});
  const sqlite = new DatabaseSync(join(path, 'metadata.sqlite'));
  const { blob_id: blob } = sqlite.prepare('SELECT blob_id FROM objects WHERE bucket=? AND key=?').get(bucket, Buffer.from('broken'));
  sqlite.close();
  await unlink(join(path, 'blobs', blob + '.blob'));
  await rejects(store.openObject(bucket, 'broken'), 'ENOENT');
  assert.deepEqual(await db.call('pins', { host: hostname() }), []);
});

test('handles stored multipart metadata with missing checksums', async (t) => {
  const { store, path } = await openStore(t);
  const upload = await store.createMultipartUpload(bucket, 'key', metadata, { algorithm: 'sha256' });
  const part = await store.putPart(bucket, 'key', upload.uploadId, 1, body('data'));
  const sqlite = new DatabaseSync(join(path, 'metadata.sqlite'));
  try {
    sqlite.exec('PRAGMA busy_timeout=30000');
    const row = sqlite.prepare('SELECT info FROM parts WHERE upload_id=?').get(upload.uploadId);
    const info = JSON.parse(row.info);
    delete info.checksums;
    sqlite.prepare('UPDATE parts SET info=? WHERE upload_id=?').run(JSON.stringify(info), upload.uploadId);
    await rejects(store.completeMultipartUpload(bucket, 'key', upload.uploadId, [requested(part)], {}), 'InvalidPart');
    await store.abortMultipartUpload(bucket, 'key', upload.uploadId);
    const legacy = await store.createMultipartUpload(bucket, 'legacy', metadata);
    const old = { ...legacy };
    delete old.checksumAlgorithm;
    delete old.checksumType;
    sqlite.prepare('UPDATE uploads SET info=? WHERE id=?').run(JSON.stringify(old), legacy.uploadId);
    const legacyPart = await store.putPart(bucket, 'legacy', legacy.uploadId, 1, body('legacy'));
    const complete = await store.completeMultipartUpload(bucket, 'legacy', legacy.uploadId, [requested(legacyPart)], {});
    assert.equal(complete.checksumType, 'FULL_OBJECT');
  } finally { sqlite.close(); }
});

test('exercises metadata worker failures and recovers transactions', async (t) => {
  const { store, db, path } = await openStore(t);
  await assert.rejects(db.call('createBucket', { bucket: () => {} }), { name: 'DataCloneError' });
  await rejects(db.call('beginListing', { id: 'missing', bucket: 'missing' }), 'NoSuchBucket');
  await db.call('endListing', { id: 'missing' });
  await assert.rejects(db.call('listObjects', { id: 'missing', bucket, prefix: '', limit: 1 }), /snapshot/u);
  await assert.rejects(db.call('publishObject', { bucket, key: 'key', blobId: 'missing', info: {}, conditions: {} }), /staged blob/u);
  const sqlite = new DatabaseSync(join(path, 'metadata.sqlite'));
  try {
    sqlite.exec(`CREATE TRIGGER rollback_bucket BEFORE INSERT ON buckets WHEN NEW.name='rollback'
      BEGIN SELECT RAISE(ROLLBACK, 'forced rollback'); END;
      CREATE TRIGGER busy_bucket BEFORE INSERT ON buckets WHEN NEW.name='busy'
      BEGIN SELECT RAISE(ABORT, 'database is locked'); END;`);
    await assert.rejects(store.createBucket('rollback'), /forced rollback/u);
    await rejects(store.createBucket('busy'), 'SlowDown');
    await store.createBucket('still-works');
  } finally { sqlite.close(); }
  await db.call('beginListing', { id: 'held', bucket });
  await store.close();
});

test('rejects pending and future calls when the metadata worker fails', async (t) => {
  const path = await directory(t);
  const client = new SqliteClient(path);
  await client.ready;
  client.worker.emit('message', { id: -1, result: null });
  const pending = client.call('listBuckets', undefined);
  await Promise.resolve();
  client.worker.emit('error', new Error('worker failed'));
  await assert.rejects(pending, /worker failed/u);
  await assert.rejects(client.call('listBuckets', undefined), /worker failed/u);
  await client.worker.terminate();
});

test('pages object and multipart listings across SQLite snapshots', async (t) => {
  const { store, db, path } = await openStore(t);
  const sqlite = new DatabaseSync(join(path, 'metadata.sqlite'));
  try {
    const blob = sqlite.prepare("INSERT INTO blobs(id,state,pid,host) VALUES(?,'live',?,?)");
    const object = sqlite.prepare('INSERT INTO objects(bucket,key,blob_id,info) VALUES(?,?,?,?)');
    const upload = sqlite.prepare('INSERT INTO uploads(id,bucket,key,info) VALUES(?,?,?,?)');
    sqlite.exec('BEGIN IMMEDIATE');
    for (let i = 0; i < 1025; i++) {
      const id = String(i).padStart(4, '0');
      const key = 'key/' + id;
      const info = { key, size: 0, etag: 'a'.repeat(32), lastModified: 0, userMetadata: {} };
      blob.run(id, process.pid, hostname());
      object.run(bucket, Buffer.from(key), id, JSON.stringify(info));
      const multipart = { key: 'same', uploadId: id, initiatedAt: 0, userMetadata: {} };
      upload.run(id, bucket, Buffer.from(multipart.key), JSON.stringify(multipart));
    }
    sqlite.exec('COMMIT');
  } finally { sqlite.close(); }
  const objects = [];
  for await (const info of store.listObjects(bucket, 'key/')) objects.push(info.key);
  assert.equal(objects.length, 1025);
  assert.equal(objects.at(-1), 'key/1024');
  const uploads = [];
  for await (const info of store.listMultipartUploads(bucket)) uploads.push(info.uploadId);
  assert.equal(uploads.length, 1025);
  assert.equal(uploads.at(-1), '1024');
  assert.deepEqual(await db.call('listUploads', { id: 'unused', bucket, afterKey: 'same', limit: 1 }).catch((error) => error.message),
    'The listing snapshot is unavailable');
});

test('limits simultaneous metadata snapshots', async (t) => {
  const { db } = await openStore(t);
  for (let i = 0; i < 128; i++) await db.call('beginListing', { id: String(i), bucket });
  await rejects(db.call('beginListing', { id: 'overflow', bucket }), 'SlowDown');
  for (let i = 0; i < 128; i++) await db.call('endListing', { id: String(i) });
});

test('cleans up when file writes or unpinning fail', async (t) => {
  const { store, db, path } = await openStore(t);
  const { open } = await import('node:fs/promises');
  const handle = await open(join(path, 'probe'), 'w');
  const prototype = Object.getPrototypeOf(handle);
  await handle.close();
  const mock = t.mock.method(prototype, 'write', async () => ({ bytesWritten: 0 }));
  try { await assert.rejects(store.stage(body('data'), ['crc32']), /could not be written/u); }
  finally { mock.mock.restore(); }
  await store.putObject(bucket, 'key', body('data'), metadata, {});
  const call = db.call.bind(db);
  let failed = false;
  db.call = async (operation, args) => {
    if (operation === 'unpin' && !failed) { failed = true; throw new Error('unpin failed'); }
    return call(operation, args);
  };
  try { await assert.rejects(store.openObject(bucket, 'key'), /unpin failed/u); }
  finally { db.call = call; }
  assert.deepEqual(await db.call('pins', { host: hostname() }), []);
});

test('waits for a failed recovery during shutdown', async (t) => {
  const errors = [];
  const { store } = await openStore(t, { onError: (error) => errors.push(error) });
  let fail;
  store.recover = () => new Promise((_resolve, reject) => { fail = reject; });
  store.scheduleRecovery();
  const closing = store.close();
  fail(new Error('recovery stopped'));
  await closing;
  assert.ok(errors.some((error) => error.message === 'recovery stopped'));
  store.scheduleRecovery();
});

test('runs scheduled recovery and garbage collection once at a time', async (t) => {
  const { store } = await openStore(t);
  store.scheduleRecovery();
  const flight = store.recoveryFlight;
  store.scheduleRecovery();
  assert.equal(store.recoveryFlight, flight);
  await flight;
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(store.recoveryFlight, undefined);
});
