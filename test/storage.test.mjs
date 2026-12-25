import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { objectBody } from '../dist/protocol/body.js';
import { FileObjectStore } from '../dist/storage/file-store.js';
import { InstanceLock, isBusy } from '../dist/storage/instance-lock.js';

const plain = { metadata: { userMetadata: {} }, owner: 'owner' };
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
let root;
let store;
const errors = [];
const onError = (error) => errors.push(error);

before(async () => {
  root = await mkdtemp(join(tmpdir(), 's3-platform-storage-'));
  store = await FileObjectStore.open({ directory: join(root, 'main'), onError });
});
after(async () => {
  await store.close();
  await rm(root, { recursive: true, force: true });
  assert.deepEqual(errors, []);
});

async function bucket(options = {}) {
  const name = 'b-' + randomBytes(6).toString('hex');
  await store.createBucket({ name, owner: 'owner', ...options });
  return name;
}
const put = (name, key, body, extra = {}) => store.putObject({ ...plain, bucket: name, key, ...extra }, objectBody(body));
async function read(address, range, dataKey, from = store) {
  const opened = await from.openObject(address);
  try {
    const chunks = [];
    for await (const chunk of opened.read(range, dataKey)) chunks.push(chunk);
    return Buffer.concat(chunks);
  } finally { await opened.close(); }
}
async function blobFiles(directory = store.directory) {
  const found = [];
  for (const name of await readdir(join(directory, 'blobs'))) {
    for (const file of await readdir(join(directory, 'blobs', name))) found.push(join(directory, 'blobs', name, file));
  }
  return found;
}
const keys = (page) => page.entries.map((entry) => entry.prefix ?? entry.item.key);

test('stores small objects in the database and large ones in files', async () => {
  const name = await bucket();
  const small = randomBytes(100);
  const large = randomBytes(3 * 1024 ** 2 + 17);
  for (const [key, bytes] of [['empty', Buffer.alloc(0)], ['small', small], ['edge', randomBytes(65_536)], ['large', large]]) {
    const info = await put(name, key, bytes);
    assert.equal(info.etag, md5(bytes));
    assert.equal(info.versionId, 'null');
    assert.deepEqual(await read({ bucket: name, key }), bytes);
    if (bytes.length > 20) assert.deepEqual(await read({ bucket: name, key }, { start: 7, end: 20 }), bytes.subarray(7, 20));
  }
  assert.equal((await blobFiles()).length, 1);
  assert.deepEqual(await store.bucketUsage(name), { objects: 4, bytes: 100 + 65_536 + large.length });
  await assert.rejects(read({ bucket: name, key: 'missing' }), { code: 'NoSuchKey' });
  await assert.rejects(read({ bucket: 'missing', key: 'x' }), { code: 'NoSuchBucket' });
  for (const key of ['empty', 'small', 'edge', 'large']) await store.deleteObject({ bucket: name, key, owner: 'owner' });
  await store.collectGarbage();
  assert.equal((await blobFiles()).length, 0);
  assert.deepEqual(await store.bucketUsage(name), { objects: 0, bytes: 0 });
  await store.deleteBucket(name);
  await assert.rejects(store.getBucket(name), { code: 'NoSuchBucket' });
});

test('closing any reader is idempotent and prevents new reads', async () => {
  const name = await bucket();
  for (const size of [0, 100, 900_000]) {
    await put(name, 'k', Buffer.alloc(size));
    const opened = await store.openObject({ bucket: name, key: 'k' });
    await Promise.all([opened.close(), opened.close()]);
    assert.throws(() => opened.read(), /closed/u);
    assert.throws(() => opened.read({ start: 0, end: 0 }), /closed/u);
  }
});

test('an open reader keeps its snapshot while the object is replaced and deleted', async () => {
  const name = await bucket();
  const first = randomBytes(900_000);
  await put(name, 'k', first);
  const opened = await store.openObject({ bucket: name, key: 'k' });
  await put(name, 'k', randomBytes(900_000));
  await store.deleteObject({ bucket: name, key: 'k', owner: 'owner' });
  await store.collectGarbage();
  const chunks = [];
  for await (const chunk of opened.read()) chunks.push(chunk);
  assert.deepEqual(Buffer.concat(chunks), first);
  await opened.close();
});

test('conditions are checked together with the write', async () => {
  const name = await bucket();
  const attempts = await Promise.allSettled(Array.from({ length: 40 }, (_, index) =>
    put(name, 'once', `writer ${index}`, { conditions: { ifNoneMatch: '*' } })));
  assert.equal(attempts.filter(({ status }) => status === 'fulfilled').length, 1);
  assert.ok(attempts.filter(({ status }) => status === 'rejected').every(({ reason }) => reason.code === 'PreconditionFailed'));
  // A counter that every writer increments with compare-and-swap loses no update.
  await put(name, 'counter', '0');
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let done = 0; done < 10;) {
      const opened = await store.openObject({ bucket: name, key: 'counter' });
      let text = '';
      for await (const chunk of opened.read()) text += chunk;
      await opened.close();
      try { await put(name, 'counter', String(Number(text) + 1), { conditions: { ifMatch: opened.info.etag } }); done++; }
      catch (error) { if (error.code !== 'PreconditionFailed') throw error; }
    }
  }));
  assert.equal(String(await read({ bucket: name, key: 'counter' })), '80');
});

test('versioning keeps, hides and restores versions', async () => {
  const name = await bucket();
  await put(name, 'k', 'unversioned');
  await store.updateBucket(name, { versioning: 'Enabled' });
  const one = await put(name, 'k', 'one');
  const two = await put(name, 'k', 'two');
  assert.notEqual(one.versionId, two.versionId);
  assert.equal(String(await read({ bucket: name, key: 'k' })), 'two');
  assert.equal(String(await read({ bucket: name, key: 'k', versionId: one.versionId })), 'one');
  assert.equal(String(await read({ bucket: name, key: 'k', versionId: 'null' })), 'unversioned');
  const marker = await store.deleteObject({ bucket: name, key: 'k', owner: 'owner' });
  assert.equal(marker.deleteMarker, true);
  assert.equal((await store.getObject({ bucket: name, key: 'k' })).deleteMarker, true);
  assert.deepEqual(keys(await store.listObjects({ bucket: name, limit: 10 })), []);
  const listed = await store.listVersions({ bucket: name, limit: 10 });
  assert.deepEqual(listed.entries.map(({ item }) => [item.versionId, item.isLatest, item.deleteMarker]), [
    [marker.versionId, true, true], [two.versionId, false, false], [one.versionId, false, false], ['null', false, false]]);
  await store.deleteObject({ bucket: name, key: 'k', versionId: marker.versionId, owner: 'owner' });
  assert.equal(String(await read({ bucket: name, key: 'k' })), 'two');
  await store.updateBucket(name, { versioning: 'Suspended' });
  await put(name, 'k', 'suspended');
  assert.equal((await store.listVersions({ bucket: name, limit: 10 })).entries.length, 3);
  assert.equal(String(await read({ bucket: name, key: 'k', versionId: 'null' })), 'suspended');
  const hidden = await store.deleteObject({ bucket: name, key: 'k', owner: 'owner' });
  assert.equal(hidden.versionId, 'null');
  assert.equal((await store.listVersions({ bucket: name, limit: 10 })).entries.length, 3);
  assert.deepEqual(await store.bucketUsage(name), { objects: 2, bytes: 6 });
  await assert.rejects(store.deleteBucket(name), { code: 'BucketNotEmpty' });
});

test('listings page through every entry exactly once', async () => {
  const name = await bucket({ versioning: 'Enabled' });
  const all = ['a', 'a/', 'a/b', 'a/b/c', 'a/z', 'b//x', 'b/', 'c', 'dir/' + 'x'.repeat(50), 'é', 'z\u{10000}', 'z\uffff'];
  for (let index = 0; index < 60; index++) all.push(`many/${String(index).padStart(3, '0')}`);
  await Promise.all(all.map((key) => put(name, key, key)));
  await Promise.all(all.slice(0, 5).map((key) => put(name, key, key + ' again')));
  const sorted = all.toSorted((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const collapse = (prefix, delimiter) => {
    const seen = new Set();
    for (const key of sorted) {
      if (!key.startsWith(prefix)) continue;
      const at = delimiter ? key.indexOf(delimiter, prefix.length) : -1;
      seen.add(at < 0 ? key : key.slice(0, at + delimiter.length) + '\u0000prefix');
    }
    return [...seen].map((key) => key.replace('\u0000prefix', ''));
  };
  for (const prefix of ['', 'a', 'a/', 'many/', 'b/', 'nothing']) {
    for (const delimiter of [undefined, '/', 'a', '//']) {
      for (const limit of [1, 2, 3, 7, 1000]) {
        const found = [];
        let after;
        for (;;) {
          const page = await store.listObjects({ bucket: name, prefix, ...(delimiter ? { delimiter } : {}), limit, ...(after === undefined ? {} : { after }) });
          found.push(...keys(page));
          assert.ok(page.entries.length <= limit);
          if (!page.truncated) break;
          after = keys(page).at(-1);
        }
        assert.deepEqual(found, collapse(prefix, delimiter), JSON.stringify({ prefix, delimiter, limit }));
      }
    }
  }
  const versions = (await store.listVersions({ bucket: name, limit: 1000 })).entries.map(({ item }) => item.key + item.versionId);
  assert.equal(versions.length, all.length + 5);
  for (const limit of [1, 2, 5]) {
    const found = [];
    let marker = {};
    for (;;) {
      const page = await store.listVersions({ bucket: name, limit, ...marker });
      found.push(...page.entries.map(({ item }) => item.key + item.versionId));
      if (!page.truncated) break;
      const { item } = page.entries.at(-1);
      marker = { keyMarker: item.key, versionIdMarker: item.versionId };
    }
    assert.deepEqual(found, versions);
  }
});

test('multipart uploads become objects without rewriting the data', async () => {
  const name = await bucket();
  const parts = [randomBytes(5 * 1024 ** 2), randomBytes(5 * 1024 ** 2 + 3), randomBytes(1000)];
  const whole = Buffer.concat(parts);
  const upload = await store.createUpload({ ...plain, bucket: name, key: 'big', initiator: 'owner' });
  const address = { bucket: name, key: 'big', uploadId: upload.uploadId };
  const replaced = await store.putPart(address, 2, objectBody('replaced'));
  const sent = await Promise.all(parts.map((bytes, index) => store.putPart(address, index + 1, objectBody(bytes))));
  await store.putPart(address, 9, objectBody('unused'));
  assert.deepEqual((await store.listParts(address, 1, 2)).parts.map(({ partNumber }) => partNumber), [2, 3]);
  const complete = (list) => store.completeUpload({ ...address, parts: list });
  await assert.rejects(complete([sent[1], sent[0]]), { code: 'InvalidPartOrder' });
  await assert.rejects(complete([{ ...sent[0], etag: replaced.etag }]), { code: 'InvalidPart' });
  await assert.rejects(complete([sent[2], { partNumber: 9, etag: md5('unused') }]), { code: 'EntityTooSmall' });
  const info = await complete(sent);
  assert.equal(info.etag, md5(Buffer.concat(sent.map(({ etag }) => Buffer.from(etag, 'hex')))) + '-3');
  assert.equal(info.size, whole.length);
  const direct = await put(name, 'same', whole);
  assert.deepEqual(info.checksums, direct.checksums);
  assert.deepEqual(await complete(sent), info);
  assert.deepEqual(await read({ bucket: name, key: 'big' }), whole);
  for (const range of [[0, 1], [5 * 1024 ** 2 - 2, 5 * 1024 ** 2 + 2], [whole.length - 1, whole.length], [100, whole.length - 100]]) {
    assert.deepEqual(await read({ bucket: name, key: 'big' }, { start: range[0], end: range[1] }), whole.subarray(...range));
  }
  assert.deepEqual((await store.objectParts({ bucket: name, key: 'big' })).map(({ size, offset }) => [size, offset]),
    [[parts[0].length, 0], [parts[1].length, parts[0].length], [1000, parts[0].length + parts[1].length]]);
  await assert.rejects(store.putPart(address, 1, objectBody('late')), { code: 'NoSuchUpload' });
  const copied = await store.openObject({ bucket: name, key: 'big' });
  const copy = await store.copyObject({ ...plain, bucket: name, key: 'copy', source: copied });
  await copied.close();
  assert.equal(copy.etag, md5(whole));
  await Promise.all(['big', 'same', 'copy'].map((key) => store.deleteObject({ bucket: name, key, owner: 'owner' })));
  await assert.rejects(complete(sent), { code: 'NoSuchUpload' });
});

test('objects with many parts are read under a lease that outlives their deletion', async () => {
  const name = await bucket();
  const upload = await store.createUpload({ ...plain, bucket: name, key: 'many', initiator: 'owner' });
  const address = { bucket: name, key: 'many', uploadId: upload.uploadId };
  const part = randomBytes(5 * 1024 ** 2);
  const sent = [];
  for (let number = 1; number <= 18; number++) sent.push(await store.putPart(address, number, objectBody(part)));
  await store.completeUpload({ ...address, parts: sent });
  const before = (await blobFiles()).length;
  const opened = await store.openObject({ bucket: name, key: 'many' });
  await store.deleteObject({ bucket: name, key: 'many', owner: 'owner' });
  await store.collectGarbage();
  assert.equal((await blobFiles()).length, before);
  const digest = createHash('md5');
  for await (const chunk of opened.read()) digest.update(chunk);
  assert.equal(digest.digest('hex'), md5(Buffer.concat(Array(18).fill(part))));
  await opened.close();
  await store.collectGarbage();
  assert.equal((await blobFiles()).length, before - 18);
});

test('copies files directly, and re-encodes when the encryption differs', async () => {
  const name = await bucket();
  const bytes = randomBytes(700_000);
  const dataKey = randomBytes(32);
  const original = await put(name, 'plain', bytes);
  const encryption = { algorithm: 'AES256', wrappedKey: 'sealed' };
  const copy = async (from, to, extra = {}, key) => {
    const source = await store.openObject({ bucket: name, key: from });
    try { return await store.copyObject({ ...plain, bucket: name, key: to, source, ...extra }, key); } finally { await source.close(); }
  };
  assert.equal((await copy('plain', 'plain-copy')).etag, original.etag);
  const sealed = await copy('plain', 'sealed', { encryption, dataKey });
  assert.equal(sealed.size, bytes.length);
  assert.deepEqual(await read({ bucket: name, key: 'sealed' }, undefined, dataKey), bytes);
  await copy('sealed', 'open', {}, dataKey);
  for (const key of ['plain-copy', 'open']) assert.deepEqual(await read({ bucket: name, key }), bytes);
});

test('encrypted data is unreadable without its key and refuses changes', async () => {
  const name = await bucket();
  const dataKey = randomBytes(32);
  const encryption = { algorithm: 'aws:kms', wrappedKey: 'sealed', keyId: 'k' };
  for (const size of [0, 1, 65_535, 65_536, 65_537, 400_000]) {
    const bytes = randomBytes(size);
    const info = await put(name, 'secret', bytes, { encryption, dataKey });
    assert.notEqual(info.etag, md5(bytes));
    assert.deepEqual(await read({ bucket: name, key: 'secret' }, undefined, dataKey), bytes);
    if (size > 65_536) {
      assert.deepEqual(await read({ bucket: name, key: 'secret' }, { start: 65_530, end: 65_537 }, dataKey), bytes.subarray(65_530, 65_537));
    }
    if (size) await assert.rejects(read({ bucket: name, key: 'secret' }, undefined, randomBytes(32)));
  }
  const isolated = await FileObjectStore.open({ directory: join(root, 'tamper'), inlineBytes: 0, onError });
  await isolated.createBucket({ name: 'tamper', owner: 'owner' });
  await isolated.putObject({ ...plain, bucket: 'tamper', key: 'k', encryption, dataKey }, objectBody(randomBytes(200_000)));
  const [file] = await blobFiles(isolated.directory);
  const stored = await readFile(file);
  stored[150_000] ^= 1;
  await writeFile(file, stored);
  await assert.rejects(read({ bucket: 'tamper', key: 'k' }, undefined, dataKey, isolated));
  assert.equal((await read({ bucket: 'tamper', key: 'k' }, { start: 0, end: 1000 }, dataKey, isolated)).length, 1000);
  await isolated.close();
});

test('object lock protects versions until it expires', async () => {
  const name = await bucket({ versioning: 'Enabled', objectLock: {} });
  await assert.rejects(store.updateBucket(name, { versioning: 'Suspended' }), { code: 'InvalidBucketState' });
  const until = Date.now() + 60_000;
  const governed = await put(name, 'g', 'x', { retention: { mode: 'GOVERNANCE', until } });
  const strict = await put(name, 'c', 'x', { retention: { mode: 'COMPLIANCE', until } });
  const held = await put(name, 'h', 'x', { legalHold: true });
  const remove = (key, version, bypassGovernance) => store.deleteObject({ bucket: name, key, versionId: version.versionId, owner: 'owner', bypassGovernance });
  for (const [key, version, bypass] of [['g', governed, false], ['c', strict, true], ['h', held, true]]) {
    await assert.rejects(remove(key, version, bypass), { code: 'AccessDenied' });
  }
  const change = (key, version, retention, bypassGovernance = false) =>
    store.updateObject({ bucket: name, key, versionId: version.versionId }, { retention }, { bypassGovernance });
  await assert.rejects(change('g', governed, { mode: 'GOVERNANCE', until: until - 1000 }), { code: 'AccessDenied' });
  await assert.rejects(change('c', strict, null, true), { code: 'AccessDenied' });
  await change('c', strict, { mode: 'COMPLIANCE', until: until + 1000 });
  await change('g', governed, { mode: 'GOVERNANCE', until: until - 1000 }, true);
  assert.equal((await store.deleteObject({ bucket: name, key: 'c', owner: 'owner' })).deleteMarker, true);
  await remove('g', governed, true);
  await store.updateObject({ bucket: name, key: 'h', versionId: held.versionId }, { legalHold: false });
  await remove('h', held, false);
});

test('a batch deletion reports each failure in place', async () => {
  const name = await bucket({ versioning: 'Enabled', objectLock: {} });
  const held = await put(name, 'held', 'x', { legalHold: true });
  const free = await put(name, 'free', 'x');
  const results = await store.deleteObjects([
    { bucket: name, key: 'held', versionId: held.versionId, owner: 'owner' },
    { bucket: name, key: 'free', versionId: free.versionId, owner: 'owner' },
    { bucket: name, key: 'absent', versionId: 'null', owner: 'owner' },
  ]);
  assert.equal(results[0].code, 'AccessDenied');
  assert.deepEqual(results.slice(1).map(({ changed }) => changed), [true, false]);
});

test('a failed upload leaves nothing behind', async () => {
  const name = await bucket();
  await store.collectGarbage();
  const before = (await blobFiles()).length;
  const failing = async function* () { yield randomBytes(200_000); throw new Error('client went away'); };
  await assert.rejects(store.putObject({ ...plain, bucket: name, key: 'k' }, objectBody(failing())), /client went away/u);
  await assert.rejects(put('missing-bucket', 'k', randomBytes(200_000)), { code: 'NoSuchBucket' });
  await store.collectGarbage();
  assert.equal((await blobFiles()).length, before);
  const report = await store.verify();
  assert.deepEqual([report.damaged, report.orphans], [[], []]);
});

test('verification finds truncated, changed, missing and unknown files', async () => {
  const other = await FileObjectStore.open({ directory: join(root, 'verify'), onError });
  await other.createBucket({ name: 'verify', owner: 'owner' });
  const send = async (key) => {
    const known = new Set(await blobFiles(other.directory));
    await other.putObject({ ...plain, bucket: 'verify', key }, objectBody(randomBytes(100_000)));
    return (await blobFiles(other.directory)).find((file) => !known.has(file));
  };
  const [short, changed, missing] = [await send('short'), await send('changed'), await send('missing')];
  await send('good');
  await truncate(short, 5);
  const bytes = await readFile(changed);
  bytes[77] ^= 255;
  await writeFile(changed, bytes);
  await rm(missing);
  await writeFile(join(short, '..', 'stranger'), 'x');
  const report = await other.verify();
  assert.equal(report.objects, 4);
  assert.deepEqual(report.damaged.map(({ key }) => key), ['changed', 'missing', 'short']);
  assert.equal(report.orphans.length, 1);
  await other.close();
});

test('verification checks the parts of an object whose checksum is made of theirs', async (t) => {
  const other = await FileObjectStore.open({ directory: join(root, 'verify-parts'), onError });
  t.after(() => other.close());
  await other.createBucket({ name: 'verify', owner: 'owner' });
  const { uploadId } = await other.createUpload({ ...plain, bucket: 'verify', key: 'key', initiator: 'owner', checksumAlgorithm: 'sha256', checksumType: 'COMPOSITE' });
  const address = { bucket: 'verify', key: 'key', uploadId };
  const parts = [];
  for (const size of [5 * 1024 ** 2, 100_000]) parts.push(await other.putPart(address, parts.length + 1, objectBody(randomBytes(size), ['sha256'])));
  const info = await other.completeUpload({ ...address, parts });
  assert.equal(info.checksumType, 'COMPOSITE');
  assert.deepEqual((await other.verify()).damaged, []);
  for (const file of await blobFiles(other.directory)) {
    const bytes = await readFile(file);
    bytes[77_777] ^= 1;
    await writeFile(file, bytes);
    assert.match((await other.verify()).damaged[0].reason, /block \d+ of part \d of "key" does not match its CRC-32/u);
    bytes[77_777] ^= 1;
    await writeFile(file, bytes);
  }
  assert.deepEqual((await other.verify()).damaged, []);
});

test('verification does not take a new object for a damaged old one', async (t) => {
  const other = await FileObjectStore.open({ directory: join(root, 'verify-live'), onError });
  t.after(() => other.close());
  await other.createBucket({ name: 'verify', owner: 'owner' });
  const upload = async () => {
    const { uploadId } = await other.createUpload({ ...plain, bucket: 'verify', key: 'key', initiator: 'owner', checksumAlgorithm: 'sha256', checksumType: 'COMPOSITE' });
    const address = { bucket: 'verify', key: 'key', uploadId };
    await other.completeUpload({ ...address, parts: [await other.putPart(address, 1, objectBody(randomBytes(1000), ['sha256']))] });
  };
  await upload();
  const open = other.openObject.bind(other);
  let changes = 0;
  other.openObject = async (address) => {
    if (changes === 0) { changes++; await upload(); }
    const opened = await open(address);
    if (changes === 1) { changes++; await upload(); }
    return opened;
  };
  assert.deepEqual((await other.verify()).damaged, []);
  assert.equal(changes, 2);
});

test('a multipart object that cannot be opened leaves no open files', async (t) => {
  const other = await FileObjectStore.open({ directory: join(root, 'broken-parts'), onError });
  t.after(() => other.close());
  await other.createBucket({ name: 'broken', owner: 'owner' });
  const { uploadId } = await other.createUpload({ ...plain, bucket: 'broken', key: 'key', initiator: 'owner' });
  const parts = [];
  let last;
  for (const partNumber of [1, 2, 3]) {
    const known = new Set(await blobFiles(other.directory));
    parts.push(await other.putPart({ bucket: 'broken', key: 'key', uploadId }, partNumber, objectBody(randomBytes(5 * 1024 ** 2))));
    last = (await blobFiles(other.directory)).find((file) => !known.has(file));
  }
  await other.completeUpload({ bucket: 'broken', key: 'key', uploadId, parts });
  const count = () => readdir('/proc/self/fd').then((list) => list.length, () => t.skip('The system does not tell which files are open'));
  await rm(last);
  await symlink(last, last);
  const open = await count();
  for (let attempt = 0; attempt < 10; attempt++) await assert.rejects(other.openObject({ bucket: 'broken', key: 'key' }), { code: 'ELOOP' });
  assert.ok(await count() < open + 5);
});

test('the lock of a server that just starts is not taken for one that was left behind', async () => {
  const directory = await mkdtemp(join(root, 'locks-'));
  const [mine, running] = [InstanceLock.acquire(directory), InstanceLock.acquire(directory)];
  new DatabaseSync(join(directory, 'left.lock')).close();
  const found = [];
  for (const { id, remove } of InstanceLock.abandoned(directory, mine.id)) {
    found.push(id);
    // Whoever has just created this file cannot lock it now, and takes another one.
    const starting = new DatabaseSync(join(directory, id + '.lock'));
    assert.throws(() => starting.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;'), isBusy);
    remove();
    starting.close();
  }
  assert.deepEqual(found, ['left']);
  assert.deepEqual((await readdir(directory)).sort(), [mine.id, running.id].map((id) => id + '.lock').sort());
  for (const lock of [mine, running]) lock.release();
  assert.deepEqual(await readdir(directory), []);
});

test('two servers can share a directory, and data survives a restart', async () => {
  const directory = join(root, 'shared');
  const [one, two] = [await FileObjectStore.open({ directory, onError }), await FileObjectStore.open({ directory, onError })];
  await one.createBucket({ name: 'shared', owner: 'owner' });
  const bytes = randomBytes(150_000);
  await Promise.all([one, two].flatMap((from, index) => Array.from({ length: 25 }, (_, number) =>
    from.putObject({ ...plain, bucket: 'shared', key: `${index}/${number}` }, objectBody(bytes)))));
  assert.deepEqual(await read({ bucket: 'shared', key: '1/3' }, undefined, undefined, one), bytes);
  await two.updateBucket('shared', { configuration: { tagging: { a: 'b' } } });
  assert.deepEqual((await one.getBucket('shared')).configuration, { tagging: { a: 'b' } });
  await one.close();
  assert.equal((await two.listObjects({ bucket: 'shared', limit: 100 })).entries.length, 50);
  await two.close();
  const again = await FileObjectStore.open({ directory, onError });
  assert.deepEqual(await read({ bucket: 'shared', key: '0/24' }, undefined, undefined, again), bytes);
  assert.deepEqual((await again.verify()).damaged, []);
  await again.close();
});

test('documents support compare-and-swap', async () => {
  assert.equal(store.document('kind', 'name'), undefined);
  const revision = await store.putDocument('kind', 'name', 'one', 0);
  await assert.rejects(store.putDocument('kind', 'name', 'two', 0), { code: 'OperationAborted' });
  await store.putDocument('kind', 'name', 'two', revision);
  assert.equal(store.document('kind', 'name').value, 'two');
  assert.deepEqual(store.documents('kind').map(({ name }) => name), ['name']);
  assert.equal(await store.deleteDocument('kind', 'name'), true);
  assert.equal(await store.deleteDocument('kind', 'name'), false);
});

test('an object that disappears while it is read stays whole for its readers', async () => {
  const name = await bucket();
  await store.collectGarbage();
  const before = (await blobFiles()).length;
  for (const count of [3, 20]) {
    const { uploadId } = await store.createUpload({ ...plain, bucket: name, key: 'k', initiator: 'owner' });
    const address = { bucket: name, key: 'k', uploadId };
    const bodies = Array.from({ length: count }, (_, index) => randomBytes(index === count - 1 ? 1000 : 5 * 1024 ** 2));
    const parts = [];
    for (const [index, body] of bodies.entries()) parts.push(await store.putPart(address, index + 1, objectBody(body)));
    await store.completeUpload({ ...address, parts });
    const opened = await store.openObject({ bucket: name, key: 'k' });
    const hash = createHash('md5');
    let chunks = 0;
    for await (const chunk of opened.read()) {
      hash.update(chunk);
      if (chunks++ === 0) {
        await store.deleteObject({ bucket: name, key: 'k', owner: 'owner' });
        await store.collectGarbage();
      }
    }
    await opened.close();
    assert.equal(hash.digest('hex'), md5(Buffer.concat(bodies)), `${count} parts`);
    await store.collectGarbage();
    assert.equal((await blobFiles()).length, before);
  }
});

test('a small object never gets the identity of a deleted one', async () => {
  const directory = join(root, 'identity');
  const other = await FileObjectStore.open({ directory, onError });
  await other.createBucket({ name: 'identity', owner: 'owner' });
  const db = new DatabaseSync(join(directory, 'metadata.sqlite'), { readOnly: true });
  const ids = new Set();
  for (let round = 0; round < 5; round++) {
    await other.putObject({ ...plain, bucket: 'identity', key: 'k' }, objectBody(Buffer.from(String(round))));
    ids.add(db.prepare('SELECT max(id) AS id FROM inline_blobs').get().id);
    await other.deleteObject({ bucket: 'identity', key: 'k', owner: 'owner' });
  }
  db.close();
  await other.close();
  assert.equal(ids.size, 5);
});

test('data stays when a write was reported as failed but did commit', async () => {
  const other = await FileObjectStore.open({ directory: join(root, 'uncertain'), onError });
  await other.createBucket({ name: 'uncertain', owner: 'owner' });
  const { writer } = other;
  const call = writer.call.bind(writer);
  const bytes = randomBytes(100_000);
  const attempt = async (key, failing) => {
    writer.call = failing;
    try { await assert.rejects(other.putObject({ ...plain, bucket: 'uncertain', key }, objectBody(bytes)), /connection lost/u); } finally { writer.call = call; }
    await other.collectGarbage();
  };
  await attempt('committed', async (operation, args) => {
    const result = await call(operation, args);
    if (operation === 'publishObject') throw new Error('connection lost');
    return result;
  });
  assert.deepEqual(await read({ bucket: 'uncertain', key: 'committed' }, undefined, undefined, other), bytes);
  await attempt('refused', async (operation, args) => {
    if (operation === 'publishObject') throw new Error('connection lost');
    return call(operation, args);
  });
  assert.equal((await blobFiles(other.directory)).length, 1);
  assert.deepEqual((await other.verify()).damaged, []);
  await other.close();
});

test('verification reads more than one page, and uploads of one key are listed in pages', async () => {
  const name = await bucket({ versioning: 'Enabled' });
  await Promise.all(Array.from({ length: 1100 }, () => put(name, 'same', 'x')));
  const { objects, damaged } = await store.verify();
  assert.ok(objects >= 1100);
  assert.deepEqual(damaged, []);
  const uploads = await Promise.all(['a', 'b', 'b', 'b', 'c'].map((key) => store.createUpload({ bucket: name, key, owner: 'owner', initiator: 'owner' })));
  const sorted = uploads.map(({ key, uploadId }) => key + uploadId).sort();
  for (const limit of [1, 2, 3, 4, 5]) {
    const found = [];
    for (let marker = {}; ;) {
      const page = await store.listUploads({ bucket: name, limit, ...marker });
      found.push(...page.entries.map(({ item }) => item.key + item.uploadId));
      if (!page.truncated) break;
      const { item } = page.entries.at(-1);
      marker = { keyMarker: item.key, uploadIdMarker: item.uploadId };
    }
    assert.deepEqual(found, sorted, `pages of ${limit}`);
  }
  // A marker that is no upload ID skips its key.
  assert.deepEqual((await store.listUploads({ bucket: name, limit: 9, keyMarker: 'a', uploadIdMarker: 'nonsense' })).entries.map(({ item }) => item.key), ['b', 'b', 'b', 'c']);
  await assert.rejects(store.putPart({ bucket: name, key: 'a', uploadId: uploads[0].uploadId }, 0, objectBody('x')), { code: 'InvalidArgument' });
});

test('refuses directories of other versions', async () => {
  for (const [version, message] of [[1, /older version/u], [99, /newer version/u]]) {
    const directory = await mkdtemp(join(root, 'version-'));
    const db = new DatabaseSync(join(directory, 'metadata.sqlite'));
    db.exec(`CREATE TABLE objects (key TEXT); PRAGMA user_version=${version}`);
    db.close();
    await assert.rejects(FileObjectStore.open({ directory }), message);
  }
  await assert.rejects(FileObjectStore.open({ directory: '' }), TypeError);
  await assert.rejects(FileObjectStore.open({ directory: join(root, 'x'), inlineBytes: -1 }), TypeError);
});

test('says whether it works, and closes at the end of its scope', async () => {
  // Node.js 22 does not know "await using" yet, but TypeScript calls the same method there.
  const scoped = await FileObjectStore.open({ directory: join(root, 'scoped') });
  await scoped.check();
  await scoped[Symbol.asyncDispose]();
  await assert.rejects(scoped.check());
  await scoped.close();
});
