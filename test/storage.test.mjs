import assert from 'node:assert/strict';
import { execFile, fork } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { FileObjectStore } from '../dist/index.js';
import { SqliteClient } from '../dist/storage/sqlite-client.js';

const metadata = { userMetadata: {} };
const bytes = (value) => (async function* () { yield Buffer.from(value); })();

async function read(store, key) {
  const object = await store.openObject('durable-bucket', key);
  try {
    const chunks = [];
    for await (const chunk of object.read()) chunks.push(chunk);
    return Buffer.concat(chunks).toString();
  } finally { await object.close(); }
}

async function directoryFor(t) {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-storage-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

async function childFor(t, directory) {
  const child = fork(new URL('./fixtures/store-process.mjs', import.meta.url), [directory], {
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  const ready = await Promise.race([
    once(child, 'message').then(([message]) => message),
    once(child, 'exit').then(([code]) => { throw new Error(`Worker exited ${code}: ${stderr}`); }),
  ]);
  assert.equal(ready.type, 'ready');
  return child;
}

test('retains a read snapshot across replacement and garbage collection', { timeout: 30000 }, async (t) => {
  const directory = await directoryFor(t);
  let store = await FileObjectStore.open({ directory });
  try {
    await store.createBucket('durable-bucket');
    await store.putObject('durable-bucket', 'key', bytes('old'), metadata, {});
    const snapshot = await store.openObject('durable-bucket', 'key');
    try {
      await store.putObject('durable-bucket', 'key', bytes('new'), metadata, {});
      await store.collectGarbage();
      const chunks = [];
      for await (const chunk of snapshot.read()) chunks.push(chunk);
      assert.equal(Buffer.concat(chunks).toString(), 'old');
      assert.equal(await read(store, 'key'), 'new');
    } finally { await snapshot.close(); }
    await store.close();
    store = await FileObjectStore.open({ directory });
    assert.equal(await read(store, 'key'), 'new');
  } finally { await store.close(); }
});

test('serializes conditional publication across processes', { timeout: 30000 }, async (t) => {
  const directory = await directoryFor(t);
  const store = await FileObjectStore.open({ directory });
  try {
    await store.createBucket('durable-bucket');
    const children = await Promise.all(Array.from({ length: 4 }, () => childFor(t, directory)));
    const results = await Promise.all(children.map(async (child, index) => {
      const result = once(child, 'message');
      child.send({ operation: 'race', key: 'commit', value: String(index) });
      return (await result)[0];
    }));
    assert.equal(results.filter((result) => result.success).length, 1);
    for (const result of results.filter((item) => !item.success)) assert.equal(result.code, 'PreconditionFailed');
    assert.match(await read(store, 'commit'), /^[0-3]$/u);
  } finally { await store.close(); }
});

test('recovers interrupted staging and retains completed writes after a crash', { timeout: 30000 }, async (t) => {
  const directory = await directoryFor(t);
  const initial = await FileObjectStore.open({ directory });
  await initial.createBucket('durable-bucket');
  await initial.putObject('durable-bucket', 'key', bytes('original'), metadata, {});
  await initial.close();

  const staging = await childFor(t, directory);
  const staged = once(staging, 'message');
  staging.send({ operation: 'stage', key: 'key' });
  assert.equal((await staged)[0].type, 'staged');
  const stagedExit = once(staging, 'exit');
  staging.kill('SIGKILL');
  await stagedExit;

  const committed = await childFor(t, directory);
  const committedExit = once(committed, 'exit');
  committed.send({ operation: 'commit-and-exit', key: 'committed', value: 'complete' });
  await committedExit;

  const recovered = await FileObjectStore.open({ directory });
  try {
    assert.equal(await read(recovered, 'key'), 'original');
    assert.equal(await read(recovered, 'committed'), 'complete');
    assert.deepEqual(await readdir(join(directory, 'staging')), []);
  } finally { await recovered.close(); }
});

test('opens a new storage directory concurrently', { timeout: 30000 }, async (t) => {
  const directory = await directoryFor(t);
  const stores = await Promise.all(Array.from({ length: 4 }, () => FileObjectStore.open({ directory })));
  try {
    await stores[0].createBucket('durable-bucket');
    for (const store of stores) assert.equal((await store.headBucket('durable-bucket')).name, 'durable-bucket');
  } finally { await Promise.all(stores.map((store) => store.close())); }
});

test('keeps paged listings on one metadata snapshot while writes continue', async (t) => {
  const directory = await directoryFor(t);
  const store = await FileObjectStore.open({ directory });
  const database = new SqliteClient(directory);
  const id = randomUUID();
  try {
    await store.createBucket('durable-bucket');
    for (const key of ['a', 'b']) await store.putObject('durable-bucket', key, bytes(key), metadata, {});
    const upload = await store.createMultipartUpload('durable-bucket', 'pending', metadata);
    await database.call('beginListing', { id, bucket: 'durable-bucket' });
    const first = await database.call('listObjects', { id, bucket: 'durable-bucket', prefix: '', limit: 1 });
    assert.equal(first[0].key, 'a');
    await store.deleteObject('durable-bucket', 'b', {});
    await store.putObject('durable-bucket', 'c', bytes('c'), metadata, {});
    await store.abortMultipartUpload('durable-bucket', 'pending', upload.uploadId);
    const rest = await database.call('listObjects', { id, bucket: 'durable-bucket', prefix: '', after: 'a', limit: 10 });
    assert.deepEqual(rest.map((item) => item.key), ['b']);
    const uploads = await database.call('listUploads', { id, bucket: 'durable-bucket', limit: 10 });
    assert.equal(uploads[0].uploadId, upload.uploadId);
    const current = [];
    for await (const item of store.listObjects('durable-bucket', '')) current.push(item.key);
    assert.deepEqual(current, ['a', 'c']);
  } finally {
    await database.call('endListing', { id });
    await database.call('close', undefined);
    await store.close();
  }
});

test('opens storage from an evaluated ESM entry point', async (t) => {
  const directory = await directoryFor(t);
  const module = new URL('../dist/index.js', import.meta.url).href;
  const source = `const { FileObjectStore } = await import(${JSON.stringify(module)});
    const store = await FileObjectStore.open({ directory: process.argv[1] });
    await store.createBucket('evaluated-bucket');
    await store.close();`;
  await promisify(execFile)(process.execPath, ['--input-type=module', '--eval', source, directory]);
});
