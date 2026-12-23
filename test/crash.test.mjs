import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { FileObjectStore } from '../dist/index.js';

const script = new URL('./fixtures/store-process.mjs', import.meta.url);

async function newStore(t) {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-crash-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const store = await FileObjectStore.open({ directory });
  await store.createBucket({ name: 'durable', owner: 'owner' });
  await store.close();
  return directory;
}

async function digest(store, key) {
  let opened;
  try { opened = await store.openObject({ bucket: 'durable', key }); }
  catch (error) { if (error.code === 'NoSuchKey') return; throw error; }
  const hash = createHash('md5');
  try { for await (const chunk of opened.read()) hash.update(chunk); } finally { await opened.close(); }
  return hash.digest('hex');
}

test('nothing that was acknowledged is lost when the process is killed', async (t) => {
  const directory = await newStore(t);
  /** The last acknowledged content of every key, and what was under way when the process died. */
  const state = new Map();
  let acknowledged = 0;
  for (let round = 0; round < 6; round++) {
    const child = fork(script, [directory, 'write', 'w']);
    const underWay = new Map();
    let count = 0;
    child.on('message', ({ type, key, md5 }) => {
      if (type === 'start') { underWay.set(key, md5); return; }
      underWay.delete(key);
      state.set(key, type === 'deleted' ? undefined : md5);
      acknowledged += 1;
      // Somewhere in the middle of the work of eight parallel writers.
      if (++count === 40 + round * 37) child.kill('SIGKILL');
    });
    const [, signal] = await once(child, 'close');
    assert.equal(signal, 'SIGKILL');
    const store = await FileObjectStore.open({ directory });
    const { damaged, orphans } = await store.verify();
    assert.deepEqual([damaged, orphans], [[], []]);
    for (const [key, md5] of state) {
      const found = await digest(store, key);
      // A change that was under way may have happened or not, but nothing in between.
      if (underWay.has(key)) { assert.ok([md5, underWay.get(key), undefined].includes(found), key); state.set(key, found); } else assert.equal(found, md5, key);
    }
    for (const key of underWay.keys()) state.set(key, await digest(store, key));
    await store.collectGarbage();
    const usage = await store.bucketUsage('durable');
    assert.equal(usage.objects, [...state.values()].filter(Boolean).length);
    await store.close();
    assert.deepEqual(await readdir(join(directory, 'instances')), []);
  }
  assert.ok(acknowledged > 500);
});

test('a change and its event are both there or both missing after the process is killed', async (t) => {
  const directory = await newStore(t);
  const queue = 'arn:aws:sqs:us-east-1:111111111111:queue';
  const acknowledged = new Set();
  let store = await FileObjectStore.open({ directory });
  await store.updateBucket('durable', { configuration: { notification: { rules: [{ id: 'all', type: 'Queue', target: queue, events: ['s3:ObjectCreated:*'] }] } } });
  await store.close();
  for (let round = 0; round < 5; round++) {
    const child = fork(script, [directory, 'events', String(round)]);
    let count = 0;
    child.on('message', ({ key }) => { acknowledged.add(key); if (++count === 50 + round * 41) child.kill('SIGKILL'); });
    await once(child, 'close');
    store = await FileObjectStore.open({ directory });
    const objects = (await store.listObjects({ bucket: 'durable', limit: 10_000 })).entries.map(({ item }) => item.key);
    const events = store.documents('event ' + queue).map(({ value }) => JSON.parse(value).key);
    await store.close();
    assert.equal(new Set(events).size, events.length);
    assert.deepEqual(events.toSorted(), objects.toSorted());
    for (const key of acknowledged) assert.ok(events.includes(key), key);
  }
  assert.ok(acknowledged.size > 500);
});

test('of processes that create the same object, one wins', async (t) => {
  const directory = await newStore(t);
  const children = ['one', 'two', 'three'].map((name) => fork(script, [directory, 'race', name]));
  await Promise.all(children.map((child) => once(child, 'message')));
  const results = children.map((child) => once(child, 'message'));
  for (const child of children) child.send('go');
  const wins = (await Promise.all(results)).map(([{ won }]) => won);
  assert.equal(wins.reduce((total, won) => total + won, 0), 50, wins.join());
  const store = await FileObjectStore.open({ directory });
  assert.equal((await store.listObjects({ bucket: 'durable', prefix: 'race/', limit: 100 })).entries.length, 50);
  await store.close();
});
