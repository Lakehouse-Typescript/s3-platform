// Cuts the power, as far as that can be simulated: whatever the server did not flush is lost or not, by chance.
// Needs Linux, a C compiler and a file system that knows when files were created. Run it with npm run test:power.
import assert from 'node:assert/strict';
import { execFile, fork } from 'node:child_process';
import { createHash, randomInt } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { FileObjectStore } from '../../dist/index.js';

const local = (name) => fileURLToPath(new URL(name, import.meta.url));
const rounds = Number(process.env.POWER_ROUNDS ?? 12);
const queue = 'arn:aws:sqs:us-east-1:111111111111:queue';
const pageBytes = 4096;
let library;
before(async () => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-disk-'));
  library = join(directory, 'disk.so');
  await promisify(execFile)('cc', ['-shared', '-fPIC', '-O2', '-Wall', '-o', library, local('disk.c'), '-ldl']);
});

async function identify(path) {
  const info = await stat(path, { bigint: true });
  return { id: `${info.ino}-${info.birthtimeNs}`, type: info.isDirectory() ? 'directory' : 'file' };
}

/** What a directory tree looks like to the programs that use it. */
async function survey(path, found = new Map()) {
  const own = await identify(path);
  const names = new Map();
  found.set(own.id, { path, names });
  if (own.type === 'directory') for (const name of await readdir(path)) names.set(name, await survey(join(path, name), found).then((entry) => entry.own));
  return { own, found };
}

/** Builds the tree that is left after the power came back. */
class Remains {
  constructor(shadow, live, keep) { Object.assign(this, { shadow, live, keep }); }

  async read(id) { try { return await readFile(join(this.shadow, id)); } catch (error) { if (error.code !== 'ENOENT') throw error; } }

  async build({ id, type }, target) { await (type === 'directory' ? this.directory(id, target) : this.file(id, target)); }

  async directory(id, target) {
    await mkdir(target, { mode: 0o700 });
    const flushed = new Map(((await this.read(id)) ?? '').toString().split('\n').filter(Boolean).map((line) => {
      const [name, type, own] = line.split('\t');
      return [name, { type, id: own }];
    }));
    const current = this.live.get(id)?.names ?? new Map();
    for (const name of new Set([...flushed.keys(), ...current.keys()])) {
      const [before, after] = [flushed.get(name), current.get(name)];
      const entry = before?.id === after?.id || !this.keep() ? before : after;
      if (entry) await this.build(entry, join(target, name));
    }
  }

  async file(id, target) {
    const flushed = (await this.read(id)) ?? Buffer.alloc(0);
    const found = this.live.get(id);
    const current = found ? await readFile(found.path) : flushed;
    const result = Buffer.alloc(this.keep() ? current.length : flushed.length);
    for (let at = 0; at < result.length; at += pageBytes) {
      // Pages without data read as zeros.
      const source = this.keep() ? current : flushed;
      if (at < source.length) source.copy(result, at, at, Math.min(at + pageBytes, result.length));
    }
    await writeFile(target, result, { mode: 0o600 });
  }
}

async function digest(store, key) {
  let opened;
  try { opened = await store.openObject({ bucket: 'durable', key }); }
  catch (error) { if (error.code === 'NoSuchKey') return; throw error; }
  const hash = createHash('md5');
  try { for await (const chunk of opened.read()) hash.update(chunk); } finally { await opened.close(); }
  return hash.digest('hex');
}

/** Lets processes work on a store, cuts the power, and checks what is left. Again and again with the same data. */
async function run(t, { processes, keep }) {
  const root = await mkdtemp(join(tmpdir(), 's3-platform-power-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  let directory = join(root, 'data-0');
  const first = await FileObjectStore.open({ directory });
  await first.createBucket({ name: 'durable', owner: 'owner' });
  const rule = { id: 'all', type: 'Queue', target: queue, events: ['s3:ObjectCreated:*'] };
  await first.updateBucket('durable', { configuration: { notification: { rules: [rule] } } });
  await first.close();
  const state = new Map();
  let acknowledged = 0;
  let events = new Set();
  for (let round = 1; round <= rounds; round++) {
    const shadow = join(root, `shadow-${round}`);
    await mkdir(shadow);
    const env = { ...process.env, LD_PRELOAD: library, POWER_ROOT: directory, POWER_SHADOW: shadow };
    // Everything that is there at the start counts as flushed.
    await new Promise((resolve, reject) => {
      const child = fork(local('settle.mjs'), [directory], { env });
      child.once('error', reject).once('exit', (code) => { if (code === 0) resolve(); else reject(new Error('Could not settle')); });
    });
    const underWay = new Map();
    const limit = randomInt(20, 250);
    let count = 0;
    const children = Array.from({ length: processes }, (_, index) => fork(local('writer.mjs'), [directory, `w${index}`], { env }));
    for (const child of children) {
      child.on('message', ({ type, key, md5 }) => {
        if (type === 'start') { underWay.set(key, md5); return; }
        state.set(key, underWay.get(key));
        underWay.delete(key);
        acknowledged += 1;
        if (++count === limit) for (const other of children) other.kill('SIGKILL');
      });
    }
    await Promise.all(children.map(async (child) => { const [, signal] = await once(child, 'close'); assert.equal(signal, 'SIGKILL'); }));

    const next = join(root, `data-${round}`);
    const { own, found } = await survey(directory);
    await new Remains(shadow, found, keep).build(own, next);
    const store = await FileObjectStore.open({ directory: next });
    try {
      const { damaged, orphans } = await store.verify();
      assert.deepEqual([damaged, orphans], [[], []]);
      for (const [key, md5] of state) {
        const now = await digest(store, key);
        if (underWay.has(key)) { assert.ok([md5, underWay.get(key)].includes(now), `${key} is something in between`); state.set(key, now); } else assert.equal(now, md5, `${key} was lost in round ${round}`);
      }
      for (const key of underWay.keys()) state.set(key, await digest(store, key));
      events = new Set(store.documents('event ' + queue).map(({ value }) => JSON.parse(value).key));
      for (const [key, md5] of state) if (md5) assert.ok(events.has(key), `the event of ${key} was lost`);
      await store.collectGarbage();
      // What a dead process had in hand is cleaned up. Only this one may still have files that belong to no object.
      const database = new DatabaseSync(join(next, 'metadata.sqlite'), { readOnly: true });
      const { count } = database.prepare('SELECT count(DISTINCT instance) AS count FROM (SELECT instance FROM pending UNION ALL SELECT instance FROM leases)').get();
      const { left } = database.prepare('SELECT count(*) AS left FROM garbage').get();
      database.close();
      assert.ok(count <= 1 && left === 0, `${count} processes, ${left} files to delete`);
      assert.equal((await store.bucketUsage('durable')).objects, (await store.listObjects({ bucket: 'durable', limit: 10_000 })).entries.length);
    } finally { await store.close(); }
    await rm(directory, { recursive: true });
    await rm(shadow, { recursive: true });
    directory = next;
  }
  t.diagnostic(`${acknowledged} acknowledged changes over ${rounds} power failures`);
}

test('nothing acknowledged is lost if only flushed data survives', (t) => run(t, { processes: 1, keep: () => false }));
test('nothing acknowledged is lost if a part of the rest survives as well', (t) => run(t, { processes: 1, keep: () => randomInt(2) === 1 }));
test('nothing acknowledged is lost with two processes', (t) => run(t, { processes: 2, keep: () => randomInt(4) === 3 }));

test('a store survives a power failure right after its creation', async (t) => {
  for (let round = 0; round < rounds; round++) {
    const root = await mkdtemp(join(tmpdir(), 's3-platform-power-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const [parent, shadow, rest] = ['parent', 'shadow', 'rest'].map((name) => join(root, name));
    await mkdir(parent);
    await mkdir(shadow);
    const child = fork(local('writer.mjs'), [join(parent, 'data'), 'new'], { env: { ...process.env, LD_PRELOAD: library, POWER_ROOT: parent, POWER_SHADOW: shadow } });
    let expected;
    child.on('message', ({ type, key, md5 }) => { if (key === 'first') { if (type === 'start') expected = md5; else child.kill('SIGKILL'); } });
    await once(child, 'close');
    const { own, found } = await survey(parent);
    await new Remains(shadow, found, () => round > 0 && randomInt(round) > 0).build(own, rest);
    const store = await FileObjectStore.open({ directory: join(rest, 'data') });
    try { assert.equal(await digest(store, 'first'), expected); } finally { await store.close(); }
  }
});
