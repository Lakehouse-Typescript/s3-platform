// The writers of three nodes in one process, with messages that go from one to the other directly.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readdir, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { ClusterWriter } from '../dist/cluster/cluster-writer.js';
import { eventually, tick } from './support/server.mjs';

const names = ['a', 'b', 'c'];
const limit = { entries: 40, bytes: 1e9 };

class Nodes {
  running = new Map(); halted = new Map(); behind = []; copies = 0; sequence = 0; replies = new Map(); lost = () => false;
  constructor(root) { this.root = root; }
  directory(name) { return join(this.root, name); }
  async start(name) {
    await mkdir(join(this.directory(name), 'blobs'), { recursive: true });
    this.halted.delete(name);
    const writer = new ClusterWriter(this.directory(name), {
      name, nodes: names, maximumLog: limit, halt: (error) => { this.halted.set(name, error); this.stop(name); },
      reply: ({ id, result, error }) => { this.replies.get(id)?.(error ?? { result }); this.replies.delete(id); },
      notify: (notice) => {
        if (notice.notice === 'send' && !this.lost(name, notice.node, notice.message)) setImmediate(() => { this.running.get(notice.node)?.take([{ receive: notice.message, node: name, life: writer.log.life }]); });
        if (notice.notice === 'behind') void this.copy(notice.leader, name);
      },
    });
    this.running.set(name, writer);
    return writer;
  }
  stop(name) { const writer = this.running.get(name); this.running.delete(name); writer?.close(); }
  send(name, message) {
    return new Promise((resolve, reject) => {
      const id = ++this.sequence;
      this.replies.set(id, (reply) => { if ('result' in reply) resolve(reply.result); else reject(Object.assign(new Error(reply.message), { code: reply.code })); });
      this.running.get(name).take([{ ...message, id }]);
    });
  }
  command(name, cluster, args) { return this.send(name, { cluster, args }); }
  write(name, operation, args, term) { return this.send(name, { operation, args, ...(term === undefined ? {} : { term }) }); }
  status(name) { return this.command(name, 'status'); }
  async copy(from, to) {
    if (this.copying || !this.running.has(from) || !this.running.has(to)) return;
    this.copying = true;
    try {
      const file = join(this.root, `copy-${++this.copies}`);
      const hold = await this.command(from, 'hold', {});
      const db = new DatabaseSync(join(this.directory(from), 'metadata.sqlite'), { readOnly: true });
      db.prepare('VACUUM INTO ?').run(file);
      db.close();
      // The cluster goes on meanwhile.
      await tick(50);
      await this.command(to, 'install', { file });
      await this.command(from, 'hold', { release: hold });
    } catch { /* It is asked for again. */ } finally { this.copying = false; }
  }
  async form() {
    for (const name of names) await this.start(name);
    const members = Object.fromEntries(await Promise.all(names.map(async (name) => [name, (await this.status(name)).life])));
    await this.command('a', 'found', { cluster: 'one', members });
    for (const name of ['b', 'c']) await this.command(name, 'join', { cluster: 'one' });
    return this.leader();
  }
  leader() {
    return eventually(async () => {
      for (const name of this.running.keys()) { const { role, applied, commit } = await this.status(name); if (role === 'leader' && applied === commit && applied > 1) return name; }
      throw new Error('Nobody leads');
    }, 20_000);
  }
  put(name, key, more = {}) {
    return this.write(name, 'publishObject', {
      bucket: 'one', key, attributes: { metadata: { userMetadata: {} }, owner: 'me' }, size: 3, etag: 'etag', blob: { inline: Buffer.from('abc'), crcs: Buffer.from([1, 2, 3, 4]) }, conditions: {}, ...more,
    }, more.blob?.term);
  }
  /** What the tables that all nodes share contain. */
  content(name) {
    const db = new DatabaseSync(join(this.directory(name), 'metadata.sqlite'), { readOnly: true });
    try { return ['buckets', 'usage', 'objects', 'versions', 'inline_blobs', 'uploads', 'parts', 'documents', 'crcs', 'cluster'].map((table) => db.prepare(`SELECT * FROM ${table}`).all()); } finally { db.close(); }
  }
  /** CRCs that belong to no object, and those that do. */
  orphanCrcs(name) {
    const db = new DatabaseSync(join(this.directory(name), 'metadata.sqlite'), { readOnly: true });
    try { return ['NOT IN', 'IN'].map((test) => db.prepare(`SELECT count(*) AS n FROM crcs WHERE blob ${test} (SELECT blob FROM objects)`).get().n); } finally { db.close(); }
  }
  list(name, table) {
    const db = new DatabaseSync(join(this.directory(name), 'metadata.sqlite'), { readOnly: true });
    try { return db.prepare(`SELECT file FROM ${table} ORDER BY file`).all().map(({ file }) => file); } finally { db.close(); }
  }
  /** The database of a node as it is now. */
  snapshot(name) {
    const file = join(this.root, `snapshot-${++this.copies}`);
    const db = new DatabaseSync(join(this.directory(name), 'metadata.sqlite'), { readOnly: true });
    try { db.prepare('VACUUM INTO ?').run(file); } finally { db.close(); }
    return file;
  }
  same(among = [...this.running.keys()]) {
    return eventually(async () => { for (const name of among) assert.deepEqual(this.content(name), this.content(among[0]), name); }, 20_000);
  }
}

async function nodes(t) {
  const root = await mkdtemp(join(tmpdir(), 's3-platform-writers-'));
  const cluster = new Nodes(root);
  t.after(async () => { for (const name of names) cluster.stop(name); await rm(root, { recursive: true, force: true }); });
  return cluster;
}

const file = () => `${randomBytes(3).toString('hex')}/${randomBytes(16).toString('hex')}`;
async function place(cluster, name, path) {
  await mkdir(join(cluster.directory(name), 'blobs', path.split('/')[0]), { recursive: true });
  await writeFile(join(cluster.directory(name), 'blobs', path), 'data');
}

test('writers make the same changes, and a node that was away long gets a copy', async (t) => {
  const cluster = await nodes(t);
  const leader = await cluster.form();
  assert.equal(leader, 'a');
  assert.equal((await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' })).name, 'one');
  await Promise.all(Array.from({ length: 50 }, (_, index) => cluster.put('a', `key-${index}`)));
  await cluster.same();
  await assert.rejects(cluster.put('b', 'elsewhere'), { code: 'ServiceUnavailable' });
  await assert.rejects(cluster.command('b', 'confirm'), { code: 'ServiceUnavailable' });
  await cluster.command('a', 'confirm');
  // Requests that fail or change nothing need nobody.
  const { commit } = await cluster.status('a');
  await assert.rejects(cluster.write('a', 'createBucket', { name: 'one', owner: 'you' }), { code: 'BucketAlreadyExists' });
  assert.equal(await cluster.write('a', 'deleteDocument', { kind: 'x', name: 'y' }), false);
  assert.equal((await cluster.status('a')).commit, commit);

  const before = cluster.copies;
  cluster.stop('c');
  for (let index = 0; index < 30; index++) await cluster.put('a', `short-${index}`);
  await cluster.start('c');
  await cluster.same();
  assert.equal(cluster.copies, before, 'the log was enough');
  cluster.stop('c');
  for (let index = 0; index < 150; index++) await cluster.put('a', `long-${index % 7}`);
  assert.ok(cluster.running.get('a').log.last - cluster.running.get('a').log.first <= limit.entries + 1);
  // While a node takes a copy, the log has to keep what comes after it.
  const hold = await cluster.command('a', 'hold', {});
  for (let index = 0; index < 100; index++) await cluster.put('a', `held-${index % 7}`);
  assert.ok(cluster.running.get('a').log.first <= hold + 1);
  await cluster.command('a', 'hold', { release: hold });
  await cluster.put('a', 'held');
  await eventually(() => { const { last, first } = cluster.running.get('a').log; assert.ok(last - first <= limit.entries + 1); });
  await cluster.start('c');
  for (let index = 0; index < 200; index++) await cluster.put('a', `busy-${index}`);
  await cluster.same();
  assert.ok(cluster.copies > before);
  await eventually(async () => { assert.deepEqual((await cluster.status('a')).followers.map(({ behind }) => behind), [0, 0]); });
  // The CRCs of replaced objects went with them, also on the node that got a copy.
  for (const name of names) assert.deepEqual(cluster.orphanCrcs(name), [0, 1 + 50 + 30 + 7 + 7 + 200], name);
});

test('a node makes changes again that its database has lost', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  await cluster.same();
  cluster.stop('c');
  const [own, saved] = [cluster.directory('c'), join(cluster.root, 'saved')];
  await copyFile(join(own, 'metadata.sqlite'), saved);
  const restore = async () => { for (const name of await readdir(own)) if (name.startsWith('metadata')) await rm(join(own, name)); await copyFile(saved, join(own, 'metadata.sqlite')); };
  await cluster.start('c');
  for (let index = 0; index < 20; index++) await cluster.put('a', `key-${index}`);
  await cluster.same();
  cluster.stop('c');
  await restore();
  await cluster.start('c');
  await cluster.same();
  for (let index = 0; index < 100; index++) await cluster.put('a', `more-${index}`);
  await cluster.same();
  cluster.stop('c');
  // The log does not reach back so far any more, so this can only be the wrong file.
  await restore();
  await assert.rejects(cluster.start('c'), /does not belong to the log/u);
  for (const name of await readdir(own)) if (name.startsWith('metadata')) await rm(join(own, name));
  await assert.rejects(cluster.start('c'), /Empty the data directory/u);
  // The node stops rather than going on with something else than the others.
  cluster.stop('b');
  const db = new DatabaseSync(join(cluster.directory('b'), 'metadata.sqlite'));
  db.exec("DELETE FROM objects WHERE key=CAST('key-1' AS BLOB)");
  db.close();
  await cluster.start('b');
  const leader = await cluster.leader();
  cluster.put(leader, 'key-1').catch(() => {});
  await eventually(() => { assert.match(String(cluster.halted.get(leader === 'a' ? 'b' : 'a')), /does not fit.*Empty the data directory/u); });
});

test('nodes keep the files that an object needs, and no others', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  const { term } = await cluster.status('a');
  const [everywhere, late, refused, old] = [file(), file(), file(), file()];
  for (const path of [everywhere, late, refused, old]) {
    await cluster.write('a', 'reserve', { file: path, instance: 'lock' });
    await place(cluster, 'a', path);
  }
  for (const path of [everywhere, refused, old]) for (const name of ['b', 'c']) {
    await cluster.write(name, 'reserve', { file: path, instance: `term:${term}` }, term);
    await place(cluster, name, path);
    cluster.running.get(name).take([{ stored: path }]);
  }
  await cluster.put('a', 'everywhere', { blob: { file: everywhere, term, crcs: Buffer.alloc(8) } });
  // Only one of the others has this one so far.
  await place(cluster, 'b', late);
  await cluster.put('a', 'late', { blob: { file: late, term } });
  await assert.rejects(cluster.put('a', 'late', { blob: { file: refused, term }, conditions: { ifNoneMatch: '*' } }));
  await assert.rejects(cluster.put('a', 'stale', { blob: { file: refused, term: term - 1 } }), { code: 'ServiceUnavailable' });
  await cluster.same();
  assert.deepEqual([cluster.list('b', 'missing'), cluster.list('c', 'missing')], [[], [late]]);
  assert.equal(await cluster.write('c', 'reserve', { file: late, instance: `term:${term}` }, term), 'missing');
  assert.equal(await cluster.write('b', 'reserve', { file: late, instance: `term:${term}` }, term), 'present');
  await cluster.write('c', 'arrived', { files: [late] });
  assert.deepEqual(cluster.list('c', 'missing'), []);
  await assert.rejects(cluster.write('b', 'reserve', { file: file(), instance: `term:${term - 1}` }, term - 1), { code: 'ServiceUnavailable' });
  await cluster.write('b', 'release', { file: refused }, term);
  assert.deepEqual([cluster.list('b', 'garbage'), cluster.list('b', 'pending')], [[refused], [old]]);

  // A node has an entry and does not know whether it counts. Its file must stay, although its transfer has ended.
  const undecided = file();
  await cluster.write('a', 'reserve', { file: undecided, instance: 'lock' });
  await cluster.write('c', 'reserve', { file: undecided, instance: `term:${term}` }, term);
  for (const name of ['a', 'c']) await place(cluster, name, undecided);
  cluster.lost = (from, to, message) => to === 'c' && !message.entries?.length;
  await cluster.put('a', 'undecided', { blob: { file: undecided, term } });
  await cluster.write('c', 'release', { file: undecided }, term);
  assert.deepEqual([cluster.list('c', 'garbage').includes(undecided), (await cluster.write('c', 'garbage', { limit: 10 })).includes(undecided)], [true, false]);
  cluster.lost = () => false;
  await cluster.same();
  assert.ok(!cluster.list('c', 'garbage').includes(undecided) && !cluster.list('c', 'missing').includes(undecided));

  // Replacing an object discards its file on every node.
  await cluster.put('a', 'everywhere');
  await eventually(() => { for (const name of names) assert.ok(cluster.list(name, 'garbage').includes(everywhere), name); });
  for (const name of names) assert.equal(cluster.orphanCrcs(name)[0], 0, name);
  assert.ok((await cluster.write('b', 'garbage', { limit: 10 })).includes(everywhere));
  // A file that is being deleted does not count as one that is there.
  assert.equal(await cluster.write('b', 'forget', { files: [everywhere] }), undefined);

  // What a leader sent and did not use goes when there is another one.
  assert.ok(await cluster.command('a', 'yield'));
  await eventually(async () => { assert.equal((await cluster.status('a')).role, 'follower'); });
  await cluster.leader();
  await eventually(() => { for (const name of ['b', 'c']) assert.deepEqual(cluster.list(name, 'pending'), [], name); });
  assert.ok(cluster.list('c', 'garbage').includes(old) && !cluster.list('c', 'garbage').includes(late));
});

test('a node of an earlier version left out the CRCs, and does not stop when they are removed', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  for (const key of ['x', 'y']) await cluster.put('a', key);
  await cluster.same();
  cluster.stop('c');
  const db = new DatabaseSync(join(cluster.directory('c'), 'metadata.sqlite'));
  db.exec('DELETE FROM crcs');
  db.close();
  await cluster.start('c');
  await cluster.leader();
  await cluster.write('a', 'deleteObjects', { inputs: [{ bucket: 'one', key: 'x', owner: 'me' }] });
  await cluster.put('a', 'y');
  await cluster.same();
  assert.equal(cluster.halted.size, 0);
  // Other conflicts still stop it.
  cluster.stop('c');
  const again = new DatabaseSync(join(cluster.directory('c'), 'metadata.sqlite'));
  again.exec("DELETE FROM objects WHERE key=CAST('y' AS BLOB)");
  again.close();
  await cluster.start('c');
  await cluster.leader();
  cluster.write('a', 'deleteObjects', { inputs: [{ bucket: 'one', key: 'y', owner: 'me' }] }).catch(() => {});
  await eventually(() => { assert.match(String(cluster.halted.get('c')), /does not fit/u); });
});

test('a node that leads stops looking for a file when it deletes the object', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  const { term } = await cluster.status('a');
  const path = file();
  await cluster.write('a', 'reserve', { file: path, instance: 'lock' });
  for (const name of ['a', 'b']) await place(cluster, name, path);
  await cluster.put('a', 'key', { blob: { file: path, term } });
  await cluster.same();
  assert.deepEqual(cluster.list('c', 'missing'), [path]);
  // It leads before it has fetched the file.
  cluster.stop('b');
  await eventually(async () => { await cluster.command('a', 'yield'); await tick(100); assert.equal((await cluster.status('c')).role, 'leader'); }, 20_000);
  await cluster.leader();
  await cluster.write('c', 'deleteObjects', { inputs: [{ bucket: 'one', key: 'key', owner: 'me' }] });
  await cluster.same();
  assert.deepEqual([cluster.list('a', 'missing'), cluster.list('c', 'missing')], [[], []]);
});

test('a node does not count on files that it has deleted, and forgets none that it still has to delete', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  await cluster.same();
  const { term } = await cluster.status('a');
  const [used, unused] = [file(), file()];
  await cluster.write('a', 'reserve', { file: used, instance: 'lock' });
  await place(cluster, 'a', used);
  // The leader has sent both to b, which hears nothing of what follows.
  for (const path of [used, unused]) {
    await cluster.write('b', 'reserve', { file: path, instance: `term:${term}` }, term);
    await place(cluster, 'b', path);
    cluster.running.get('b').take([{ stored: path }]);
  }
  cluster.lost = (from, to) => to === 'b';
  await cluster.put('a', 'before');
  const copy = cluster.snapshot('a');
  await cluster.put('a', 'big', { blob: { file: used, term } });
  await eventually(async () => { await cluster.command('a', 'yield'); await tick(100); assert.equal((await cluster.status('c')).role, 'leader'); }, 20_000);
  // Another one leads. Now b learns of the new term, gets the copy, and deletes what the old leader has sent.
  cluster.lost = (from, to, message) => to === 'b' && message.type !== 'ask';
  cluster.running.get('b').take([{ receive: { type: 'behind', term: term + 1, round: 1 }, node: 'c', life: 'any' }]);
  await cluster.command('b', 'install', { file: copy });
  assert.deepEqual((await cluster.write('b', 'garbage', { limit: 10 })).sort(), [used, unused].sort());
  await unlink(join(cluster.directory('b'), 'blobs', used));
  // The process ends before it deletes the other one, but after another copy.
  const later = cluster.snapshot('a');
  await cluster.command('b', 'install', { file: later });
  assert.deepEqual([cluster.list('b', 'garbage'), cluster.list('b', 'missing')], [[unused], [used]]);
  cluster.lost = () => false;
  await cluster.same();
  assert.deepEqual([cluster.list('b', 'missing'), existsSync(join(cluster.directory('b'), 'blobs', used))], [[used], false]);
});

test('a server with data can start a cluster again after a crash in the middle of that', async (t) => {
  const cluster = await nodes(t);
  let writer = await cluster.start('a');
  writer.execute([{ id: 1, operation: 'createBucket', args: { name: 'precious', owner: 'me' } }]);
  for (const step of ['settle', 'found']) {
    (step === 'found' ? writer.log : writer)[step] = () => { throw new Error('The process ends here'); };
    await assert.rejects(cluster.command('a', 'found', { cluster: 'one', members: {} }), /ends here/u);
    cluster.stop('a');
    writer = await cluster.start('a');
    const { data, cluster: found } = await cluster.status('a');
    assert.deepEqual([data, found], [true, undefined]);
  }
  cluster.stop('a');
  assert.equal(await cluster.form(), 'a');
  await eventually(async () => { for (const name of names) assert.equal(cluster.content(name)[0].length, 1, name); });
});

test('many deletions do not become one huge entry', async (t) => {
  const cluster = await nodes(t);
  await cluster.form();
  await cluster.write('a', 'createBucket', { name: 'one', owner: 'me' });
  const data = randomBytes(60_000);
  await Promise.all(Array.from({ length: 400 }, (_, index) => cluster.put('a', `key-${index}`, { size: data.length, blob: { inline: data } })));
  const { log } = cluster.running.get('a');
  const { bytes, last } = log;
  await Promise.all(Array.from({ length: 4 }, (_, part) => cluster.write('a', 'deleteObjects', { inputs: Array.from({ length: 100 }, (_, index) => ({ bucket: 'one', key: `key-${part * 100 + index}`, owner: 'me' })) })));
  assert.ok(log.last > last && (log.bytes - bytes < 200_000 || log.first > 2), `${log.bytes - bytes} bytes`);
  // What is really large comes in several entries.
  const big = { metadata: { userMetadata: { text: 'x'.repeat(1_000_000) } }, owner: 'me' };
  await Promise.all(Array.from({ length: 60 }, (_, index) => cluster.put('a', `big-${index}`, { attributes: big })));
  const sizes = log.entries(last, Infinity).map((entry) => entry.data?.byteLength ?? 0);
  assert.ok(sizes.every((size) => size <= 16 * 1024 ** 2) && sizes.reduce((sum, size) => sum + size, 0) > 50e6 || log.first > last, String(sizes));
  await cluster.same();
});
