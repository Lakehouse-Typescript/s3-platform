import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import * as sdk from '@aws-sdk/client-s3';
import { startCluster } from './support/cluster.mjs';
import { eventually, fails, tick } from './support/server.mjs';

const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');

async function content(cluster, node, Bucket, Key) {
  try {
    const { Body } = await cluster.run(node, 'GetObject', { Bucket, Key });
    return md5(await Body.transformToByteArray());
  } catch (error) { if (error.name === 'NoSuchKey') return undefined; throw error; }
}

/** Every node, looked at by itself, has the same objects, whole. */
async function assertSame(cluster) {
  await cluster.settled();
  for (const name of cluster.names) assert.equal(await cluster.kill(name, 'SIGTERM'), 0, cluster.output());
  const reports = await Promise.all(cluster.names.map((name) => cluster.verify(name)));
  for (const { code, text } of reports) {
    assert.equal(code, 0, text);
    assert.match(text, / 0 damaged, 0 orphan files\n$/u);
    assert.equal(text, reports[0].text);
  }
}

async function files(cluster, name) {
  const root = join(cluster.nodes.get(name).directory, 'blobs');
  return (await Promise.all((await readdir(root)).map(async (folder) => (await readdir(join(root, folder))).map((file) => `${folder}/${file}`)))).flat().sort();
}

test('all nodes answer, and all have the same data', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run } = cluster;
  await run('node2', 'CreateBucket', { Bucket: 'shared' });
  const big = randomBytes(12 * 1024 ** 2);
  await run('node1', 'PutObject', { Bucket: 'shared', Key: 'small', Body: 'hello', Metadata: { from: 'node1' } });
  await run('node3', 'PutObject', { Bucket: 'shared', Key: 'big', Body: big });
  // Whoever answers knows everything that was acknowledged anywhere.
  for (const name of cluster.names) {
    assert.equal(await content(cluster, name, 'shared', 'big'), md5(big));
    assert.equal((await run(name, 'HeadObject', { Bucket: 'shared', Key: 'small' })).Metadata.from, 'node1');
    await run(name, 'PutObject', { Bucket: 'shared', Key: `by-${name}`, Body: name });
    assert.equal((await run(cluster.names.at(-1), 'ListObjectsV2', { Bucket: 'shared' })).Contents.filter(({ Key }) => Key === `by-${name}`).length, 1);
  }
  const { UploadId } = await run('node1', 'CreateMultipartUpload', { Bucket: 'shared', Key: 'parts' });
  const Parts = [];
  for (let PartNumber = 1; PartNumber <= 3; PartNumber++) {
    const { ETag } = await run(cluster.names[PartNumber - 1], 'UploadPart', { Bucket: 'shared', Key: 'parts', UploadId, PartNumber, Body: big.subarray(0, 6 * 1024 ** 2) });
    Parts.push({ PartNumber, ETag });
  }
  await run('node2', 'CompleteMultipartUpload', { Bucket: 'shared', Key: 'parts', UploadId, MultipartUpload: { Parts } });
  await run('node2', 'CopyObject', { Bucket: 'shared', Key: 'copy', CopySource: 'shared/big' });
  assert.equal(await content(cluster, 'node3', 'shared', 'copy'), md5(big));
  await assert.rejects(run('node3', 'PutObject', { Bucket: 'shared', Key: 'big', Body: big, IfNoneMatch: '*' }), fails(412, 'PreconditionFailed'));
  await assert.rejects(run('node2', 'GetObject', { Bucket: 'shared', Key: 'nothing' }), fails(404, 'NoSuchKey'));
  await run('node1', 'DeleteObject', { Bucket: 'shared', Key: 'big' });
  await cluster.settled();
  // Three parts and the copy. The file of the deleted object, and the one that was refused, go everywhere.
  await eventually(async () => { for (const name of cluster.names) assert.equal((await files(cluster, name)).length, 4, name); });
  assert.deepEqual(await files(cluster, 'node1'), await files(cluster, 'node2'));
  await assertSame(cluster);
});

test('a cluster goes on without any one of its nodes, and that catches up', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'lasting' });
  // Nobody can tell what became of a request that was on its way to a node when that was killed. Clients send it again.
  const insist = (name, command) => cluster.client(name, { maxAttempts: 3 }).send(command);
  const expected = new Map();
  for (let round = 0; round < 4; round++) {
    const leader = await cluster.leader();
    const gone = round % 2 ? cluster.names.find((name) => name !== leader) : leader;
    const rest = cluster.names.filter((name) => name !== gone);
    await cluster.kill(gone);
    for (let index = 0; index < 6; index++) {
      const [Key, Body] = [`round${round}-${index}`, randomBytes(index % 2 ? 100 : 700_000)];
      await insist(rest[index % 2], new sdk.PutObjectCommand({ Bucket: 'lasting', Key, Body }));
      expected.set(Key, md5(Body));
    }
    if (round > 0) { await insist(rest[0], new sdk.DeleteObjectCommand({ Bucket: 'lasting', Key: `round${round - 1}-0` })); expected.delete(`round${round - 1}-0`); }
    // The second one comes back with an empty disk.
    if (round === 1 || round === 2) await cluster.wipe(gone);
    cluster.start(gone);
    await cluster.settled();
    for (const [key, hash] of expected) assert.equal(await content(cluster, gone, 'lasting', key), hash, key);
  }
  await assertSame(cluster);
});

for (const [size, usual] of [[3, 8], [5, 5], [7, 4]]) test(`nothing that was acknowledged is lost when ${(size - 1) / 2} of ${size} nodes are killed, frozen, cut off and emptied`, async (t) => {
  const cluster = await startCluster({ size });
  t.after(() => cluster.stop());
  await cluster.run('node1', 'CreateBucket', { Bucket: 'chaos' });
  const rounds = Number(process.env.S3_TEST_CLUSTER_ROUNDS ?? usual);
  /** For each key what its last acknowledged content is, and what else may have become of it since. */
  const state = new Map();
  let [acknowledged, refused, stopping] = [0, 0, false];
  // Writers that went on after a failure would keep the tests from their end.
  t.after(() => { stopping = true; });
  const problems = [];
  const writer = async (id) => {
    for (let count = 0; !stopping; count++) {
      const Key = `${id}-${count % 25}`;
      const entry = state.get(Key) ?? { sure: undefined, maybe: [] };
      state.set(Key, entry);
      const name = cluster.names[Math.floor(Math.random() * cluster.names.length)];
      const kind = Math.random();
      const Body = kind < 0.15 ? undefined : randomBytes(kind < 0.7 ? 1000 : Math.floor(Math.random() * 3e6));
      const value = Body && md5(Body);
      try {
        // A client can only hope that a server which does not answer comes back.
        const abortSignal = AbortSignal.timeout(20_000);
        await cluster.client(name).send(new (await import('@aws-sdk/client-s3'))[Body ? 'PutObjectCommand' : 'DeleteObjectCommand']({ Bucket: 'chaos', Key, ...(Body ? { Body } : {}) }), { abortSignal });
        Object.assign(entry, { sure: value, maybe: [] });
        acknowledged++;
        const reader = cluster.names[Math.floor(Math.random() * cluster.names.length)];
        const found = await content(cluster, reader, 'chaos', Key).catch(() => 'failed');
        if (found !== 'failed' && found !== value) problems.push(`${Key} was ${found} instead of ${value} on ${reader}`);
      } catch { entry.maybe.push(value); refused++; await tick(50); }
    }
  };
  const fail = async (victim, kind) => {
    if (kind === 'kill' || kind === 'empty') {
      await cluster.kill(victim);
      if (kind === 'empty') await cluster.wipe(victim);
      await tick(Math.random() * 6000);
      cluster.start(victim);
    } else if (kind === 'cut') {
      cluster.cut(victim);
      await tick(2000 + Math.random() * 6000);
      cluster.cut(victim, false);
    } else {
      cluster.signal(victim, 'SIGSTOP');
      await tick(2000 + Math.random() * 6000);
      cluster.signal(victim, 'SIGCONT');
    }
  };
  const writers = Array.from({ length: 6 }, (_, id) => writer(id));
  for (let round = 0; round < rounds; round++) {
    await tick(500 + Math.random() * 1500);
    const leader = await cluster.leader();
    const others = cluster.names.filter((name) => name !== leader).sort(() => Math.random() - 0.5);
    const victims = (Math.random() < 0.6 ? [leader, ...others] : others).slice(0, (size - 1) / 2);
    // Several failures at once are of different kinds.
    await Promise.all(victims.map((victim, index) => fail(victim, ['kill', 'cut', 'freeze', 'empty'][(round + index) % 4])));
    // The next failure may come as soon as a majority of the others has everything.
    await cluster.settled(cluster.names, { writing: true });
  }
  stopping = true;
  await Promise.all(writers);
  await cluster.settled();
  assert.deepEqual(problems, []);
  for (const [key, { sure, maybe }] of state) assert.ok([sure, ...maybe].includes(await content(cluster, 'node1', 'chaos', key)), `${key}\n${cluster.output()}`);
  t.diagnostic(`${acknowledged} changes acknowledged, ${refused} not`);
  assert.ok(acknowledged > rounds * 10);
  await assertSame(cluster);
});
