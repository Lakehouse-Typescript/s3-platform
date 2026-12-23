// Cuts the power of one node of a cluster, or of all of them at once.
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildLibrary, restorePower, watch } from './disk.mjs';
import { startCluster } from '../support/cluster.mjs';
import { tick } from '../support/server.mjs';

const rounds = Number(process.env.POWER_ROUNDS ?? 12);
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');

for (const [title, keep] of [['nothing', () => false], ['some', () => randomInt(2) === 1]]) {
  test(`a cluster keeps what it acknowledged when ${title} of what was not flushed survives a power failure`, async (t) => {
    const library = await buildLibrary();
    const cluster = await startCluster();
    t.after(() => cluster.stop());
    await cluster.run('node1', 'CreateBucket', { Bucket: 'durable' });
    for (const name of cluster.names) await cluster.kill(name, 'SIGTERM');
    let version = 0;
    const state = new Map();
    const power = async (names) => {
      for (const name of names) {
        const node = cluster.nodes.get(name);
        node.shadow = join(cluster.directory, `shadow-${name}-${++version}`);
        node.environment = await watch(library, node.directory, node.shadow);
        cluster.start(name);
      }
    };
    await power(cluster.names);
    await cluster.settled();
    let acknowledged = 0;
    for (let round = 1; round <= rounds; round++) {
      let stopping = false;
      const writers = Array.from({ length: 8 }, async (_, id) => {
        for (let count = 0; !stopping; count++) {
          const Key = `${id}-${count % 20}`;
          const entry = state.get(Key) ?? { sure: undefined, maybe: [] };
          state.set(Key, entry);
          const Body = Math.random() < 0.15 ? undefined : randomBytes(Math.random() < 0.6 ? 500 : randomInt(70_000, 1_500_000));
          const value = Body && md5(Body);
          try {
            await cluster.run(cluster.names[randomInt(3)], Body ? 'PutObject' : 'DeleteObject', { Bucket: 'durable', Key, ...(Body ? { Body } : {}) });
            Object.assign(entry, { sure: value, maybe: [] });
            acknowledged++;
          } catch { entry.maybe.push(value); await tick(20); }
        }
      });
      await tick(randomInt(100, 1500));
      const gone = round % 3 === 0 ? [cluster.names[randomInt(3)]] : cluster.names;
      await Promise.all(gone.map((name) => cluster.kill(name)));
      if (gone.length === 3) { stopping = true; await Promise.all(writers); }
      for (const name of gone) {
        const node = cluster.nodes.get(name);
        const target = join(cluster.directory, `${name}-${++version}`);
        await restorePower({ directory: node.directory, shadow: node.shadow, target, keep });
        for (const path of [node.directory, node.shadow]) await rm(path, { recursive: true, force: true });
        node.directory = target;
      }
      await power(gone);
      await cluster.settled();
      stopping = true;
      await Promise.all(writers);
      for (const [Key, entry] of state) {
        const found = await cluster.run(cluster.names[randomInt(3)], 'GetObject', { Bucket: 'durable', Key })
          .then(async ({ Body }) => md5(await Body.transformToByteArray()), (error) => { if (error.name !== 'NoSuchKey') throw error; });
        assert.ok([entry.sure, ...entry.maybe].includes(found), `${Key} in round ${round}\n${cluster.output()}`);
        Object.assign(entry, { sure: found, maybe: [] });
      }
    }
    t.diagnostic(`${acknowledged} changes acknowledged`);
    await cluster.settled();
    for (const name of cluster.names) await cluster.kill(name, 'SIGTERM');
    const reports = await Promise.all(cluster.names.map((name) => cluster.verify(name)));
    for (const { code, text } of reports) assert.ok(code === 0 && text === reports[0].text && text.endsWith(' 0 damaged, 0 orphan files\n'), JSON.stringify(reports));
  });
}
