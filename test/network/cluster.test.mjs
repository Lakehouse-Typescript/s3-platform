// Clusters whose nodes have network stacks of their own, with lost packets, pulled cables and failures in one direction only.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import * as sdk from '@aws-sdk/client-s3';
import { credentials } from '../support/cluster.mjs';
import { eventually, tick } from '../support/server.mjs';
import { Network, obstacle } from './network.mjs';

const bin = new URL('../../dist/bin.js', import.meta.url).pathname;
const rounds = Number(process.env.S3_TEST_NETWORK_ROUNDS ?? 14);
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
const any = (values) => values[Math.floor(Math.random() * values.length)];
const shuffled = (values) => values.map((value) => [Math.random(), value]).sort(([a], [b]) => a - b).map(([, value]) => value);
const Bucket = 'network';

class Machines {
  processes = new Map();
  clients = new Map();
  output = '';

  constructor(network, directory) {
    Object.assign(this, { network, directory, names: network.names });
    for (const name of this.names) this.clients.set(name, new sdk.S3Client({ endpoint: `http://${network.address(name)}:9000`, region: 'us-east-1', forcePathStyle: true, maxAttempts: 1, credentials }));
  }

  start(name) {
    const [command, ...args] = this.network.command(name);
    const options = ['--data-dir', join(this.directory, name), '--host', '0.0.0.0', '--port', '9000', '--admin-port', '9001', '--cluster-file', join(this.directory, 'cluster.json'), '--cluster-node', name];
    const child = spawn(command, [...args, process.execPath, bin, 'serve', ...options], {
      env: { ...process.env, S3_ACCESS_KEY_ID: credentials.accessKeyId, S3_SECRET_ACCESS_KEY: credentials.secretAccessKey }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (data) => { this.output += `${name}: ${data}`; });
    this.processes.set(name, { child, exited: once(child, 'exit') });
  }

  async kill(name) {
    const { child, exited } = this.processes.get(name);
    child.kill('SIGKILL');
    await exited;
  }

  /** Requests that got no answer at all. Every failure is over long before that. */
  forgotten = [];

  async run(name, command, input = {}) {
    const abortSignal = AbortSignal.timeout(60_000);
    try { return await this.clients.get(name).send(new sdk[command + 'Command']({ Bucket, ...input }), { abortSignal }); }
    catch (error) {
      if (abortSignal.aborted) this.forgotten.push(`${command} ${input.Key} through ${name}`);
      throw error;
    }
  }

  async content(name, Key) {
    try { return md5(await (await this.run(name, 'GetObject', { Key })).Body.transformToByteArray()); }
    catch (error) { if (error.name === 'NoSuchKey') return; throw error; }
  }

  async metrics(name) {
    const response = await fetch(`http://${this.network.address(name)}:9001/metrics`, { signal: AbortSignal.timeout(2000) });
    return new Map((await response.text()).split('\n').filter((line) => line && !line.startsWith('#')).map((line) => { const at = line.lastIndexOf(' '); return [line.slice(0, at), Number(line.slice(at + 1))]; }));
  }

  leader() {
    return eventually(async () => {
      const found = [];
      await Promise.allSettled(this.names.map(async (name) => {
        const metrics = await this.metrics(name);
        if (metrics.get('s3_cluster_leader')) found.push([metrics.get('s3_cluster_term'), name]);
      }));
      assert.ok(found.length, 'nobody leads');
      return found.sort(([a], [b]) => b - a)[0][1];
    }, 60_000);
  }

  /** Waits until all nodes have everything. While others write, there is always something on its way. */
  settled({ writing = false } = {}) {
    return eventually(async () => {
      const leader = await this.leader();
      const known = await this.metrics(leader);
      for (const name of this.names) {
        const own = await this.metrics(name);
        const behind = Math.max(own.get('s3_cluster_unapplied_entries'), known.get(`s3_cluster_follower_behind_entries{node="${name}"}`) ?? 0);
        assert.ok(!own.get('s3_cluster_missing_files') && behind <= (writing ? 20 : 0), `${name} is behind`);
      }
    }, 180_000);
  }

  async verify(name) {
    const child = spawn(process.execPath, [bin, 'verify', '--data-dir', join(this.directory, name)]);
    let output = '';
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (data) => { output += data; });
    const [code] = await once(child, 'close');
    return { code, output };
  }
}

/** What can happen to a machine. All of it ends by itself. */
const failures = {
  async killed(machines, name) { await machines.kill(name); await tick(Math.random() * 6000); machines.start(name); },
  async emptied(machines, name) { await machines.kill(name); await rm(join(machines.directory, name), { recursive: true, force: true }); machines.start(name); },
  async unplugged({ network }, name) { network.plug(name, false); await tick(2000 + Math.random() * 9000); network.plug(name, true); },
  async 'deaf to requests'({ network }, name) { network.deafen(name, 'requests'); await tick(2000 + Math.random() * 8000); network.deafen(name); },
  async 'deaf to answers'({ network }, name) { network.deafen(name, 'answers'); await tick(2000 + Math.random() * 8000); network.deafen(name); },
  async slow({ network }, name) { network.limit(name, 20); await tick(3000 + Math.random() * 6000); network.limit(name); },
  async frozen({ processes }, name) {
    const { child } = processes.get(name);
    child.kill('SIGSTOP');
    await tick(2000 + Math.random() * 7000);
    child.kill('SIGCONT');
  },
};

/** Clients that change objects through any node, and know what they may find afterwards. */
class Clients {
  /** For each key what its last acknowledged content is, and what else may have become of it since. */
  known = new Map();
  problems = [];
  acknowledged = 0;
  races = 0;
  stopping = false;

  constructor(machines) {
    this.machines = machines;
    this.work = [...Array.from({ length: 6 }, (_, id) => this.change(id)), this.upload(), this.race()];
  }

  async stop() { this.stopping = true; await Promise.all(this.work); }

  entry(key) {
    if (!this.known.has(key)) this.known.set(key, { sure: undefined, maybe: [] });
    return this.known.get(key);
  }

  async confirm(key, value) {
    Object.assign(this.entry(key), { sure: value, maybe: [] });
    this.acknowledged++;
    const reader = any(this.machines.names);
    const found = await this.machines.content(reader, key).catch(() => 'failed');
    if (found !== 'failed' && found !== value) this.problems.push(`${reader} has ${found} as ${key} instead of ${value}`);
  }

  async change(id) {
    for (let count = 0; !this.stopping; count++) {
      const [Key, kind] = [`${id}-${count % 20}`, Math.random()];
      const Body = kind < 0.12 ? undefined : randomBytes(kind < 0.75 ? 1500 : Math.floor(Math.random() * 6e6));
      const value = Body && md5(Body);
      try {
        await this.machines.run(any(this.machines.names), Body ? 'PutObject' : 'DeleteObject', { Key, ...(Body ? { Body } : {}) });
        await this.confirm(Key, value);
      } catch { this.entry(Key).maybe.push(value); await tick(50); }
    }
  }

  /** The parts of an object go through different nodes. */
  async upload() {
    const insist = async (command, input) => {
      for (;;) {
        try { return await this.machines.run(any(this.machines.names), command, input); }
        catch (error) { if (this.stopping) throw error; await tick(200); }
      }
    };
    for (let count = 0; !this.stopping; count++) {
      const Key = `parts-${count % 6}`;
      let value;
      try {
        const { UploadId } = await insist('CreateMultipartUpload', { Key });
        const bodies = [5 * 1024 ** 2, 5 * 1024 ** 2, 1000].map((size) => randomBytes(size));
        const Parts = await Promise.all(bodies.map(async (Body, index) => ({ PartNumber: index + 1, ETag: (await insist('UploadPart', { Key, UploadId, PartNumber: index + 1, Body })).ETag })));
        value = md5(Buffer.concat(bodies));
        await this.machines.run(any(this.machines.names), 'CompleteMultipartUpload', { Key, UploadId, MultipartUpload: { Parts } });
        await this.confirm(Key, value);
      } catch { if (value) this.entry(Key).maybe.push(value); }
    }
  }

  /** Several clients want the same new key. At most one of them may get it. */
  async race() {
    while (!this.stopping) {
      const Key = `race-${this.races++}`;
      const results = await Promise.allSettled(this.machines.names.map((name) => this.machines.run(name, 'PutObject', { Key, Body: name, IfNoneMatch: '*' })));
      const won = results.filter(({ status }) => status === 'fulfilled').length;
      if (won > 1) this.problems.push(`${won} clients got ${Key}`);
      await tick(20);
    }
  }

  async check() {
    for (const [key, { sure, maybe }] of this.known) {
      const found = await Promise.all(this.machines.names.map((name) => this.machines.content(name, key)));
      if (new Set(found).size > 1 || ![sure, ...maybe].includes(found[0])) this.problems.push(`${key} is ${found} instead of ${sure} or one of ${maybe}`);
    }
    assert.deepEqual([...this.problems, ...this.machines.forgotten], []);
  }
}

const reason = obstacle();
for (const [size, lossPercent] of [[3, 1], [5, 1], [7, 2]]) test(`${size} machines keep what they acknowledged while ${(size - 1) / 2} of them fail and ${lossPercent}% of all packets get lost`, { skip: reason }, async (t) => {
  const names = Array.from({ length: size }, (_, index) => `node${index + 1}`);
  const network = new Network(names, { lossPercent, megabits: 1000 });
  const machines = new Machines(network, await mkdtemp(join(tmpdir(), 's3-platform-network-')));
  t.after(async () => {
    await Promise.all([...machines.processes.keys()].map((name) => machines.kill(name)));
    network.close();
    await rm(machines.directory, { recursive: true, force: true });
  });
  await writeFile(join(machines.directory, 'cluster.json'), JSON.stringify({ secret: 'a secret that only the nodes of the cluster know', nodes: Object.fromEntries(names.map((name) => [name, `${network.address(name)}:9100`])) }), { mode: 0o600 });
  for (const name of names) machines.start(name);
  await machines.settled();
  await machines.run('node1', 'CreateBucket');

  const clients = new Clients(machines);
  const kinds = Object.keys(failures);
  for (let round = 0; round < rounds; round++) {
    await tick(500 + Math.random() * 1500);
    const leader = await machines.leader();
    const others = shuffled(names.filter((name) => name !== leader));
    const victims = (Math.random() < 0.6 ? [leader, ...others] : others).slice(0, (size - 1) / 2);
    await Promise.all(victims.map((name, index) => failures[kinds[(round + index) % kinds.length]](machines, name)));
    // The next failure may come as soon as a majority of the others has everything.
    await machines.settled({ writing: true });
  }
  await clients.stop();
  await machines.settled();
  await clients.check();
  t.diagnostic(`${clients.acknowledged} changes acknowledged, ${clients.races} races`);
  assert.ok(clients.acknowledged > rounds * 10);
  // All of it was expected.
  assert.doesNotMatch(machines.output, /Warning|failed|file closed|does not work together/u);
  await Promise.all(names.map((name) => machines.kill(name)));
  const reports = await Promise.all(names.map((name) => machines.verify(name)));
  for (const { code, output } of reports) assert.ok(code === 0 && output === reports[0].output, output);
});
