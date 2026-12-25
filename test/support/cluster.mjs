// Runs a cluster of real server processes, whose connections to each other can be cut.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as sdk from '@aws-sdk/client-s3';
import { eventually, freePort } from './server.mjs';

const bin = new URL('../../dist/bin.js', import.meta.url).pathname;
export const credentials = { accessKeyId: 'CLUSTERKEY', secretAccessKey: 'cluster-secret-key-1234567890' };

/** Passes on connections from one node to another, until it is told not to. */
class Wire {
  cut = false;
  bytesPerSecond = undefined;
  sockets = new Set();
  dead = new Set();

  async open(port) {
    this.server = createServer((socket) => {
      if (this.cut) { socket.destroy(); return; }
      const other = connect(port, '127.0.0.1');
      for (const [from, to] of [[socket, other], [other, socket]]) {
        this.sockets.add(from);
        // Packets just get lost when a network fails: nobody hears that the connection has ended.
        from.on('data', (data) => {
          if (this.cut || this.dead.has(from)) return;
          const full = !to.write(data);
          if (this.bytesPerSecond) { from.pause(); setTimeout(() => from.resume(), data.length / this.bytesPerSecond * 1000); }
          else if (full) { from.pause(); to.once('drain', () => from.resume()); }
        });
        from.on('error', () => {}).on('close', () => { this.sockets.delete(from); if (!this.cut) to.destroy(); });
      }
    }).listen(0, '127.0.0.1');
    await once(this.server, 'listening');
    return this.server.address().port;
  }

  close() { this.server.close(); for (const socket of this.sockets) socket.destroy(); }
}

export async function startCluster({ size = 3, options = {}, args = [], environment = {}, start = true } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-cluster-'));
  const names = Array.from({ length: size }, (_, index) => `node${index + 1}`);
  const nodes = new Map();
  const wires = new Map();
  for (const name of names) nodes.set(name, { name, port: await freePort(), admin: await freePort(), peer: await freePort(), directory: join(directory, name), output: '', file: join(directory, `${name}.json`) });
  for (const from of names) {
    const addresses = {};
    for (const to of names) {
      if (from === to) { addresses[to] = `127.0.0.1:${nodes.get(to).peer}`; continue; }
      const wire = new Wire();
      wires.set(`${from} ${to}`, wire);
      addresses[to] = `127.0.0.1:${await wire.open(nodes.get(to).peer)}`;
    }
    await writeFile(nodes.get(from).file, JSON.stringify({ secret: 'a secret that only the nodes of the cluster know', nodes: addresses, ...options }), { mode: 0o600 });
  }
  const clients = new Map();

  const cluster = {
    names, nodes, directory,
    start(name) {
      const node = nodes.get(name);
      const child = spawn(process.execPath, [bin, 'serve', '--data-dir', node.directory, '--port', node.port, '--admin-port', node.admin, '--cluster-file', node.file, '--cluster-node', name, ...args], {
        env: { ...process.env, S3_ACCESS_KEY_ID: credentials.accessKeyId, S3_SECRET_ACCESS_KEY: credentials.secretAccessKey, ...environment, ...node.environment }, stdio: ['ignore', 'pipe', 'pipe'],
      });
      const add = (text) => { node.output += text; if (process.env.S3_TEST_CLUSTER_OUTPUT) process.stderr.write(`${name}: ${text}`); };
      child.stdout.on('data', add);
      child.stderr.on('data', add);
      node.child = child;
      node.exited = once(child, 'exit');
    },
    async kill(name, signal = 'SIGKILL') {
      const node = nodes.get(name);
      node.child.kill(signal);
      const [code] = await node.exited;
      node.child = undefined;
      return code;
    },
    signal(name, signal) { nodes.get(name).child.kill(signal); },
    async wipe(name) { await rm(nodes.get(name).directory, { recursive: true, force: true }); },
    /** Cuts a node off from the others, in both directions, or connects it again. */
    cut(name, value = true) {
      for (const [pair, wire] of wires) {
        if (!pair.split(' ').includes(name)) continue;
        wire.cut = value;
        // What was lost in the meantime cannot arrive any more, so these connections are of no use.
        if (!value) for (const socket of wire.sockets) socket.destroy();
      }
    },
    /** Lets the present connections between a node and the others go silent, as some firewalls do. New ones work. */
    silence(name) { for (const [pair, wire] of wires) if (pair.split(' ').includes(name)) for (const socket of wire.sockets) wire.dead.add(socket); },
    /** Limits each connection between a node and the others. */
    slow(name, bytesPerSecond) { for (const [pair, wire] of wires) if (pair.split(' ').includes(name)) wire.bytesPerSecond = bytesPerSecond; },
    /** The metrics of a node, by name with labels. */
    async metrics(name) {
      const response = await fetch(`http://127.0.0.1:${nodes.get(name).admin}/metrics`, { signal: AbortSignal.timeout(2000) });
      const text = await response.text();
      return Object.fromEntries(text.split('\n').filter((line) => line && !line.startsWith('#')).map((line) => { const at = line.lastIndexOf(' '); return [line.slice(0, at), Number(line.slice(at + 1))]; }));
    },
    /** Waits until somebody among the running nodes leads. */
    leader: (among = names) => eventually(async () => {
      const found = [];
      for (const name of among) {
        if (!nodes.get(name).child) continue;
        const metrics = await cluster.metrics(name).catch(() => ({}));
        if (metrics.s3_cluster_leader === 1) found.push([metrics.s3_cluster_term, name]);
      }
      if (!found.length) throw new Error('Nobody leads:\n' + cluster.output());
      return found.sort((a, b) => b[0] - a[0])[0][1];
    }, 30_000),
    /** Waits until all running nodes have everything. While others write, there is always something on its way. */
    settled: (among = names, { writing = false } = {}) => eventually(async () => {
      const leader = await cluster.leader(among);
      const metrics = await cluster.metrics(leader);
      for (const name of among) {
        const own = await cluster.metrics(name).catch((error) => { throw new Error(`${name} does not answer: ${error.message}\n${cluster.output()}`); });
        const behind = name === leader ? 0 : metrics[`s3_cluster_follower_behind_entries{node="${name}"}`] ?? 0;
        if (own.s3_cluster_missing_files || Math.max(behind, own.s3_cluster_unapplied_entries) > (writing ? 20 : 0)) throw new Error(`${name} is behind: ${JSON.stringify([own.s3_cluster_missing_files, behind])}\n${cluster.output()}`);
      }
    }, 60_000),
    output: () => [...nodes.values()].map(({ name, output }) => `--- ${name}\n${output}`).join('\n'),
    client(name, settings = {}) {
      const key = name + JSON.stringify(settings);
      if (!clients.has(key)) clients.set(key, new sdk.S3Client({ endpoint: `http://127.0.0.1:${nodes.get(name).port}`, region: 'us-east-1', forcePathStyle: true, maxAttempts: 1, credentials, ...settings }));
      return clients.get(key);
    },
    run: (name, command, input = {}) => cluster.client(name).send(new sdk[command + 'Command'](input)),
    /** Runs the command that checks the directory of a node that is not running. */
    async verify(name) {
      const child = spawn(process.execPath, [bin, 'verify', '--data-dir', nodes.get(name).directory]);
      let text = '';
      child.stdout.on('data', (data) => { text += data; });
      child.stderr.on('data', (data) => { text += data; });
      const [code] = await once(child, 'close');
      // Node.js 22 calls its SQLite module experimental.
      return { code, text: text.replace(/^\(node:\d+\) ExperimentalWarning: SQLite .*\n\(Use .*\n/gmu, '') };
    },
    async stop() {
      for (const client of clients.values()) client.destroy();
      await Promise.all([...nodes.values()].map(async ({ child, exited }) => { if (child) { child.kill('SIGKILL'); await exited; } }));
      for (const wire of wires.values()) wire.close();
      await rm(directory, { recursive: true, force: true });
    },
  };
  if (start) {
    for (const name of names) cluster.start(name);
    // Otherwise they would run for ever, and the test as well.
    try { await cluster.settled(); } catch (error) { await cluster.stop(); throw error; }
  }
  return cluster;
}
