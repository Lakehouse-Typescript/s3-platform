import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createReadStream, createWriteStream } from 'node:fs';
import { open, readdir, rename, rm, stat, writeFile, type FileHandle } from 'node:fs/promises';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { Worker } from 'node:worker_threads';
import { FileCopyThread } from './file-copy-threads.js';
import { heldHeader, RemoteSource } from './file-copies.js';
import { termInstance, type ClusterArgs, type ClusterCommand, type ClusterNotice, type ClusterOperation, type ClusterResult, type ClusterStatus, type NodeState } from './protocol.js';
import type { Role } from './raft.js';
import { Transport, type ClusterConfiguration } from './transport.js';
import type { S3RequestHandler } from '../http/server.js';
import { S3Error } from '../protocol/errors.js';
import { blockBytes, isMissing, repairOf, type BlobFiles, type BlobSource, type CrcWindows, type FileCopies, type FileCopy } from '../storage/blob-files.js';
import { blockCrcs } from '../storage/block-check.js';
import type { ThreadClient } from '../storage/thread-client.js';

const fileName = /^[0-9a-z]{1,32}\/[0-9a-f]{32}$/u;
const holdMs = 3_600_000;
/** Repairs read a file in pieces of this size, a multiple of the size of a block. */
const repairBytes = 512 * 1024;
/** For how long a node that could not keep up leaves reads to the leader. */
const lagMs = 1000;
/** The leader ends an upload whose client is silent for five minutes. */
const uploadIdleMs = 360_000;
const fetchIdleMs = 30_000;
/** Files that could not be fetched are tried again after this. One whose copies are all damaged waits twice as long each time, up to the second number. */
const [fetchPauseMs, longestFetchPauseMs] = [2000, 60_000];

/** Every copy of a file that this node fetched was damaged. Asking again at once would not help. */
class DamagedCopiesError extends Error {}
const parallelFetches = 4;

export interface Leadership { readonly role: Role; readonly leader?: string; readonly term: number }

export interface ClusterNodeOptions {
  readonly configuration: ClusterConfiguration;
  readonly directory: string;
  readonly writer: ThreadClient;
  readonly files: () => BlobFiles;
  /** Files that this node still has to fetch. */
  readonly missing: { list(after: string, limit: number): readonly string[]; has(file: string): boolean };
  /** Resolves once no file is being deleted that was garbage before. */
  readonly settled: () => Promise<unknown>;
  /** Called when there may be files to delete. */
  readonly onGarbage: () => void;
  /** Sends all versions of a bucket to its replication destinations again. */
  readonly resync: (bucket: string) => Promise<readonly string[]>;
  /** Compares a file that has been fetched with its CRCs, and replaces it with a good copy if it does not match. */
  readonly verify?: (file: string) => Promise<void>;
  readonly onError: (error: unknown) => void;
}

/** Asks the node that leads to send all versions of a bucket to its replication destinations again. */
export async function resyncCluster(configuration: Omit<ClusterConfiguration, 'name'>, bucket: string): Promise<readonly string[]> {
  const nobody = () => { throw new Error('This is not a node'); };
  const transport = new Transport({ ...configuration, name: '' }, { request: nobody, forwarded: nobody, message: nobody, alive: nobody, refused: nobody, state: () => ({ life: '' }) });
  try {
    for (const node of Object.keys(configuration.nodes)) {
      let text = '';
      try {
        const response = await transport.ask(node, `/resync/${encodeURIComponent(bucket)}`, { method: 'POST' });
        for await (const chunk of response) text += String(chunk);
        if (response.statusCode !== 200) continue;
      } catch { continue; }
      const { targets, error } = JSON.parse(text) as { targets: readonly string[]; error?: string };
      if (error !== undefined) throw new Error(error);
      return targets;
    }
    throw new Error('No node of the cluster leads right now');
  } finally { await transport.close(); }
}

/** Runs something over and over, once for all who ask while the last run is still going. What it returns is never older than the question. */
class Rounds<T> {
  private waiting: Promise<T> | undefined;
  private running: Promise<unknown> = Promise.resolve();

  constructor(private readonly run: () => Promise<T>) {}

  next(): Promise<T> {
    if (this.waiting) return this.waiting;
    const next = this.waiting = this.running.then(() => {
      this.waiting = undefined;
      return this.run();
    });
    this.running = next.catch(() => {});
    return next;
  }
}

async function readText(body: IncomingMessage, milliseconds = 3000): Promise<string> {
  const timer = setTimeout(() => { body.destroy(new Error('The other node has stopped sending')); }, milliseconds);
  let text = '';
  try { for await (const chunk of body.setEncoding('utf8')) text += String(chunk); } finally { clearTimeout(timer); }
  return text;
}

/** A stream would leave a listener on the handle, which can be in use for many pieces. */
async function* piecesOf(handle: FileHandle, start: number, end: number): AsyncGenerator<Uint8Array> {
  for (let position = start; position < end;) {
    const piece = Buffer.allocUnsafe(Math.min(end - position, 512 * 1024));
    const { bytesRead } = await handle.read(piece, 0, piece.length, position);
    if (!bytesRead) throw new Error('The file is shorter than it was');
    position += bytesRead;
    yield piece.subarray(0, bytesRead);
  }
}

/** Passes on what arrives, unless nothing does for too long. */
async function* withoutPauses(body: IncomingMessage, milliseconds: number): AsyncGenerator<Uint8Array> {
  const chunks = (body as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
  for (;;) {
    const timer = setTimeout(() => { body.destroy(new Error('The other node has stopped sending')); }, milliseconds);
    let chunk;
    try { chunk = await chunks.next(); } finally { clearTimeout(timer); }
    if (chunk.done) return;
    yield chunk.value;
  }
}

/** One of the machines of a cluster: finds the others, knows who leads, and exchanges files with them. */
export class ClusterNode implements FileCopies {
  private readonly transport: Transport;
  private readonly copies: FileCopyThread;
  private readonly peers: readonly string[];
  private state: NodeState | undefined;
  private leadership: Leadership = { role: 'follower', term: 0 };
  private readonly listeners = new Set<(leadership: Leadership) => void>();
  private forwarded: Pick<S3RequestHandler, 'checkContinue'> & ((request: IncomingMessage, response: ServerResponse) => void) | undefined;
  /** Files that are arriving right now. */
  private readonly arriving = new Map<string, { readonly term: number; readonly abort: AbortController; readonly done: Promise<unknown> }>();
  /** Files that other nodes are reading. */
  private readonly held = new Map<string, FileHandle>();
  private readonly closing = new AbortController();
  private readonly holds = new Set<NodeJS.Timeout>();
  private installing = false;
  private fetching: Promise<void> | undefined;
  private fetchWanted = false;
  /** Files whose copies were damaged: how often in a row, and when they are tried again. */
  private readonly failedFetches = new Map<string, { count: number; at: number }>();
  private readonly confirmation = new Rounds(() => this.command('confirm', undefined));
  private readonly approach = new Rounds(() => this.askLeader());
  private laggingUntil = -Infinity;
  private formation: Promise<void> | undefined;
  private lastComplaint = '';

  constructor(private readonly options: ClusterNodeOptions) {
    const { configuration } = options;
    this.peers = Object.keys(configuration.nodes).filter((node) => node !== configuration.name);
    this.copies = new FileCopyThread(configuration);
    this.transport = new Transport(configuration, {
      request: (request, response, node) => {
        this.answer(request, response, node).catch((error: unknown) => {
          if (!isMissing(error) && !(error instanceof S3Error) && !request.destroyed) options.onError(error);
          if (response.headersSent) { response.destroy(); return; }
          response.writeHead(isMissing(error) ? 404 : 503, { connection: 'close' }).end();
        });
      },
      forwarded: (request, response, expectsContinue) => {
        if (!this.forwarded) { response.writeHead(503).end(); return; }
        if (expectsContinue) this.forwarded.checkContinue(request, response); else this.forwarded(request, response);
      },
      message: (node, life, receive) => { this.post({ receive, node, life }); },
      alive: (node) => { this.post({ alive: node }); }, refused: (node, otherVersion) => { void this.explainRefusal(node, otherVersion); }, state: () => this.state ?? { life: '' },
    });
  }

  get name(): string { return this.options.configuration.name; }
  get leads(): boolean { return this.leadership.role === 'leader'; }
  get leader(): string | undefined { return this.leadership.leader; }
  get term(): number { return this.leadership.term; }

  private post(message: ClusterCommand): void { this.options.writer.post(message); }
  private command<K extends ClusterOperation>(cluster: K, args: ClusterArgs<K>): Promise<ClusterResult<K>> {
    return this.options.writer.send({ cluster, args }) as Promise<ClusterResult<K>>;
  }

  status(): Promise<ClusterStatus> { return this.command('status', undefined); }

  /** Takes what the writer thread has to say. */
  notice(notice: ClusterNotice): void {
    switch (notice.notice) {
      case 'send': this.transport.send(notice.node, notice.message); break;
      case 'role': this.changeRole(notice); break;
      case 'behind': void this.copyDatabase(notice.leader); break;
      case 'files':
        this.options.onGarbage();
        this.fetchMissing();
    }
  }

  private changeRole({ role, leader, term }: Leadership): void {
    this.leadership = { role, term, ...(leader === undefined ? {} : { leader }) };
    for (const { abort, term: sent } of this.arriving.values()) if (sent < term) abort.abort();
    for (const listener of this.listeners) listener(this.leadership);
  }

  /** Calls back now and whenever another node leads. Returns how to end that. */
  watch(listener: (leadership: Leadership) => void): () => void {
    this.listeners.add(listener);
    listener(this.leadership);
    return () => { this.listeners.delete(listener); };
  }

  /** The name of the leader, as soon as there is one. */
  async waitForLeader(deadline: number): Promise<string | undefined> {
    if (this.leader !== undefined) return this.leader;
    return new Promise((resolve) => {
      const finish = (leader: string | undefined) => { clearTimeout(timer); stop(); resolve(leader); };
      const timer = setTimeout(() => { finish(undefined); }, Math.max(0, deadline - performance.now()));
      const listener = ({ leader }: Leadership) => { if (leader !== undefined) finish(leader); };
      this.listeners.add(listener);
      const stop = () => { this.listeners.delete(listener); };
    });
  }

  /** Resolves if this node certainly leads, and sees every change that was acknowledged before the call. */
  async confirm(): Promise<void> { await this.confirmation.next(); }

  /** Resolves if this node, which does not have to lead, sees every change that was acknowledged before the call. */
  async catchUp(): Promise<void> {
    if (this.leads) return this.confirm();
    if (performance.now() < this.laggingUntil) throw new Error('This node lags behind');
    try { await this.approach.next(); }
    catch (error) {
      this.laggingUntil = performance.now() + lagMs;
      throw error;
    }
  }

  private async askLeader(): Promise<void> {
    const { leader } = this;
    if (leader === undefined || leader === this.name) throw new Error('Nobody leads');
    const response = await this.transport.ask(leader, '/index', { timeoutMs: 1000 });
    const text = await readText(response);
    if (response.statusCode !== 200) throw new Error(`${leader} does not lead`);
    await this.command('reach', { index: Number(text) });
  }

  /** Hands records of requests to the node that leads, which writes the access logs. */
  async sendRecords(records: string): Promise<void> {
    const { leader } = this;
    if (leader === undefined) throw new Error('Nobody leads');
    const request = this.transport.request(leader, { method: 'POST', path: '/records' });
    const response = await new Promise<IncomingMessage>((resolve, reject) => { request.once('response', resolve).on('error', reject).setTimeout(10_000, () => { request.destroy(new Error('The other node does not answer')); }).end(records); });
    response.resume();
    if (response.statusCode !== 200) throw new Error(`${leader} does not take records`);
  }

  /** Lets another node lead, if one can. */
  async yield(): Promise<void> {
    const { term } = this;
    for (const deadline = performance.now() + 2000; this.leads && this.term === term && performance.now() < deadline; await sleep(20)) {
      if (!await this.command('yield', undefined)) continue;
      await sleep(200);
    }
    await this.waitForLeader(performance.now() + 1000);
  }

  /** Lets other nodes pass on requests of their clients. */
  serve(handler: NonNullable<ClusterNode['forwarded']>): void { this.forwarded = handler; }
  /** Takes the records of requests that other nodes have answered. Returns false if it cannot do that now. */
  recorder: ((records: string) => boolean) | undefined;
  request(...args: Parameters<Transport['request']>): ReturnType<Transport['request']> { return this.transport.request(...args); }

  // Finding the others

  async start(): Promise<void> {
    // Copies of the database that a crash has left.
    for (const name of await readdir(this.options.directory)) if (/^(?:(?:outgoing-.*|incoming)\.sqlite|repairing-.*)$/u.test(name)) await rm(join(this.options.directory, name), { force: true });
    this.state = await this.status();
    await this.transport.listen();
    if (this.state.cluster === undefined) this.formation = this.form().catch((error: unknown) => { if (!this.closing.signal.aborted) this.options.onError(error); });
    this.fetchMissing();
  }

  private complain(text: string): void {
    if (text !== this.lastComplaint) this.options.onError(new Error(text));
    this.lastComplaint = text;
  }

  private async explainRefusal(node: string, otherVersion: boolean): Promise<void> {
    const state = await this.ask(node).catch(() => undefined);
    // A node that has just started may have joined since.
    if (state?.cluster === undefined || state.cluster === this.state?.cluster && !otherVersion) return;
    this.complain(state.cluster === this.state?.cluster ? `${node} runs a version that does not work together with this one` : `${node} belongs to another cluster than ${this.name}. Empty the directory of the one that should join the other`);
  }

  private async ask(node: string): Promise<NodeState & { nodes: readonly string[] }> {
    const response = await this.transport.ask(node, '/state', { timeoutMs: 3000 });
    const text = await readText(response);
    if (response.statusCode !== 200) throw new Error(`${node} answers with ${response.statusCode}`);
    return JSON.parse(text) as NodeState & { nodes: readonly string[] };
  }

  /** Joins the cluster of the others, or starts one as soon as all of them are there and none has one. */
  private async form(): Promise<void> {
    const names = [this.name, ...this.peers].sort();
    for (; !this.closing.signal.aborted; await sleep(500, undefined, { signal: this.closing.signal })) {
      const own = this.state = await this.status();
      const found = await Promise.allSettled(this.peers.map((node) => this.ask(node)));
      const others = found.flatMap((result, index) => result.status === 'fulfilled' ? [{ ...result.value, name: this.peers[index]! }] : []);
      const odd = others.find(({ nodes }) => nodes.join() !== names.join());
      if (odd) { this.complain(`The cluster files of ${this.name} and ${odd.name} name different nodes`); continue; }
      const member = others.find(({ cluster }) => cluster !== undefined);
      if (member) {
        if (own.data) { this.complain(`${this.name} has data of its own, so it cannot join the cluster of ${member.name}. Start it with an empty directory`); continue; }
        await this.join(member.cluster!);
        return;
      }
      if (others.length < this.peers.length) {
        this.complain(`Waiting for ${this.peers.filter((node) => !others.some(({ name }) => name === node)).join(', ')} to start the cluster`);
        continue;
      }
      const all = [{ ...own, name: this.name }, ...others];
      const full = all.filter(({ data }) => data);
      if (full.length > 1) { this.complain(`${full.map(({ name }) => name).join(' and ')} have data of their own. A new cluster can take over only one of them`); continue; }
      // The others will find a cluster when they ask the next time.
      if ((full[0]?.name ?? names[0]) !== this.name) continue;
      await this.command('found', { cluster: randomUUID(), members: Object.fromEntries(all.map(({ name, life }) => [name, life])) });
      this.state = await this.status();
      return;
    }
  }

  private async join(cluster: string): Promise<void> {
    await this.command('join', { cluster });
    this.state = await this.status();
  }

  // Requests of other nodes

  private async answer(request: IncomingMessage, response: ServerResponse, node: string): Promise<void> {
    const url = new URL(request.url!, 'https://node');
    const [, area, ...rest] = url.pathname.split('/');
    const file = rest.join('/');
    if (area === 'state') {
      const { life, cluster, data } = await this.status();
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ life, cluster, data, nodes: [this.name, ...this.peers].sort() }));
    } else if (area === 'resync' && request.method === 'POST') {
      if (!this.leads) { response.writeHead(409).end(); return; }
      try { response.end(JSON.stringify({ targets: await this.options.resync(file) })); }
      catch (error) { response.end(JSON.stringify({ error: error instanceof Error ? error.message : '' })); }
    } else if (area === 'index') {
      const index = this.leads ? await this.confirmation.next() : undefined;
      if (index === undefined) response.writeHead(409).end(); else response.end(String(index));
    } else if (area === 'records' && request.method === 'POST') {
      const records = await readText(request, 30_000);
      response.writeHead(this.recorder?.(records) ? 200 : 409).end();
    } else if (area === 'database') await this.sendDatabase(response);
    else if (area !== 'files' || !fileName.test(file) || !this.peers.includes(node)) response.writeHead(404).end();
    else if (request.method === 'PUT') {
      await this.receive(file, Number(url.searchParams.get('term')), request);
      response.end();
    } else if (request.method === 'DELETE') {
      await this.options.writer.call('release', { file }, Number(url.searchParams.get('term')));
      response.end();
      this.options.onGarbage();
    } else if (url.searchParams.has('hold')) await this.holdFile(file, response);
    else await this.sendFile(file, request, response, url.searchParams.get('held'));
  }

  /** Keeps a file open while another node reads it, since the object can be deleted meanwhile. */
  private async holdFile(file: string, response: ServerResponse): Promise<void> {
    const handle = await open(this.options.files().path(file), 'r');
    const id = randomUUID();
    this.held.set(id, handle);
    try {
      if (response.destroyed) return;
      const closed = once(response, 'close');
      response.writeHead(200, { [heldHeader]: id }).flushHeaders();
      await closed;
    } finally { this.held.delete(id); await handle.close(); }
  }

  private async sendFile(file: string, request: IncomingMessage, response: ServerResponse, held: string | null): Promise<void> {
    const known = held === null ? undefined : this.held.get(held);
    if (held !== null && !known) { response.writeHead(404).end(); return; }
    const handle = known ?? await open(this.options.files().path(file), 'r');
    try {
      const { size } = await handle.stat();
      const range = /^bytes=(\d+)-(\d+)$/u.exec(request.headers.range ?? '');
      const [start, end] = range ? [Number(range[1]), Number(range[2]) + 1] : [0, size];
      if (start > end || end > size) { response.writeHead(416).end(); return; }
      response.writeHead(range ? 206 : 200, { 'content-length': end - start });
      if (request.method === 'HEAD' || start === end) response.end();
      else await pipeline(piecesOf(handle, start, end), response);
    } catch (error) {
      // Whoever has read enough does not wait for the rest.
      if (!known || this.held.has(held!)) throw error;
      response.destroy();
    } finally { if (!known) await handle.close(); }
  }

  /** Stores a file that the leader sends while its client uploads it. */
  private async receive(file: string, term: number, body: IncomingMessage): Promise<void> {
    const state = await this.options.writer.call('reserve', { file, instance: termInstance(term) }, term);
    if (state === 'present') { body.resume(); return; }
    try {
      await this.arrive(file, term, body, uploadIdleMs);
      if (state === 'missing') await this.options.writer.call('arrived', { files: [file] }); else this.post({ stored: file });
    }
    catch (error) {
      await this.options.writer.call('release', { file }).catch(() => {});
      this.options.onGarbage();
      throw error;
    }
  }

  private async arrive(file: string, term: number, body: IncomingMessage, idleMs: number): Promise<void> {
    if (this.arriving.has(file)) throw new S3Error('ServiceUnavailable', 'The file is arriving already');
    const abort = new AbortController();
    // Whoever deletes the file waits for the end, also when the other side has gone silent.
    abort.signal.addEventListener('abort', () => { body.destroy(new Error('The file is not needed any more')); });
    const done = this.options.files().receive(file, withoutPauses(body, idleMs), abort.signal);
    this.arriving.set(file, { term, abort, done: done.catch(() => {}) });
    try { await done; } finally { this.arriving.delete(file); }
  }

  // Copies of the database, for nodes that are too far behind

  private async sendDatabase(response: ServerResponse): Promise<void> {
    if (!this.leads) { response.writeHead(409).end(); return; }
    const hold = await this.command('hold', {});
    const timer = setTimeout(() => {
      this.holds.delete(timer);
      void this.command('hold', { release: hold }).catch(() => {});
    }, holdMs);
    timer.unref();
    this.holds.add(timer);
    const path = join(this.options.directory, `outgoing-${randomUUID()}.sqlite`);
    try {
      // SQLite would let everybody read it.
      await writeFile(path, '', { mode: 0o600 });
      await new Promise<void>((resolve, reject) => {
        const worker = new Worker(new URL('./copy-thread.js', import.meta.url), { workerData: { directory: this.options.directory, path }, execArgv: ['--disable-warning=ExperimentalWarning'] });
        worker.once('error', reject).once('exit', (code) => { if (code) reject(new Error('The database could not be copied')); else resolve(); });
      });
      response.writeHead(200, { 'content-length': (await stat(path)).size });
      await pipeline(createReadStream(path, { highWaterMark: 1024 ** 2 }), response);
    } finally { await rm(path, { force: true }); }
  }

  private async copyDatabase(leader: string): Promise<void> {
    if (this.installing || this.closing.signal.aborted) return;
    this.installing = true;
    const path = join(this.options.directory, 'incoming.sqlite');
    try {
      const response = await this.transport.ask(leader, '/database', { timeoutMs: holdMs });
      if (response.statusCode !== 200) { response.resume(); throw new Error(`${leader} could not send its database`); }
      await pipeline(withoutPauses(response, fetchIdleMs), createWriteStream(path, { mode: 0o600 }), { signal: this.closing.signal });
      await this.command('install', { file: path });
    } catch (error) {
      if (!this.closing.signal.aborted) { this.options.onError(error); await sleep(1000); }
    } finally {
      await rm(path, { force: true });
      this.installing = false;
    }
  }

  // Files: see FileCopies

  copy(file: string): FileCopy {
    if (!this.leads) throw new S3Error('ServiceUnavailable', 'This server cannot take the request right now. Please try again.');
    const { term } = this;
    return this.copies.copy(file, term, this.peers, Math.floor((this.peers.length + 1) / 2));
  }

  /** Tells the others that a file will not be used. If they miss it, they find out when the next leader starts. */
  drop(file: string, term: number): void {
    for (const node of this.peers) this.transport.ask(node, `/files/${file}?term=${term}`, { method: 'DELETE' }).then((response) => { response.resume(); }, () => {});
  }

  private async holder(file: string): Promise<{ node: string; size: number } | undefined> {
    for (const node of this.holders()) {
      try {
        const response = await this.transport.ask(node, `/files/${file}`, { method: 'HEAD', timeoutMs: 3000 });
        response.resume();
        if (response.statusCode === 200) return { node, size: Number(response.headers['content-length']) };
      } catch { /* Perhaps the next one answers. */ }
    }
    return;
  }

  async source(file: string): Promise<BlobSource | undefined> {
    // If the node does not wait for it, the object has just been replaced, or the file has just arrived.
    if (!this.options.missing.has(file)) return;
    try {
      const source = await RemoteSource.open(this.transport, this.holders(), file);
      if (source) return source;
    } catch (error) { if (this.options.missing.has(file)) throw error; }
    // All others have deleted it. This node will learn why in a moment.
    await sleep(50);
    return;
  }

  /** Reads a piece of a file from the first other node whose copy passes the test. */
  async readElsewhere(file: string, position: number, length: number, valid: (data: Uint8Array) => Promise<boolean>): Promise<Uint8Array | undefined> {
    for (const node of this.holders()) {
      const source = await RemoteSource.open(this.transport, [node], file).catch(() => undefined);
      if (!source) continue;
      try {
        const data = await source.read(position, length);
        if (await valid(data)) return data;
      } catch { /* Perhaps the next one has it. */ } finally { await source.close(); }
    }
    return undefined;
  }

  /** Replaces a damaged file with the copy of another node, once every block of it matches its CRC. The CRCs also say how long it is, to a block. */
  async replace(file: string, crcs: CrcWindows, signal?: AbortSignal): Promise<void> {
    const target = this.options.files().path(file);
    // In the same directory, which may be on another disk than the rest.
    const temporary = repairOf(target);
    let failure: unknown;
    for (const node of this.holders()) {
      let source: RemoteSource | undefined;
      const handle = await open(temporary, 'w', 0o600);
      try {
        const head = await this.transport.ask(node, `/files/${file}`, { method: 'HEAD', timeoutMs: 3000 });
        head.resume();
        if (head.statusCode !== 200) continue;
        const size = Number(head.headers['content-length']);
        if (!Number.isSafeInteger(size) || Math.ceil(size / blockBytes) !== crcs.blocks) throw new Error(`The copy on ${node} has another size`);
        source = await RemoteSource.open(this.transport, [node], file);
        if (!source) continue;
        for (let position = 0; position < size; position += repairBytes) {
          signal?.throwIfAborted();
          const piece = await source.read(position, Math.min(repairBytes, size - position));
          if (piece.byteLength !== Math.min(repairBytes, size - position)) throw new Error(`${node} sent too little`);
          const found = await blockCrcs(piece, blockBytes);
          for (let index = 0; index < found.length; index++) {
            const expected = crcs.at(position / blockBytes + index);
            if (expected === undefined) throw new Error(`The object of the file ${file} has been deleted`);
            if (found[index] !== expected) throw new Error(`The copy on ${node} is damaged as well`);
          }
          for (let offset = 0; offset < piece.byteLength;) offset += (await handle.write(piece, offset, piece.byteLength - offset, position + offset)).bytesWritten;
        }
        await handle.datasync();
        await handle.close();
        await rename(temporary, target);
        const directory = await open(dirname(target), 'r');
        try { await directory.sync(); } finally { await directory.close(); }
        return;
      } catch (error) { failure = error; } finally {
        await source?.close();
        await handle.close().catch(() => {});
      }
      if (signal?.aborted) break;
    }
    await rm(temporary, { force: true });
    signal?.throwIfAborted();
    throw new Error(`The damaged file ${file} could not be repaired, because no other node has a good copy`, { cause: failure });
  }

  /** The others, the one that leads first. */
  private holders(): string[] { return [...this.peers].sort((a, b) => Number(b === this.leader) - Number(a === this.leader)); }

  async forget(file: string): Promise<void> {
    const arriving = this.arriving.get(file);
    arriving?.abort.abort();
    await arriving?.done;
  }

  /** Fetches the files that are not here, a few at a time, until none is missing. */
  private fetchMissing(): void {
    this.fetchWanted = true;
    this.fetching ??= (async () => {
      let after = '';
      while (this.fetchWanted && !this.closing.signal.aborted) {
        this.fetchWanted = false;
        const files = [...this.options.missing.list(after, 1000)];
        // Files that nobody can send right now must not hold up the others.
        if (!files.length && after === '') continue;
        after = files.at(-1) ?? '';
        let failed = false;
        await this.options.settled();
        await Promise.all(Array.from({ length: parallelFetches }, async () => {
          for (let file = files.pop(); file !== undefined && !this.closing.signal.aborted; file = files.pop()) {
            const earlier = this.failedFetches.get(file);
            if (earlier && earlier.at > performance.now()) { failed = true; continue; }
            try {
              await this.fetch(file);
              this.failedFetches.delete(file);
            } catch (error) {
              failed = true;
              if (!(error instanceof DamagedCopiesError)) continue;
              const count = (earlier?.count ?? 0) + 1;
              this.failedFetches.set(file, { count, at: performance.now() + Math.min(longestFetchPauseMs, fetchPauseMs * 2 ** count) });
            }
          }
        }));
        this.fetchWanted = true;
        if (failed) await sleep(fetchPauseMs, undefined, { signal: this.closing.signal });
        // Files that are not missing any more need no more tries.
        for (const file of this.failedFetches.keys()) if (!this.options.missing.has(file)) this.failedFetches.delete(file);
      }
    })().catch((error: unknown) => { if (!this.closing.signal.aborted) this.options.onError(error); }).finally(() => { this.fetching = undefined; });
  }

  private async fetch(file: string): Promise<void> {
    const files = this.options.files();
    await this.arriving.get(file)?.done;
    if (!await files.exists(file)) {
      const holder = await this.holder(file);
      if (!holder) throw new Error('No node has the file');
      const response = await this.transport.ask(holder.node, `/files/${file}`);
      if (response.statusCode !== 200) { response.resume(); throw new Error('The other node does not have the file any more'); }
      // While this node asked, the object may have been deleted.
      if (!this.options.missing.has(file)) { response.destroy(); return; }
      await this.arrive(file, Infinity, response, fetchIdleMs);
    }
    // The copy of the other node may have been damaged. Then the file stays missing.
    try { await this.options.verify?.(file); } catch (error) { throw this.closing.signal.aborted ? error : new DamagedCopiesError(String(error), { cause: error }); }
    await this.options.writer.call('arrived', { files: [file] });
  }

  async close(): Promise<void> {
    this.closing.abort();
    for (const { abort } of this.arriving.values()) abort.abort();
    for (const timer of this.holds) clearTimeout(timer);
    await this.transport.close();
    await this.copies.close();
    await Promise.all([this.formation, this.fetching, ...[...this.arriving.values()].map(({ done }) => done)]);
  }
}
