import type { ClientRequest, IncomingMessage } from 'node:http';
import type { BlobSource } from '../storage/blob-files.js';
import { S3Error } from '../protocol/errors.js';
import type { PeerClient, Transport } from './transport.js';

/** What a node may fall behind while a file is written. It fetches the file later. */
const maximumWaiting = 16 * 1024 ** 2;
/** With this much on the way to too many nodes, the client has to wait. */
const enough = 4 * 1024 ** 2;
const stalledMs = 10_000;
/** Flushing a large file can take a while. */
const flushMs = 60_000;
/** For the pieces in which a file is read. */
const readMs = 15_000;
/** The number of a file that a node keeps open for another one. */
export const heldHeader = 'x-held';

const unavailable = (cause?: Error) => new S3Error('ServiceUnavailable', 'Too few servers of the cluster can store the data right now. Please try again.', cause ? { cause } : {});

interface Copy { readonly request: ClientRequest; state: 'open' | 'stored' | 'failed'; full: boolean; timer: NodeJS.Timeout | undefined }

/** Sends a file to the other nodes while it is written here. A majority has to have it before an object can refer to it. */
export class FileCopy {
  private readonly copies: Copy[];
  private failure: Error | undefined;
  private wake: (() => void) | undefined;
  private ended = false;

  constructor(transport: Pick<PeerClient, 'request'>, nodes: readonly string[], file: string, readonly term: number, private readonly needed: number, private readonly drop: () => void) {
    this.copies = nodes.map((node) => {
      const request = transport.request(node, { method: 'PUT', path: `/files/${file}?term=${term}` });
      const copy: Copy = { request, state: 'open', full: false, timer: undefined };
      const settle = (state: 'stored' | 'failed') => {
        if (copy.state !== 'open') return;
        clearTimeout(copy.timer);
        copy.state = state;
        this.wake?.();
      };
      request.on('drain', () => { clearTimeout(copy.timer); copy.full = false; this.wake?.(); });
      request.on('response', (response) => {
        response.resume();
        settle(response.statusCode === 200 ? 'stored' : 'failed');
        if (!this.ended) request.destroy();
      });
      request.on('error', (error) => { this.failure = error; settle('failed'); });
      request.on('close', () => { settle('failed'); });
      return copy;
    });
    this.assertPossible();
  }

  private count(test: (copy: Copy) => boolean): number { return this.copies.filter(test).length; }
  private assertPossible(): void { if (this.count(({ state }) => state !== 'failed') < this.needed) throw unavailable(this.failure); }

  private async until(done: () => boolean): Promise<void> {
    for (;;) {
      this.assertPossible();
      if (done()) return;
      await new Promise<void>((resolve) => { this.wake = resolve; });
    }
  }

  private expect(copy: Copy, milliseconds: number): void {
    clearTimeout(copy.timer);
    copy.timer = setTimeout(() => { copy.request.destroy(new Error('The other node takes too long')); }, milliseconds);
    copy.timer.unref();
  }

  /** Waits until enough nodes can keep up. Calls written once no node needs the chunks any more, which can be later. */
  async write(chunks: readonly Uint8Array[], written?: () => void): Promise<void> {
    let writing = 1;
    const done = () => { if (--writing === 0) written?.(); };
    for (const copy of this.copies) {
      if (copy.state !== 'open') continue;
      if (copy.request.writableLength > maximumWaiting) { copy.request.destroy(); continue; }
      copy.request.cork();
      // The last callback comes after the others.
      chunks.forEach((chunk, index) => {
        if (index < chunks.length - 1) { copy.request.write(chunk); return; }
        writing++;
        copy.request.write(chunk, done);
      });
      copy.request.uncork();
      if (copy.request.writableLength > enough && !copy.full) { copy.full = true; this.expect(copy, stalledMs); }
    }
    done();
    await this.until(() => this.count(({ state, full }) => state === 'open' && !full) >= this.needed);
  }

  /** Resolves once enough nodes have the file on disk. The others may still be at it. */
  async finish(): Promise<void> {
    this.ended = true;
    for (const copy of this.copies) {
      if (copy.state !== 'open') continue;
      this.expect(copy, flushMs);
      copy.request.end();
    }
    await this.until(() => this.count(({ state }) => state === 'stored') >= this.needed);
  }

  abort(): void {
    for (const { request } of this.copies) request.destroy();
    // Some nodes may have all of it.
    if (this.ended) this.drop();
  }
}

/** A file that another node keeps open for this one. */
interface Held { readonly node: string; readonly path: string; readonly holding: IncomingMessage }

/** Reads a file that this node does not have yet from another one, and from the next one if that fails. */
export class RemoteSource implements BlobSource {
  private constructor(private readonly transport: Transport, private readonly nodes: readonly string[], private readonly file: string, private held: Promise<Held | undefined>) {}

  /** Gives nothing if no other node has the file. */
  static async open(transport: Transport, nodes: readonly string[], file: string): Promise<RemoteSource | undefined> {
    const held = await RemoteSource.hold(transport, nodes, file);
    return held && new RemoteSource(transport, nodes, file, Promise.resolve(held));
  }

  private static async hold(transport: Transport, nodes: readonly string[], file: string): Promise<Held | undefined> {
    let failure: unknown;
    for (const node of nodes) {
      try {
        const holding = await transport.ask(node, `/files/${file}?hold=1`, { timeoutMs: 3000 });
        holding.on('error', () => {}).resume();
        if (holding.statusCode === 200) return { node, path: `/files/${file}?held=${String(holding.headers[heldHeader])}`, holding };
        if (holding.statusCode !== 404) throw new Error(`${node} answers with ${holding.statusCode}`);
      } catch (error) { failure = error; }
    }
    if (failure === undefined) return;
    throw new S3Error('ServiceUnavailable', 'No server of the cluster can send the data right now. Please try again.', { cause: failure });
  }

  async read(position: number, length: number): Promise<Uint8Array> {
    for (let attempt = 1; ; attempt++) {
      const { held } = this;
      const source = await held;
      if (!source) throw new S3Error('ServiceUnavailable', 'No server of the cluster has the data any more. Please try again.');
      try { return await this.piece(source, position, length); }
      catch (error) {
        if (attempt > this.nodes.length) throw error;
        source.holding.destroy();
        // Others may read at the same time, and one of them may have gone on to the next node already.
        if (this.held === held) {
          this.held = RemoteSource.hold(this.transport, [...this.nodes.filter((node) => node !== source.node), source.node], this.file);
          this.held.catch(() => {});
        }
      }
    }
  }

  private async piece({ node, path }: Held, position: number, length: number): Promise<Uint8Array> {
    const response = await this.transport.ask(node, path, { headers: { range: `bytes=${position}-${position + length - 1}` }, timeoutMs: 5000 });
    const timer = setTimeout(() => { response.destroy(new Error('The other node has stopped sending')); }, readMs);
    try {
      const bytes = Buffer.allocUnsafe(length);
      let filled = 0;
      for await (const chunk of response as AsyncIterable<Buffer>) {
        if (response.statusCode !== 206 || filled + chunk.length > length) break;
        filled += chunk.copy(bytes, filled);
      }
      if (filled !== length) throw new Error('The other node did not send all of the file');
      return bytes;
    } finally { clearTimeout(timer); }
  }

  async close(): Promise<void> { (await this.held.catch(() => undefined))?.holding.destroy(); }
}
