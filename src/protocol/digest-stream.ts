import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import type { ChecksumAlgorithm } from './checksums.js';
import { Digests } from './digests.js';
import type { DigestMessage, DigestReply } from './digest-thread.js';
import { maximumPieceBytes as pieceBytes } from './md5.js';

export interface DigestOptions {
  /** The number of bytes that will come, if it is known. */
  readonly size: number | undefined;
  readonly algorithms: readonly ChecksumAlgorithm[];
  /** Compute the SHA-256 of each section. */
  readonly sections: boolean;
}

export type FinalChecksums = ReadonlyMap<ChecksumAlgorithm, Buffer>;

/** Computes everything that has to be known about the bytes of a body. */
export interface DigestStream {
  /** Takes the bytes. If it returns a promise, wait for it before sending more. */
  update(bytes: Uint8Array): Promise<void> | undefined;
  /** Ends a section. The check may run later, and what it throws comes out of another method. */
  endSection(check: (sha256: string) => void): void;
  /** Waits for all checks. */
  finish(): Promise<FinalChecksums>;
  /** Has to be called in any case, also after a failure. */
  close(): void;
}

const piecesInFlight = 4;
const sparePieces = 128;
/** Below this size, the detour costs as much as the hashing. */
const threadedBytes = 32 * 1024;

const finalChecksums = (values: ReturnType<Digests['finish']>): FinalChecksums =>
  new Map(values.map(([algorithm, value]) => [algorithm, Buffer.from(value.buffer, value.byteOffset, value.byteLength)]));

class LocalStream implements DigestStream {
  private readonly digests: Digests;

  constructor({ algorithms, sections }: DigestOptions) { this.digests = new Digests(algorithms, sections); }

  update(bytes: Uint8Array): undefined { this.digests.update(bytes); }
  endSection(check: (sha256: string) => void): void { check(this.digests.endSection()); }
  finish(): Promise<FinalChecksums> { return Promise.resolve(finalChecksums(this.digests.finish())); }
  close(): void { /* Nothing to release. */ }
}

/** Hashing is most of the work of a large upload, so it leaves the thread that serves requests. */
class DigestThread {
  readonly streams = new Map<number, ThreadedStream>();
  private readonly worker = new Worker(new URL('./digest-thread.js', import.meta.url), { execArgv: [] });
  private waiting = 0;

  constructor(onExit: (thread: DigestThread) => void) {
    this.worker.on('message', (reply: DigestReply) => {
      recycle(reply.data);
      // An idle thread must not keep the process running.
      if (--this.waiting === 0) this.worker.unref();
      this.streams.get(reply.stream)?.receive(reply);
    });
    const fail = (error: Error) => {
      onExit(this);
      for (const stream of this.streams.values()) stream.fail(error);
      this.streams.clear();
    };
    this.worker.on('error', fail);
    this.worker.on('exit', (code) => { fail(new Error(`The digest thread stopped (${code})`)); });
    // After the listener for messages, which would keep the process running again.
    this.worker.unref();
  }

  post(message: DigestMessage): void {
    if (message.data && this.waiting++ === 0) this.worker.ref();
    this.worker.postMessage(message);
  }
}

const spare: SharedArrayBuffer[] = [];
const takePiece = () => spare.pop() ?? new SharedArrayBuffer(pieceBytes);
const recycle = (piece: SharedArrayBuffer) => { if (spare.length < sparePieces) spare.push(piece); };
let sequence = 0;

class ThreadedStream implements DigestStream {
  private readonly id = ++sequence;
  private readonly checks: ((sha256: string) => void)[] = [];
  private piece: SharedArrayBuffer | undefined;
  private used = 0;
  private ends: number[] = [];
  private started = false;
  private flying = 0;
  private checksums: FinalChecksums = new Map();
  private failure: Error | undefined;
  private wake: (() => void) | undefined;

  constructor(private readonly thread: DigestThread, private readonly options: DigestOptions) { thread.streams.set(this.id, this); }

  private send(last: boolean): void {
    const { algorithms, sections } = this.options;
    this.flying += 1;
    this.thread.post({
      stream: this.id, ...(this.started ? {} : { start: { algorithms, sections } }),
      data: this.piece ?? takePiece(), length: this.used, ends: this.ends, last,
    });
    this.started = true;
    this.piece = undefined;
    this.used = 0;
    this.ends = [];
  }

  private async until(flying: number): Promise<void> {
    while (this.flying > flying && !this.failure) await new Promise<void>((resolve) => { this.wake = resolve; });
    if (this.failure) throw this.failure;
  }

  update(bytes: Uint8Array): Promise<void> | undefined {
    if (this.failure) throw this.failure;
    for (let offset = 0; offset < bytes.byteLength;) {
      this.piece ??= takePiece();
      const count = Math.min(bytes.byteLength - offset, pieceBytes - this.used);
      new Uint8Array(this.piece, this.used, count).set(bytes.subarray(offset, offset + count));
      this.used += count;
      offset += count;
      if (this.used === pieceBytes) this.send(false);
    }
    return this.flying >= piecesInFlight ? this.until(piecesInFlight - 1) : undefined;
  }

  endSection(check: (sha256: string) => void): void {
    this.checks.push(check);
    this.ends.push(this.used);
  }

  receive({ sections, checksums }: DigestReply): void {
    this.flying -= 1;
    try { for (const section of sections) this.checks.shift()!(section); }
    catch (error) { this.failure ??= error as Error; }
    if (checksums) this.checksums = finalChecksums(checksums);
    this.wake?.();
  }

  fail(error: Error): void {
    this.failure ??= error;
    this.wake?.();
  }

  async finish(): Promise<FinalChecksums> {
    this.send(true);
    await this.until(0);
    this.thread.streams.delete(this.id);
    return this.checksums;
  }

  close(): void {
    if (this.piece) recycle(this.piece);
    this.piece = undefined;
    if (this.thread.streams.delete(this.id) && this.started) this.thread.post({ stream: this.id, length: 0, ends: [], last: true });
  }
}

let threadCount = Math.min(4, Math.floor(availableParallelism() / 2));
const threads: DigestThread[] = [];

function idlestThread(): DigestThread {
  const [idlest] = [...threads].sort((a, b) => a.streams.size - b.streams.size);
  if (idlest && (idlest.streams.size === 0 || threads.length >= threadCount)) return idlest;
  const thread = new DigestThread((gone) => { if (threads.includes(gone)) threads.splice(threads.indexOf(gone), 1); });
  threads.push(thread);
  return thread;
}

/** Processes that share a machine also have to share its cores. */
export function limitDigestThreads(count: number): void { threadCount = Math.min(threadCount, count); }

export function digestStream(options: DigestOptions): DigestStream {
  const threaded = threadCount > 0 && (options.size ?? 0) >= threadedBytes && (options.algorithms.length > 0 || options.sections);
  return threaded ? new ThreadedStream(idlestThread(), options) : new LocalStream(options);
}
