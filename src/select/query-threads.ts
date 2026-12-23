import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import type { QueryCommand, QueryReport } from './query-thread.js';
import type { SelectRequest } from './request.js';
import type { QuerySource } from './run-query.js';
import { S3Error } from '../protocol/errors.js';
import { restoreError } from '../storage/writer-protocol.js';

/** How far a query is. */
export interface QueryProgress { scanned: number; processed: number; returned: number }

export interface QueryJob {
  readonly request: SelectRequest;
  readonly source: QuerySource;
  /** Takes a part of the result. The query waits until it is done. */
  readonly output: (bytes: Uint8Array) => Promise<void>;
  readonly progress: QueryProgress;
  /** Fires when nobody wants the result any more. */
  readonly signal: AbortSignal;
}

const maximumWaiting = 100;
const maximumIdleMs = 30_000;
/** A thread that still runs so long after its query was cancelled is stopped. */
const cancelMs = 5_000;
/** The memory of a thread for JavaScript values. */
const maximumHeapMegabytes = 768;

let threadCount = Math.max(1, Math.min(4, Math.floor(availableParallelism() / 2)));
let running = 0;
const waiting: (() => void)[] = [];
const idle: QueryThread[] = [];

/** Processes that share a machine also have to share its cores. */
export function limitQueryThreads(count: number): void { threadCount = Math.max(1, Math.min(threadCount, count)); }

/** Runs one query after the other, away from the thread that serves requests. */
class QueryThread {
  private readonly worker = new Worker(new URL('./query-thread.js', import.meta.url), { execArgv: [], resourceLimits: { maxOldGenerationSizeMb: maximumHeapMegabytes } });
  private timer: NodeJS.Timeout | undefined;
  private job: { readonly report: (report: QueryReport) => void; readonly fail: (error: Error) => void } | undefined;
  stopped = false;

  constructor() {
    this.worker.on('message', (report: QueryReport) => { this.job?.report(report); });
    const fail = (error: Error) => {
      this.stopped = true;
      const place = idle.indexOf(this);
      if (place >= 0) idle.splice(place, 1);
      this.job?.fail(error);
    };
    this.worker.on('error', (error: Error & { readonly code?: string }) => {
      fail(error.code === 'ERR_WORKER_OUT_OF_MEMORY' ? new S3Error('OverMaxRecordSize', 'The query needs more memory than there is for one.') : error);
    });
    this.worker.on('exit', (code) => { fail(new Error(`The query thread stopped (${code})`)); });
  }

  /** Keeps the thread for the next query, but not for long, and not if the process wants to end. */
  rest(): void {
    this.worker.unref();
    idle.push(this);
    this.timer = setTimeout(() => { void this.worker.terminate(); }, maximumIdleMs);
    this.timer.unref();
  }

  async run({ request, source, output, progress, signal }: QueryJob): Promise<void> {
    clearTimeout(this.timer);
    this.worker.ref();
    const streams = new Map<number, AsyncIterator<Uint8Array>>();
    const send = (command: QueryCommand, transfer: ArrayBuffer[] = []) => { this.worker.postMessage(command, transfer); };
    let killer: NodeJS.Timeout | undefined;
    let cancel = () => {};
    let failure: Error | undefined;
    try {
      await new Promise<void>((resolve, reject) => {
        cancel = () => {
          send({ type: 'cancel' });
          killer ??= setTimeout(() => { void this.worker.terminate(); }, cancelMs);
        };
        /** Something went wrong on this side. The thread has to come to its end first. */
        const giveUp = (error: unknown) => { failure ??= error as Error; cancel(); };
        const next = async (stream: number) => {
          const { value, done } = await streams.get(stream)!.next() as IteratorResult<Uint8Array, undefined>;
          if (done) { send({ type: 'piece', stream }); return; }
          progress.scanned += value.byteLength;
          const bytes = new Uint8Array(value);
          send({ type: 'piece', stream, bytes }, [bytes.buffer]);
        };
        this.job = {
          fail: reject,
          report: (report) => {
            progress.processed = report.processed;
            switch (report.type) {
              case 'open': streams.set(report.stream, source.read(report.start, report.end)[Symbol.asyncIterator]()); break;
              case 'next': next(report.stream).catch(giveUp); break;
              case 'close': void streams.get(report.stream)?.return?.().catch(() => {}); streams.delete(report.stream); break;
              case 'output':
                progress.returned += report.bytes.byteLength;
                output(report.bytes).then(() => { send({ type: 'taken' }); }, giveUp);
                break;
              case 'finished':
                if (failure) reject(failure); else if (report.error) reject(restoreError(report.error)); else resolve();
            }
          },
        };
        signal.addEventListener('abort', cancel);
        send({ type: 'run', request, size: source.size });
        if (signal.aborted) cancel();
      });
    } finally {
      clearTimeout(killer);
      signal.removeEventListener('abort', cancel);
      this.job = undefined;
      for (const stream of streams.values()) void stream.return?.().catch(() => {});
    }
  }
}

/** Waits for a free thread. */
async function admitted(signal: AbortSignal): Promise<void> {
  if (running < threadCount) { running += 1; return; }
  if (waiting.length >= maximumWaiting) throw new S3Error('Busy', 'Too many queries are waiting. Try again later.');
  await new Promise<void>((resolve, reject) => {
    const start = () => { signal.removeEventListener('abort', leave); resolve(); };
    const leave = () => { waiting.splice(waiting.indexOf(start), 1); reject(new Error('The query was cancelled')); };
    waiting.push(start);
    signal.addEventListener('abort', leave, { once: true });
  });
}

/** Runs a query in a thread of its own. */
export async function runInThread(job: QueryJob): Promise<void> {
  await admitted(job.signal);
  const thread = idle.pop() ?? new QueryThread();
  try { await thread.run(job); }
  finally {
    if (!thread.stopped) thread.rest();
    // Whoever waits takes over the place.
    const next = waiting.shift();
    if (next) next(); else running -= 1;
  }
}
