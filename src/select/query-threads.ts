import { availableParallelism, totalmem } from 'node:os';
import { Worker } from 'node:worker_threads';
import { maximumHeldBytes } from './memory.js';
import type { QueryCommand, QueryReport } from './query-thread.js';
import type { SelectRequest } from './request.js';
import type { QuerySource } from './run-query.js';
import { S3Error } from '../protocol/errors.js';
import { restoreError } from '../storage/writer-protocol.js';

/** How far a query is. */
export interface QueryProgress { scanned: number; processed: number; returned: number }

export interface QueryJob {
  /** Who asks. The queries of different accounts take turns. */
  readonly account: string;
  readonly request: SelectRequest;
  readonly source: QuerySource;
  /** Takes a part of the result. The query waits until it is done. */
  readonly output: (bytes: Uint8Array) => Promise<void>;
  readonly progress: QueryProgress;
  /** Fires when nobody wants the result any more. */
  readonly signal: AbortSignal;
}

const maximumWaiting = 200;
/** So that one account cannot fill the queue. */
const maximumWaitingOfAccount = 100;
/** Once somebody has waited so long, an account that has more queries running gives up one that has already run for a while. */
let patienceMs = 30_000;
const maximumIdleMs = 30_000;
/** A thread that still runs so long after its query was cancelled is stopped. */
const cancelMs = 5_000;
/** The memory of a thread for JavaScript values. */
const maximumHeapMegabytes = 768;

const memoryOfThread = maximumHeapMegabytes * 1024 ** 2 + maximumHeldBytes;
/** Queries may use half of the memory, which in a container is less than that of the machine. */
const affordable = Math.min(totalmem(), process.constrainedMemory() || Infinity) / 2 / memoryOfThread;

let threadCount = Math.max(1, Math.floor(Math.min(4, availableParallelism() / 2, affordable)));

interface Running { readonly account: string; readonly since: number; readonly giveWay: () => void }
interface Waiting { readonly account: string; readonly start: () => void }
const running = new Set<Running>();
const waiting: Waiting[] = [];
/** When the accounts that have a query here last started one. */
const served = new Map<string, number>();
const idle: QueryThread[] = [];

/** Processes that share a machine also have to share its cores. */
export function limitQueryThreads(count: number, patience = patienceMs): void {
  threadCount = Math.max(1, Math.min(threadCount, count));
  patienceMs = patience;
}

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

const countOf = (jobs: Iterable<{ readonly account: string }>, account: string) => [...jobs].filter((job) => job.account === account).length;

/** Lets the next one in the queue start, of the account that has the fewest queries running, or has waited longest for its turn. */
function startNext(): void {
  while (waiting.length && running.size < threadCount) {
    const accounts = [...new Set(waiting.map(({ account }) => account))];
    const [next] = accounts.sort((a, b) => countOf(running, a) - countOf(running, b) || (served.get(a) ?? 0) - (served.get(b) ?? 0));
    waiting.splice(waiting.findIndex(({ account }) => account === next), 1)[0]!.start();
  }
  for (const account of served.keys()) if (!countOf(running, account) && !countOf(waiting, account)) served.delete(account);
}

/** Ends the oldest query of the account that has the most of them, unless the one that waits has as many. */
function makeRoom(account: string): void {
  const old = [...running].filter((job) => job.account !== account && job.since < performance.now() - 2 * patienceMs);
  const [busiest] = old.sort((a, b) => countOf(running, b.account) - countOf(running, a.account) || a.since - b.since);
  if (busiest && countOf(running, busiest.account) > countOf(running, account)) busiest.giveWay();
}

/** Waits for a free thread. */
async function admitted({ account, signal }: QueryJob, giveWay: () => void): Promise<Running> {
  const enter = () => {
    const job = { account, since: performance.now(), giveWay };
    running.add(job);
    served.set(account, job.since);
    return job;
  };
  if (running.size < threadCount && !waiting.length) return enter();
  if (waiting.length >= maximumWaiting || countOf(waiting, account) >= maximumWaitingOfAccount) throw new S3Error('Busy', 'Too many queries are waiting. Try again later.');
  return new Promise<Running>((resolve, reject) => {
    const impatient = setInterval(() => { makeRoom(account); }, patienceMs);
    impatient.unref();
    const done = () => { clearInterval(impatient); signal.removeEventListener('abort', leave); };
    const entry = { account, start: () => { done(); resolve(enter()); } };
    const leave = () => { done(); waiting.splice(waiting.indexOf(entry), 1); reject(new Error('The query was cancelled')); };
    waiting.push(entry);
    signal.addEventListener('abort', leave, { once: true });
  });
}

/** Runs a query in a thread of its own. */
export async function runInThread(job: QueryJob): Promise<void> {
  const yielding = new AbortController();
  const place = await admitted(job, () => { yielding.abort(); });
  const thread = idle.pop() ?? new QueryThread();
  try { await thread.run({ ...job, signal: AbortSignal.any([job.signal, yielding.signal]) }); }
  catch (error) {
    if (yielding.signal.aborted && !job.signal.aborted) throw new S3Error('Busy', 'The query was ended because other accounts were waiting. Try again later.', { cause: error });
    throw error;
  } finally {
    if (!thread.stopped) thread.rest();
    running.delete(place);
    startNext();
  }
}
