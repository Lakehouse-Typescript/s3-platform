import cluster, { type Worker } from 'node:cluster';
import type { MetricsSnapshot } from '../services/metrics.js';

/** What the main process asks of a worker. */
export interface WorkerQueries {
  /** Fails if the worker cannot use the store. */
  check(): Promise<void>;
  metrics(): MetricsSnapshot;
}

type Order = { readonly order: 'stop' } | { readonly order: 'force' } |
  { readonly order: 'query'; readonly query: keyof WorkerQueries; readonly id: number };
type Report = { readonly report: 'listening'; readonly address: string } | { readonly report: 'event' } |
  { readonly report: 'answer'; readonly id: number; readonly value?: unknown; readonly failed?: string };

export interface WorkerPoolOptions {
  readonly count: number;
  /** A worker changed something that notifications may be about. */
  readonly onEvent: () => void;
  readonly onError: (error: Error) => void;
}

const answerMs = 5000;
const restartMs = 1000;
/** A worker gives its clients 30 seconds. One that takes much longer hangs. */
const stopMs = 45_000;

/** Keeps a number of processes running that share the listening port and the storage directory. */
export class WorkerPool {
  private readonly listening = new Set<Worker>();
  private readonly questions = new Map<number, { readonly worker: Worker; settle(answer: Extract<Report, { report: 'answer' }>): void }>();
  private sequence = 0;
  private stopping = false;

  constructor(private readonly options: WorkerPoolOptions) {}

  /** Starts all workers, and gives the address on which they listen. */
  async start(): Promise<string> {
    // What stops one from starting stops them all, and should be reported once.
    const address = await this.launch();
    await Promise.all(Array.from({ length: this.options.count - 1 }, () => this.launch()));
    return address;
  }

  // Asynchronous, because fork() itself fails when the machine has no room for another process.
  private async launch(): Promise<string> {
    const worker = cluster.fork();
    return new Promise((resolve, reject) => {
      worker.on('message', (report: Report) => {
        if (report.report === 'listening') { this.listening.add(worker); resolve(report.address); }
        else if (report.report === 'event') this.options.onEvent();
        else this.questions.get(report.id)?.settle(report);
      });
      worker.on('error', (error) => {
        if (this.listening.has(worker)) this.options.onError(error);
        reject(new Error('A worker could not start', { cause: error }));
      });
      worker.on('exit', (code, signal) => {
        const ran = this.listening.delete(worker);
        const cause = signal ?? `code ${code}`;
        for (const [id, question] of this.questions) if (question.worker === worker) question.settle({ report: 'answer', id, failed: 'The worker stopped' });
        reject(new Error(`A worker could not start (${cause})`));
        if (!ran || this.stopping) return;
        this.options.onError(new Error(`A worker stopped (${cause}), starting another one`));
        this.replace();
      });
    });
  }

  private replace(): void {
    if (this.stopping) return;
    this.launch().catch((error: Error) => {
      this.options.onError(error);
      setTimeout(() => { this.replace(); }, restartMs);
    });
  }

  /** Asks every worker. Fails if one is missing or does not answer. */
  async query<Q extends keyof WorkerQueries>(query: Q): Promise<Awaited<ReturnType<WorkerQueries[Q]>>[]> {
    if (this.listening.size < this.options.count) throw new Error('Not all workers are running');
    return Promise.all([...this.listening].map((worker) => new Promise<never>((resolve, reject) => {
      const id = ++this.sequence;
      const settle = ({ value, failed }: { readonly value?: unknown; readonly failed?: string }) => {
        clearTimeout(timer);
        this.questions.delete(id);
        if (failed === undefined) resolve(value as never); else reject(new Error(failed));
      };
      const timer = setTimeout(() => { settle({ failed: 'A worker does not answer' }); }, answerMs);
      this.questions.set(id, { worker, settle });
      this.order(worker, { order: 'query', query, id });
    })));
  }

  private order(worker: Worker, order: Order): void { if (worker.isConnected()) worker.send(order); }

  /** Lets the workers finish their requests, and waits until they are gone. */
  async stop(): Promise<void> {
    this.stopping = true;
    const workers = Object.values(cluster.workers ?? {}).filter((worker) => worker !== undefined && !worker.isDead()) as Worker[];
    const timer = setTimeout(() => { for (const worker of workers) worker.process.kill('SIGKILL'); }, stopMs);
    await Promise.all(workers.map((worker) => new Promise<void>((resolve) => {
      worker.once('exit', () => { resolve(); });
      this.order(worker, { order: 'stop' });
    })));
    clearTimeout(timer);
  }

  /** Ends the connections that keep the workers from stopping. */
  force(): void { for (const worker of Object.values(cluster.workers ?? {})) if (worker) this.order(worker, { order: 'force' }); }
}

/** The worker's side of the pool. */
export class PoolConnection {
  private report(report: Report): Promise<void> {
    // The main process may be gone already. Nobody is left to tell then.
    return new Promise((resolve) => { if (process.connected) process.send!(report, undefined, undefined, () => { resolve(); }); else resolve(); });
  }

  listening(address: string): void { void this.report({ report: 'listening', address }); }
  event(): void { void this.report({ report: 'event' }); }

  listen(queries: WorkerQueries, stop: () => Promise<void>, force: () => void): void {
    process.on('message', (order: Order) => {
      if (order.order === 'force') force();
      else if (order.order === 'stop') {
        // The callback of the last message shows that the ones before it have left.
        void stop().then(() => this.report({ report: 'answer', id: 0 })).then(() => process.exit());
      } else {
        const { id, query } = order;
        void (async () => queries[query]())().then((value) => this.report({ report: 'answer', id, value }),
          (error: unknown) => this.report({ report: 'answer', id, failed: error instanceof Error ? error.message : 'Failed' }));
      }
    });
  }
}
