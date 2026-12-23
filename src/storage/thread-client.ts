import { Worker } from 'node:worker_threads';
import { restoreError, type SerializedError } from './writer-protocol.js';

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

interface Reply { readonly id: number; readonly result?: unknown; readonly error?: SerializedError }

/** Request and response messaging with a storage thread. */
export class ThreadClient {
  private readonly worker: Worker;
  private readonly pending = new Map<number, Pending>();
  private sequence = 0;
  private failure: Error | undefined;
  readonly ready: Promise<void>;

  constructor(script: string, directory: string) {
    // A file worker cannot inherit flags such as --input-type from an evaluated entry point.
    this.worker = new Worker(new URL(script, import.meta.url), {
      workerData: { directory }, execArgv: ['--disable-warning=ExperimentalWarning'],
    });
    this.ready = new Promise((resolve, reject) => {
      this.worker.on('message', (message: Reply | { ready: true }) => {
        if ('ready' in message) { resolve(); return; }
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        if (message.error) pending.reject(restoreError(message.error)); else pending.resolve(message.result);
      });
      const fail = (error: Error) => {
        this.failure ??= error;
        reject(error);
        for (const pending of this.pending.values()) pending.reject(error);
        this.pending.clear();
      };
      this.worker.on('error', fail);
      this.worker.on('exit', (code) => fail(new Error(`The storage thread stopped (${code})`)));
    });
    // The caller of ready or call sees the failure; avoid a second, unhandled report.
    this.ready.catch(() => {});
  }

  get failed(): boolean { return this.failure !== undefined; }

  call(operation: string, args: unknown): Promise<unknown> {
    if (this.failure) return Promise.reject(this.failure);
    const id = ++this.sequence;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try { this.worker.postMessage({ id, operation, args }); }
      catch (error) {
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error('The storage message could not be sent'));
      }
    });
  }
}
