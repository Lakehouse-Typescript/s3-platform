import { Worker } from 'node:worker_threads';
import type { ClusterArgs, ClusterCommand, ClusterNotice, ClusterOperation, ClusterResult } from '../cluster/protocol.js';
import type { MetadataReader } from './reader.js';
import { restoreError, type Commands, type SerializedError } from './writer-protocol.js';

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

interface Reply { readonly id: number; readonly result?: unknown; readonly error?: SerializedError }

export type ReaderCommands = {
  [K in 'listObjects' | 'listVersions' | 'listUploads' | 'owners']: {
    args: Parameters<MetadataReader[K]>[0]; result: ReturnType<MetadataReader[K]>;
  }
} & { check: { args: undefined; result: void }; close: { args: undefined; result: void } };

export type ReaderMessage = {
  [K in keyof ReaderCommands]: { id: number; operation: K; args: ReaderCommands[K]['args'] }
}[keyof ReaderCommands];

/** Request and response messaging with a storage thread. */
export class ThreadClient<C extends { [K in keyof C]: { args: unknown; result: unknown } } = Commands> {
  private readonly worker: Worker;
  private readonly pending = new Map<number, Pending>();
  private sequence = 0;
  private failure: Error | undefined;
  readonly ready: Promise<void>;
  /** Resolves when the thread has stopped, whether it was asked to or not. */
  readonly stopped: Promise<Error>;

  constructor(script: string, workerData: { readonly directory: string; readonly name?: string; readonly nodes?: readonly string[] }, private readonly notice?: (notice: ClusterNotice) => void) {
    // A file worker cannot inherit flags such as --input-type from an evaluated entry point.
    this.worker = new Worker(new URL(script, import.meta.url), {
      workerData, execArgv: ['--disable-warning=ExperimentalWarning'],
    });
    let stop: (error: Error) => void = () => {};
    this.stopped = new Promise((resolve) => { stop = resolve; });
    this.ready = new Promise((resolve, reject) => {
      this.worker.on('message', (message: Reply | { ready: true } | ClusterNotice) => {
        if ('ready' in message) { resolve(); return; }
        if ('notice' in message) { this.notice?.(message); return; }
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        if (message.error) pending.reject(restoreError(message.error)); else pending.resolve(message.result);
      });
      const fail = (error: Error) => {
        this.failure ??= error;
        stop(error);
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

  /** Sends a message that has no answer. */
  post(message: ClusterCommand): void { if (!this.failure) this.worker.postMessage(message); }

  call<K extends keyof C>(operation: K, args: C[K]['args'], term?: number): Promise<C[K]['result']> {
    return this.send({ operation, args, ...(term === undefined ? {} : { term }) });
  }

  command<K extends ClusterOperation>(cluster: K, args: ClusterArgs<K>): Promise<ClusterResult<K>> {
    return this.send({ cluster, args });
  }

  private send<T>(message: object): Promise<T> {
    if (this.failure) return Promise.reject(this.failure);
    const id = ++this.sequence;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve: value => resolve(value as T), reject });
      try { this.worker.postMessage({ ...message, id }); }
      catch (error) {
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error('The storage message could not be sent'));
      }
    });
  }
}
