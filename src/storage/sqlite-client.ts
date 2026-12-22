import { Worker } from 'node:worker_threads';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';
import type { DbArgs, DbOperation, DbReply, DbResult } from './sqlite-protocol.js';

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

export class SqliteClient {
  private readonly worker: Worker;
  private readonly pending = new Map<number, Pending>();
  private sequence = 0;
  private failure: Error | undefined;
  readonly ready: Promise<void>;

  constructor(root: string) {
    // A file worker cannot inherit flags such as --input-type from an evaluated entry point.
    this.worker = new Worker(new URL('./sqlite-worker.js', import.meta.url), { workerData: { root }, execArgv: [] });
    this.ready = new Promise((resolve, reject) => {
      this.worker.on('message', (message: DbReply | { ready: true }) => {
        if ('ready' in message) { resolve(); return; }
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        if (message.error) {
          const error = message.error.code
            ? new S3Error(message.error.code as S3ErrorCode, message.error.message)
            : new Error(message.error.message);
          if (message.error.stack) error.stack = message.error.stack;
          pending.reject(error);
        } else pending.resolve(message.result);
      });
      const fail = (error: Error) => {
        this.failure = error;
        reject(error);
        for (const pending of this.pending.values()) pending.reject(error);
        this.pending.clear();
      };
      this.worker.on('error', fail);
      this.worker.on('exit', (code) => fail(new Error(`Storage metadata worker exited (${code})`)));
    });
  }

  async call<K extends DbOperation>(operation: K, args: DbArgs<K>): Promise<DbResult<K>> {
    await this.ready;
    if (this.failure) throw this.failure;
    const id = ++this.sequence;
    return new Promise<DbResult<K>>((resolve, reject) => {
      this.pending.set(id, { resolve: (value) => resolve(value as DbResult<K>), reject });
      try { this.worker.postMessage({ id, operation, args }); }
      catch (error) {
        this.pending.delete(id);
        reject(error);
      }
    });
  }
}
