import { Worker } from 'node:worker_threads';
import type { CopyMessage, CopyReply } from './file-copy-thread.js';
import type { ClusterConfiguration } from './transport.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';
import type { FileCopy } from '../storage/blob-files.js';

interface Waiting { readonly resolve: () => void; readonly reject: (error: Error) => void }

/** The data for the thread is in shared memory of this size, which the thread gives back. Larger pieces get memory of their own. */
const pieceBytes = 2 * 1024 ** 2;
const sparePieces = 64;

/** Encrypting the copies of a file for the other nodes is a large part of the work of an upload, so a thread of its own does it. */
export class FileCopyThread {
  private worker: Worker | undefined;
  private readonly waiting = new Map<number, Map<number, Waiting>>();
  private sequence = 0;
  private closed = false;
  private readonly spare: SharedArrayBuffer[] = [];

  constructor(private readonly configuration: ClusterConfiguration) {}

  private start(): Worker {
    if (this.worker) return this.worker;
    const worker = this.worker = new Worker(new URL('./file-copy-thread.js', import.meta.url), { workerData: this.configuration, execArgv: [] });
    worker.on('message', (reply: CopyReply) => {
      if ('spare' in reply) {
        if (reply.spare.byteLength === pieceBytes && this.spare.length < sparePieces) this.spare.push(reply.spare);
        return;
      }
      const { id, call, error } = reply;
      const calls = this.waiting.get(id);
      const waiting = calls?.get(call);
      calls?.delete(call);
      const cause = error?.cause === undefined ? {} : { cause: new Error(error.cause) };
      if (error) waiting?.reject(error.code ? new S3Error(error.code as S3ErrorCode, error.message, cause) : new Error(error.message, cause));
      else waiting?.resolve();
    });
    const fail = (error: Error) => {
      if (this.worker === worker) this.worker = undefined;
      for (const calls of this.waiting.values()) for (const { reject } of calls.values()) reject(error);
      for (const calls of this.waiting.values()) calls.clear();
    };
    worker.on('error', fail);
    worker.on('exit', (code) => { fail(new Error(`The thread that sends files stopped (${code})`)); });
    // After the listener for messages, which would keep the process running again. A call refs it.
    worker.unref();
    return worker;
  }

  private post(message: CopyMessage, transfer: ArrayBuffer[] = []): void {
    if (this.closed) throw new S3Error('ServiceUnavailable', 'This server is stopping. Please try again.');
    this.start().postMessage(message, transfer);
  }

  /** Sends a file to the other nodes while it is written here. */
  copy(file: string, term: number, nodes: readonly string[], needed: number): FileCopy {
    const id = ++this.sequence;
    const calls = new Map<number, Waiting>();
    this.post({ type: 'open', id, file, term, nodes, needed });
    this.waiting.set(id, calls);
    // Only an open copy keeps the process running.
    this.worker?.ref();
    const done = () => {
      if (!this.waiting.delete(id)) return;
      if (!this.waiting.size) this.worker?.unref();
    };
    const ask = (message: CopyMessage & { readonly call: number }, transfer?: ArrayBuffer[]) => new Promise<void>((resolve, reject) => {
      calls.set(message.call, { resolve, reject });
      try { this.post(message, transfer); } catch (error) { calls.delete(message.call); reject(error as Error); }
    });
    let call = 0;
    return {
      term,
      write: (chunks) => {
        let size = 0;
        for (const chunk of chunks) size += chunk.byteLength;
        // Memory that is used again spares the collection of garbage much work.
        const data = size <= pieceBytes ? this.spare.pop() ?? new SharedArrayBuffer(pieceBytes) : new SharedArrayBuffer(size);
        const view = new Uint8Array(data);
        let offset = 0;
        for (const chunk of chunks) { view.set(chunk, offset); offset += chunk.byteLength; }
        return ask({ type: 'write', id, call: ++call, data, length: size });
      },
      finish: () => ask({ type: 'finish', id, call: ++call }).finally(done),
      abort: () => {
        const error = new S3Error('ServiceUnavailable', 'The upload has been given up');
        for (const { reject } of calls.values()) reject(error);
        calls.clear();
        done();
        if (!this.closed) this.start().postMessage({ type: 'abort', id, file, term, nodes } satisfies CopyMessage);
      },
    };
  }

  async close(): Promise<void> {
    this.closed = true;
    const { worker } = this;
    this.worker = undefined;
    await worker?.terminate();
  }
}
