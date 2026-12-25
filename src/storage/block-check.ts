import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import { crc32 } from 'node:zlib';

export interface CrcRequest {
  readonly id: number;
  readonly data: SharedArrayBuffer;
  readonly offset: number;
  readonly length: number;
  readonly blockBytes: number;
}

export interface CrcReply {
  readonly id: number;
  readonly data: SharedArrayBuffer;
  readonly crcs: Uint32Array;
}

/** Below this size, handing the data over takes longer than computing the CRCs here. */
const threadedBytes = 128 * 1024;
const pieceBytes = 512 * 1024;
const sparePieces = 64;

const spare: SharedArrayBuffer[] = [];
let sequence = 0;

/** A thread that computes CRCs, so that the one that serves requests only copies the data. */
class CrcThread {
  readonly waiting = new Map<number, { resolve: (crcs: Uint32Array) => void; reject: (error: Error) => void; copied: boolean }>();
  private readonly worker = new Worker(new URL('./block-check-thread.js', import.meta.url), { execArgv: [] });

  constructor(onExit: (thread: CrcThread) => void) {
    this.worker.on('message', ({ id, data, crcs }: CrcReply) => {
      const waiting = this.waiting.get(id);
      if (waiting?.copied && spare.length < sparePieces) spare.push(data);
      this.waiting.delete(id);
      // An idle thread must not keep the process running.
      if (!this.waiting.size) this.worker.unref();
      waiting?.resolve(crcs);
    });
    const fail = (error: Error) => {
      onExit(this);
      for (const { reject } of this.waiting.values()) reject(error);
      this.waiting.clear();
    };
    this.worker.on('error', fail);
    this.worker.on('exit', (code) => { fail(new Error(`The CRC thread stopped (${code})`)); });
    // After the listener for messages, which would keep the process running again.
    this.worker.unref();
  }

  /** Data in shared memory must not change until the promise has settled. Other data is copied. */
  crcs(bytes: Uint8Array, blockBytes: number): Promise<Uint32Array> {
    const shared = bytes.buffer instanceof SharedArrayBuffer;
    const data = shared ? bytes.buffer as SharedArrayBuffer : spare.pop() ?? new SharedArrayBuffer(pieceBytes);
    if (!shared) new Uint8Array(data, 0, bytes.byteLength).set(bytes);
    const id = ++sequence;
    if (!this.waiting.size) this.worker.ref();
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject, copied: !shared });
      this.worker.postMessage({ id, data, offset: shared ? bytes.byteOffset : 0, length: bytes.byteLength, blockBytes } satisfies CrcRequest);
    });
  }
}

let threadCount = Math.min(4, Math.floor(availableParallelism() / 2));
const threads: CrcThread[] = [];

function idlestThread(): CrcThread {
  const [idlest] = [...threads].sort((a, b) => a.waiting.size - b.waiting.size);
  if (idlest && (idlest.waiting.size === 0 || threads.length >= threadCount)) return idlest;
  const thread = new CrcThread((gone) => { if (threads.includes(gone)) threads.splice(threads.indexOf(gone), 1); });
  threads.push(thread);
  return thread;
}

/** Processes that share a machine also have to share its cores. */
export function limitCrcThreads(count: number): void { threadCount = Math.min(threadCount, count); }

/** The CRC-32 of each block of some data, which may end with a shorter block. */
export function blockCrcs(bytes: Uint8Array, blockBytes: number): Promise<Uint32Array> | Uint32Array {
  if (threadCount > 0 && bytes.byteLength >= threadedBytes && bytes.byteLength <= pieceBytes) return idlestThread().crcs(bytes, blockBytes);
  const crcs = new Uint32Array(Math.ceil(bytes.byteLength / blockBytes));
  for (let block = 0; block < crcs.length; block++) crcs[block] = crc32(bytes.subarray(block * blockBytes, (block + 1) * blockBytes));
  return crcs;
}
