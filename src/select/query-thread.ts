import { parentPort } from 'node:worker_threads';
import type { SelectRequest } from './request.js';
import { runQuery, type QuerySource } from './run-query.js';
import { serializeError, type SerializedError } from '../storage/writer-protocol.js';

/** Messages to the thread. */
export type QueryCommand =
  | { readonly type: 'run'; readonly request: SelectRequest; readonly size: number }
  /** The next piece of a stream, or none at its end. */
  | { readonly type: 'piece'; readonly stream: number; readonly bytes?: Uint8Array }
  /** The last output is on its way to the client. */
  | { readonly type: 'taken' }
  | { readonly type: 'cancel' };

/** Messages from the thread. */
export type QueryReport = { readonly processed: number } & (
  | { readonly type: 'open'; readonly stream: number; readonly start: number; readonly end: number }
  | { readonly type: 'next'; readonly stream: number }
  | { readonly type: 'close'; readonly stream: number }
  | { readonly type: 'output'; readonly bytes: Uint8Array }
  | { readonly type: 'finished'; readonly error?: SerializedError }
);

const port = parentPort!;
let processed = 0;
let streams = 0;
let cancelled: Error | undefined;
/** What waits for an answer. There is one stream at a time, or the output. */
let waiting: { readonly resolve: (command: QueryCommand) => void; readonly reject: (error: Error) => void } | undefined;

type Report = QueryReport extends infer T ? T extends QueryReport ? Omit<T, 'processed'> : never : never;
const send = (report: Report, transfer: ArrayBuffer[] = []) => { port.postMessage({ ...report, processed }, transfer); };

/** Sends a message and waits for the answer. */
function ask(report: Report, transfer?: ArrayBuffer[]): Promise<QueryCommand> {
  if (cancelled) return Promise.reject(cancelled);
  return new Promise((resolve, reject) => { waiting = { resolve, reject }; send(report, transfer); });
}

async function* read(start: number, end: number): AsyncGenerator<Uint8Array> {
  if (start >= end) return;
  const stream = ++streams;
  send({ type: 'open', stream, start, end });
  try {
    for (;;) {
      const answer = await ask({ type: 'next', stream });
      if (answer.type !== 'piece' || !answer.bytes) return;
      yield answer.bytes;
    }
  } finally { send({ type: 'close', stream }); }
}

async function run(request: SelectRequest, size: number): Promise<void> {
  processed = 0;
  cancelled = undefined;
  const source: QuerySource = { size, read };
  try {
    for await (const output of runQuery(request, source, (bytes) => { processed += bytes; })) {
      const bytes = new Uint8Array(output);
      await ask({ type: 'output', bytes }, [bytes.buffer]);
    }
    send({ type: 'finished' });
  } catch (error) { send({ type: 'finished', error: serializeError(error) }); }
}

port.on('message', (command: QueryCommand) => {
  if (command.type === 'run') { void run(command.request, command.size); return; }
  const current = waiting;
  waiting = undefined;
  if (command.type === 'cancel') { cancelled = new Error('The query was cancelled'); current?.reject(cancelled); }
  else current?.resolve(command);
});
