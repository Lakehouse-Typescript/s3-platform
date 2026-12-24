import { parentPort, workerData } from 'node:worker_threads';
import { FileCopy } from './file-copies.js';
import { PeerClient, type ClusterConfiguration } from './transport.js';
import { S3Error } from '../protocol/errors.js';

/** What the thread that serves requests asks of the one that sends files. */
export type CopyMessage =
  | { readonly type: 'open'; readonly id: number; readonly file: string; readonly term: number; readonly nodes: readonly string[]; readonly needed: number }
  | { readonly type: 'write'; readonly id: number; readonly call: number; readonly data: SharedArrayBuffer; readonly length: number }
  | { readonly type: 'finish'; readonly id: number; readonly call: number }
  | { readonly type: 'abort'; readonly id: number; readonly file: string; readonly term: number; readonly nodes: readonly string[] };

export type CopyReply = {
  readonly id: number;
  readonly call: number;
  readonly error?: { readonly code?: string; readonly message: string; readonly cause?: string };
} | {
  /** Memory that no node needs any more, to be used again. */
  readonly spare: SharedArrayBuffer;
};

const port = parentPort!;
const client = new PeerClient(workerData as ClusterConfiguration);
const copies = new Map<number, FileCopy | Error>();

/** Tells the others that a file will not be used, as the node does. */
function drop(file: string, term: number, nodes: readonly string[]): void {
  for (const node of nodes) client.ask(node, `/files/${file}?term=${term}`, { method: 'DELETE' }).then((response) => { response.resume(); }, () => {});
}

function answer(id: number, call: number, work: () => Promise<void>): void {
  work().then(() => { port.postMessage({ id, call } satisfies CopyReply); }, (error: unknown) => {
    const { message, code } = error instanceof S3Error ? error : { message: error instanceof Error ? error.message : 'The file could not be sent', code: undefined };
    const cause = error instanceof Error && error.cause instanceof Error ? error.cause.message : undefined;
    port.postMessage({ id, call, error: { message, ...(code ? { code } : {}), ...(cause ? { cause } : {}) } } satisfies CopyReply);
  });
}

port.on('message', (message: CopyMessage) => {
  const { id } = message;
  switch (message.type) {
    case 'open': {
      const { file, term, nodes, needed } = message;
      try { copies.set(id, new FileCopy(client, nodes, file, term, needed, () => { drop(file, term, nodes); })); }
      catch (error) { copies.set(id, error as Error); }
      break;
    }
    case 'write': {
      const copy = copies.get(id);
      answer(id, message.call, async () => {
        const { data, length } = message;
        const given = () => { port.postMessage({ spare: data } satisfies CopyReply); };
        if (!(copy instanceof FileCopy)) { given(); throw copy ?? new Error('The file is not being sent'); }
        await copy.write([Buffer.from(data, 0, length)], given);
      });
      break;
    }
    case 'finish': {
      const copy = copies.get(id);
      answer(id, message.call, async () => {
        if (!(copy instanceof FileCopy)) throw copy ?? new Error('The file is not being sent');
        try { await copy.finish(); } finally { copies.delete(id); }
      });
      break;
    }
    case 'abort': {
      // After the end of finish, the others may have the file, and are told that it is not used.
      const copy = copies.get(id);
      if (copy instanceof FileCopy) copy.abort(); else drop(message.file, message.term, message.nodes);
      copies.delete(id);
      break;
    }
  }
});
