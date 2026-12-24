import { parentPort, workerData } from 'node:worker_threads';
import { MetadataReader } from './reader.js';
import { serializeError, type WriterReply } from './writer-protocol.js';

/** Listings can step over many rows, so they run here instead of on the thread that serves requests. */
const port = parentPort!;
const reader = new MetadataReader((workerData as { directory: string }).directory);

port.on('message', ({ id, operation, args }: { id: number; operation: 'listObjects' | 'listVersions' | 'listUploads' | 'owners' | 'check' | 'close'; args: never }) => {
  let reply: WriterReply;
  try {
    reply = { id, result: operation === 'close' ? reader.close() : operation === 'check' ? undefined : reader.snapshot(() => reader[operation](args)) };
  } catch (error) {
    reply = { id, error: serializeError(error) };
  }
  port.postMessage(reply);
  if (operation === 'close') port.close();
});
port.postMessage({ ready: true });
