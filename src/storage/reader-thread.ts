import { parentPort, workerData } from 'node:worker_threads';
import type { ReaderMessage } from './thread-client.js';
import { MetadataReader } from './reader.js';
import { serializeError, type WriterReply } from './writer-protocol.js';

/** Listings can step over many rows, so they run here instead of on the thread that serves requests. */
const port = parentPort!;
const reader = new MetadataReader((workerData as { directory: string }).directory);

function scan({ operation, args }: ReaderMessage) {
  switch (operation) {
    case 'check': return;
    case 'close': return reader.close();
    case 'owners': return reader.owners(args);
    case 'listObjects': return reader.listObjects(args);
    case 'listVersions': return reader.listVersions(args);
    case 'listUploads': return reader.listUploads(args);
  }
}

port.on('message', (message: ReaderMessage) => {
  const { id, operation } = message;
  let reply: WriterReply;
  try {
    reply = { id, result: operation === 'close' || operation === 'check' ? scan(message) : reader.snapshot(() => scan(message)) };
  } catch (error) {
    reply = { id, error: serializeError(error) };
  }
  port.postMessage(reply);
  if (operation === 'close') port.close();
});
port.postMessage({ ready: true });
