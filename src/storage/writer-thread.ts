import { parentPort, receiveMessageOnPort, workerData } from 'node:worker_threads';
import { MetadataWriter } from './writer.js';
import type { WriterMessage, WriterReply } from './writer-protocol.js';

const port = parentPort!;
const writer = new MetadataWriter((workerData as { directory: string }).directory);
const maximumGroup = 512;

function run(messages: WriterMessage[]): void {
  if (!messages.length) return;
  for (const reply of writer.execute(messages)) port.postMessage(reply);
}

port.on('message', (first: WriterMessage) => {
  // Everything that arrived during the previous flush joins the same transaction.
  let group: WriterMessage[] = [];
  for (let message: WriterMessage | undefined = first; message; message = receiveMessageOnPort(port)?.message as WriterMessage | undefined) {
    if (message.operation === 'close' || message.operation === 'checkpoint') {
      run(group);
      group = [];
      const reply: WriterReply = { id: message.id };
      try { if (message.operation === 'close') writer.close(); else writer.checkpoint(); }
      finally { port.postMessage(reply); }
      if (message.operation === 'close') { port.close(); return; }
      continue;
    }
    group.push(message);
    if (group.length >= maximumGroup) { run(group); group = []; }
  }
  run(group);
});
port.postMessage({ ready: true });
