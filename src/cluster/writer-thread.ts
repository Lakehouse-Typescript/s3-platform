import { parentPort, receiveMessageOnPort, workerData } from 'node:worker_threads';
import { ClusterWriter } from './cluster-writer.js';
import type { ClusterCommand } from './protocol.js';
import type { WriterMessage, WriterReply } from '../storage/writer-protocol.js';

const port = parentPort!;
const { directory, name, nodes } = workerData as { directory: string; name: string; nodes: readonly string[] };
const writer = new ClusterWriter(directory, {
  name, nodes,
  reply: (reply) => { port.postMessage(reply); }, notify: (notice) => { port.postMessage(notice); },
  halt: (error) => { throw error; },
});

port.on('message', (first: WriterMessage | ClusterCommand) => {
  // Everything that has arrived in the meantime can join the same transaction.
  let group: (WriterMessage | ClusterCommand)[] = [];
  for (let message: WriterMessage | ClusterCommand | undefined = first; message; message = receiveMessageOnPort(port)?.message as WriterMessage | ClusterCommand | undefined) {
    if ('operation' in message && (message.operation === 'close' || message.operation === 'checkpoint')) {
      writer.take(group);
      group = [];
      const reply: WriterReply = { id: message.id };
      if (message.operation === 'close') writer.close();
      port.postMessage(reply);
      if (message.operation === 'close') { port.close(); return; }
    } else group.push(message);
  }
  writer.take(group);
});
port.postMessage({ ready: true });
