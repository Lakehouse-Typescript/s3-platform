import { parentPort } from 'node:worker_threads';
import { crc32 } from 'node:zlib';
import type { CrcReply, CrcRequest } from './block-check.js';

const port = parentPort!;
port.on('message', ({ id, data, offset, length, blockBytes }: CrcRequest) => {
  const bytes = new Uint8Array(data, offset, length);
  const crcs = new Uint32Array(Math.ceil(length / blockBytes));
  for (let block = 0; block < crcs.length; block++) crcs[block] = crc32(bytes.subarray(block * blockBytes, (block + 1) * blockBytes));
  port.postMessage({ id, data, crcs } satisfies CrcReply, [crcs.buffer]);
});
