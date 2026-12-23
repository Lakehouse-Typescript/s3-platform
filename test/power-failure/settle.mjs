// Flushes every file and directory of a tree.
import { open, readdir } from 'node:fs/promises';
import { join } from 'node:path';

async function flush(path) {
  const handle = await open(path, 'r');
  try {
    if ((await handle.stat()).isDirectory()) for (const name of await readdir(path)) await flush(join(path, name));
    await handle.sync();
  } finally { await handle.close(); }
}
await flush(process.argv[2]);
