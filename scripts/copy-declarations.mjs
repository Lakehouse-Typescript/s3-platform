import { copyFile } from 'node:fs/promises';

for (const name of ['types.d.ts', 'sqlite-protocol.d.ts']) {
  await copyFile(new URL(`../src/storage/${name}`, import.meta.url), new URL(`../dist/storage/${name}`, import.meta.url));
}
