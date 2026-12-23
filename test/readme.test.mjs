import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const root = fileURLToPath(new URL('..', import.meta.url));

test('the examples in the README compile', async (t) => {
  // Inside the package, so that its own name resolves.
  const directory = await mkdtemp(join(root, 'test', 'readme-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const examples = [...(await readFile(join(root, 'README.md'), 'utf8')).matchAll(/^```ts\n(.*?)^```$/gmsu)].map(([, code]) => code);
  assert.equal(examples.length, 3);
  await Promise.all(examples.map((code, index) => writeFile(join(directory, `example-${index}.mts`), code)));
  await writeFile(join(directory, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { target: 'ES2023', lib: ['ES2024', 'ESNext.Disposable'], module: 'NodeNext', types: ['node'], strict: true, noEmit: true, skipLibCheck: false },
  }));
  await promisify(execFile)(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', directory]).catch((error) => assert.fail(error.stdout || error.message));
});
