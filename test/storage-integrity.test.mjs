import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { FileObjectStore } from '../dist/index.js';

test('detects truncated and modified stored objects on full reads', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-integrity-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const store = await FileObjectStore.open({ directory });
  try {
    await store.createBucket('integrity-bucket');
    await store.putObject('integrity-bucket', 'key', (async function* () {
      yield Buffer.from('original');
    })(), { userMetadata: {} }, {});
    const [blob] = await readdir(join(directory, 'blobs'));
    for (const damaged of ['orig', 'originaX', 'original-extra']) {
      await writeFile(join(directory, 'blobs', blob), damaged);
      const object = await store.openObject('integrity-bucket', 'key');
      try {
        await assert.rejects(async () => {
          for await (const chunk of object.read()) void chunk;
        }, /integrity check/);
      } finally { await object.close(); }
    }
  } finally { await store.close(); }
});
