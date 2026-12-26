import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, rmSync, statSync, truncateSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MetadataWriter } from '../dist/storage/writer.js';

test('recovery rejects loss of acknowledged WAL frames but permits an intact crash copy', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'wal-recovery-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = 'metadata.sqlite';
  const writer = new MetadataWriter(root);
  const snapshot = () => {
    const copy = mkdtempSync(join(root, 'copy-'));
    for (const suffix of ['', '-wal', '.progress']) {
      copyFileSync(join(root, file + suffix), join(copy, file + suffix));
    }
    return copy;
  };
  try {
    let revision = 0;
    for (let id = 0; id < 40; id++) {
      const args = { kind: 'test', name: 'row', value: String(id) };
      const next = writer.execute([{ id, operation: 'putDocument', args }])[0].result;
      assert.ok(next > revision);
      revision = next;
    }
    const intact = new MetadataWriter(snapshot());
    try {
      const args = { kind: 'test', name: 'row', value: 'again', revision };
      assert.ok(intact.execute([{ id: 41, operation: 'putDocument', args }])[0].result > revision);
    } finally { await intact.close(); }
    const broken = snapshot();
    const wal = join(broken, file + '-wal');
    truncateSync(wal, Math.floor(statSync(wal).size / 2));
    assert.throws(() => new MetadataWriter(broken), /Unsafe SQLite recovery/);
    assert.throws(() => new MetadataWriter(broken), /Unsafe SQLite recovery/);
    const missing = snapshot();
    rmSync(join(missing, file + '.progress'));
    assert.throws(() => new MetadataWriter(missing), /Unsafe SQLite recovery/);
  } finally { await writer.close(); }
  await new MetadataWriter(root).close();
});
