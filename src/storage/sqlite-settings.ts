import type { DatabaseSync } from 'node:sqlite';

export function assertWalVersion(version: string): void {
  const [major = 0, minor = 0, patch = 0] = version.split('.').map(Number);
  // These releases include the SQLite WAL-reset fix.
  const patched = major > 3 || major === 3 &&
    (minor > 51 || minor === 51 && patch >= 3 || minor === 50 && patch >= 7 || minor === 44 && patch >= 6);
  if (!patched) throw new Error('SQLite 3.51.3 or a patched SQLite release is required for concurrent WAL access');
}

export function enableWal(database: DatabaseSync): void {
  const mode = database.prepare('PRAGMA journal_mode=WAL').get();
  if (mode?.journal_mode !== 'wal') throw new Error('Unable to enable SQLite WAL mode');
  database.exec('PRAGMA synchronous=FULL;');
}
