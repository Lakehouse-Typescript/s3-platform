import { closeSync, openSync } from 'node:fs';
import type { DatabaseSync, StatementSync } from 'node:sqlite';

const schema = 'CREATE TABLE IF NOT EXISTS commit_progress (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL)';
const read = 'SELECT generation FROM commit_progress WHERE id=1';

/**
 * SQLite can recover a valid prefix of a damaged WAL. Keep the last acknowledged
 * generation outside that WAL, in a small rollback-journal database. A crash
 * between commits may leave the data ahead of the receipt, never behind it.
 */
export class CommitProgress {
  private readonly receipt: DatabaseSync;
  private readonly advance: StatementSync;
  private readonly record: StatementSync;

  /** Open while holding the data database's write lock, before serving any reads. */
  constructor(db: DatabaseSync, file: string, sqlite: typeof DatabaseSync) {
    const path = file + '.progress';
    closeSync(openSync(path, 'a', 0o600));
    this.receipt = new sqlite(path);
    try {
      this.receipt.exec('PRAGMA busy_timeout=30000; PRAGMA journal_mode=PERSIST; PRAGMA synchronous=FULL;');
      this.receipt.exec(schema);
      db.exec(schema);
      const recovered = Number(db.prepare(read).get()?.generation ?? 0);
      const acknowledged = this.receipt.prepare(read).get()?.generation;
      if (!Number.isSafeInteger(recovered) || recovered < 0 ||
          (acknowledged === undefined ? recovered !== 0 :
            !Number.isSafeInteger(acknowledged) || Number(acknowledged) < 0 || Number(acknowledged) > recovered)) {
        throw new Error('Unsafe SQLite recovery for ' + file + ' (recovered generation ' + recovered +
          ', acknowledged ' + (acknowledged ?? 'missing') + '). Preserve the directory and restore a consistent backup.');
      }
      this.receipt.exec('INSERT OR IGNORE INTO commit_progress VALUES(1,0)');
      db.exec('INSERT OR IGNORE INTO commit_progress VALUES(1,0)');
      this.advance = db.prepare('UPDATE commit_progress SET generation=generation+1 WHERE id=1 RETURNING generation');
      // Concurrent writers can finish recording their commits in a different order.
      this.record = this.receipt.prepare('UPDATE commit_progress SET generation=max(generation,?) WHERE id=1');
    } catch (error) {
      this.receipt.close();
      throw error;
    }
  }

  /** Call inside the transaction containing the data. */
  next(): number {
    const generation = this.advance.get()?.generation;
    if (typeof generation !== 'number' || !Number.isSafeInteger(generation)) throw new Error('Invalid commit generation');
    return generation;
  }

  /** Call only after the durable data commit and before replying to the caller. */
  acknowledge(generation: number): void {
    if (this.record.run(generation).changes !== 1) throw new Error('Missing commit receipt');
  }

  close(): void { this.receipt.close(); }
}
