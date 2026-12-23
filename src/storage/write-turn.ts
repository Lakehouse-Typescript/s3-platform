import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isBusy } from './instance-lock.js';

const timeoutMs = 30_000;
const sleeper = new Int32Array(new SharedArrayBuffer(4));

/**
 * Lets the processes that share a directory write in turns. SQLite itself
 * retries after ever longer pauses, so a busy process would starve the others.
 * Here a process queues at a second lock first. While somebody waits there, the
 * process that just finished cannot take the write lock again.
 */
export class WriteTurn {
  private readonly queue: DatabaseSync;

  constructor(directory: string, private readonly db: DatabaseSync) {
    this.queue = new DatabaseSync(join(directory, 'write-queue.lock'));
    this.queue.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA busy_timeout=0;');
    db.exec('PRAGMA busy_timeout=0');
  }

  /** Starts a write transaction. */
  begin(): void {
    const deadline = Date.now() + timeoutMs;
    this.lock(this.queue, 'BEGIN EXCLUSIVE', deadline);
    try { this.lock(this.db, 'BEGIN IMMEDIATE', deadline); } finally { this.queue.exec('ROLLBACK'); }
  }

  /** Runs a statement that has to wait for readers. */
  patiently(statement: string): void {
    this.db.exec(`PRAGMA busy_timeout=${timeoutMs}`);
    try { this.db.exec(statement); } finally { this.db.exec('PRAGMA busy_timeout=0'); }
  }

  close(): void { this.queue.close(); }

  private lock(db: DatabaseSync, statement: string, deadline: number): void {
    for (let attempt = 0; ; attempt++) {
      try { db.exec(statement); return; }
      catch (error) { if (!isBusy(error) || Date.now() > deadline) throw error; }
      // This thread does nothing but write, so it can sleep.
      Atomics.wait(sleeper, 0, 0, attempt < 20 ? 0.1 : attempt < 100 ? 0.5 : 5);
    }
  }
}
