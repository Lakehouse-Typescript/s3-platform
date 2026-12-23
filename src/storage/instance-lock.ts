import { randomBytes } from 'node:crypto';
import { existsSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const suffix = '.lock';

export function isBusy(error: unknown): boolean {
  const code = (error as { errcode?: unknown } | null)?.errcode;
  return typeof code === 'number' && (code & 0xff) === 5;
}

/**
 * Tells whether another server that shares the directory is still running. Each
 * one holds an operating system lock on its own small file for as long as it
 * lives, and the system releases it however the process ends. Process IDs would
 * not do: every server in a container tends to be process 1.
 */
export class InstanceLock {
  private constructor(readonly id: string, private readonly db: DatabaseSync, private readonly path: string) {}

  static acquire(directory: string): InstanceLock {
    for (;;) {
      const id = randomBytes(12).toString('hex');
      const path = join(directory, id + suffix);
      const db = new DatabaseSync(path);
      // Another instance may have found the file in the moment before it was locked, and be cleaning it up.
      try { db.exec('PRAGMA busy_timeout=0; PRAGMA journal_mode=MEMORY; BEGIN EXCLUSIVE; CREATE TABLE alive (id INTEGER);'); }
      catch (error) {
        db.close();
        if (isBusy(error)) continue;
        throw error;
      }
      if (existsSync(path)) return new InstanceLock(id, db, path);
      db.close();
    }
  }

  /** Instances that stopped without cleaning up. Each one stays locked while it is worked on, because an instance that just starts looks the same. */
  static* abandoned(directory: string, own: string): Generator<{ readonly id: string; readonly remove: () => void }> {
    for (const name of readdirSync(directory)) {
      if (!name.endsWith(suffix) || name === own + suffix) continue;
      const path = join(directory, name);
      let db: DatabaseSync | undefined;
      try {
        // Without the option, a file that has gone in the meantime would come back.
        db = new DatabaseSync(new URL('?mode=rw', pathToFileURL(path)));
        db.exec('PRAGMA busy_timeout=0; PRAGMA journal_mode=MEMORY; BEGIN EXCLUSIVE;');
      } catch { db?.close(); continue; /* The owner still holds the lock. */ }
      try { yield { id: name.slice(0, -suffix.length), remove: () => { rmSync(path, { force: true }); } }; }
      finally { db.close(); }
    }
  }

  static exists(directory: string, id: string): boolean { return existsSync(join(directory, id + suffix)); }

  release(): void {
    this.db.close();
    rmSync(this.path, { force: true });
  }
}

/** A role that one process has at a time. The operating system takes it back when the process ends. */
export class Claim {
  private constructor(private readonly db: DatabaseSync) {}

  static take(directory: string, role: string): Claim | undefined {
    const db = new DatabaseSync(join(directory, role + suffix));
    try { db.exec('PRAGMA busy_timeout=0; PRAGMA journal_mode=MEMORY; BEGIN EXCLUSIVE;'); }
    catch (error) {
      db.close();
      if (isBusy(error)) return;
      throw error;
    }
    return new Claim(db);
  }

  release(): void { this.db.close(); }
}
