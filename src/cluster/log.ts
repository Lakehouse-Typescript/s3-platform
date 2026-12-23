import { randomBytes } from 'node:crypto';
import { closeSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import type { Entry, LogStorage, Members } from './raft.js';

export const logFile = 'cluster.sqlite';

interface Details { readonly published?: readonly string[]; readonly discarded?: readonly string[]; readonly members?: Members; readonly by?: string }

/** The log of a node and what it has promised, in a database of its own whose every change is flushed. */
export class ClusterLog implements LogStorage {
  private readonly db: DatabaseSync;
  private readonly statements = new Map<string, StatementSync>();
  /** The terms of all entries that are there, from the one before the first. */
  private terms: number[];
  term: number;
  vote: string | undefined;
  first: number;
  /** Changes when the disk is lost, so nobody relies on promises that this node has forgotten. */
  readonly life: string;
  /** The size of all entries. */
  bytes: number;

  constructor(directory: string) {
    const path = join(directory, logFile);
    closeSync(openSync(path, 'a', 0o600));
    this.db = new DatabaseSync(path);
    this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE;
      CREATE TABLE IF NOT EXISTS log (entry INTEGER PRIMARY KEY, term INTEGER NOT NULL, details TEXT NOT NULL, data BLOB);
      CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;`);
    this.sql('INSERT OR IGNORE INTO state(name,value) VALUES(?,?)').run('life', randomBytes(12).toString('hex'));
    this.life = this.value('life')!;
    this.term = Number(this.value('term') ?? 0);
    this.vote = this.value('vote') || undefined;
    this.first = Number(this.value('first') ?? 1);
    this.terms = [Number(this.value('before') ?? 0), ...this.sql('SELECT term FROM log ORDER BY entry').all().map((row) => Number(row.term))];
    this.bytes = Number(this.sql('SELECT coalesce(sum(length(details)+coalesce(length(data),0)),0) AS bytes FROM log').get()!.bytes);
  }

  private sql(text: string): StatementSync {
    let statement = this.statements.get(text);
    if (!statement) this.statements.set(text, statement = this.db.prepare(text));
    return statement;
  }

  private value(name: string): string | undefined { return this.sql('SELECT value FROM state WHERE name=?').get(name)?.value as string | undefined; }
  private set(name: string, value: string | number): void { this.sql('INSERT OR REPLACE INTO state(name,value) VALUES(?,?)').run(name, String(value)); }

  private transaction(action: () => void): void {
    this.db.exec('BEGIN IMMEDIATE');
    try { action(); this.db.exec('COMMIT'); }
    catch (error) {
      try { this.db.exec('ROLLBACK'); } catch { /* The original error is more useful. */ }
      throw error;
    }
  }

  /** The cluster that this node belongs to, once it belongs to one. */
  get cluster(): string | undefined { return this.value('cluster'); }
  set cluster(id: string) { this.set('cluster', id); }

  get last(): number { return this.first + this.terms.length - 2; }
  termAt(index: number): number | undefined { return this.terms[index - this.first + 1]; }

  entries(from: number, maximumBytes: number): readonly Entry[] {
    const entries: Entry[] = [];
    let bytes = 0;
    for (const { entry, term, details, data } of this.sql('SELECT entry,term,details,data FROM log WHERE entry>=? ORDER BY entry').iterate(from)) {
      bytes += (data as Uint8Array | null)?.byteLength ?? 0;
      if (entries.length && bytes > maximumBytes) break;
      entries.push({ index: Number(entry), term: Number(term), ...JSON.parse(String(details)) as Details, ...(data ? { data: data as Uint8Array } : {}) });
    }
    return entries;
  }

  promise(term: number, vote: string | undefined): void {
    this.transaction(() => { this.set('term', term); this.set('vote', vote ?? ''); });
    this.term = term;
    this.vote = vote;
  }

  append(entries: readonly Entry[]): void {
    const { index: start } = entries[0]!;
    if (start < this.first || start > this.last + 1) throw new RangeError('The log would have a gap');
    let added = 0;
    this.transaction(() => {
      if (start <= this.last) added -= this.drop('>=', start);
      for (const { index, term, data, published, discarded, members, by } of entries) {
        const details = JSON.stringify({ published, discarded, members, by });
        this.sql('INSERT INTO log(entry,term,details,data) VALUES(?,?,?,?)').run(index, term, details, data ?? null);
        added += details.length + (data?.byteLength ?? 0);
      }
    });
    this.bytes += added;
    this.terms.splice(start - this.first + 1, Infinity, ...entries.map(({ term }) => term));
  }

  /** Deletes entries, and returns how many bytes that were. */
  private drop(side: '>=' | '<=', index: number): number {
    const { bytes } = this.sql(`SELECT coalesce(sum(length(details)+coalesce(length(data),0)),0) AS bytes FROM log WHERE entry${side}?`).get(index)!;
    this.sql(`DELETE FROM log WHERE entry${side}?`).run(index);
    return Number(bytes);
  }

  /** Drops entries that are durable in the database, up to an index. */
  compact(index: number): void {
    if (index < this.first) return;
    const before = this.termAt(index)!;
    let dropped = 0;
    this.transaction(() => { dropped = this.drop('<=', index); this.set('first', index + 1); this.set('before', before); });
    this.terms.splice(0, index - this.first + 1);
    this.first = index + 1;
    this.bytes -= dropped;
  }

  /** Goes on after a database that came from somewhere else. What follows it here stays if it belongs to it. */
  restore(index: number, term: number): void {
    if (this.termAt(index) === term) { this.compact(index); return; }
    this.transaction(() => { this.db.exec('DELETE FROM log'); this.set('first', index + 1); this.set('before', term); });
    this.terms = [term];
    this.first = index + 1;
    this.bytes = 0;
  }

  /** Starts the log of a new cluster. Its first entry stands for what this node had before. */
  found(cluster: string): void {
    this.transaction(() => { this.db.exec('DELETE FROM log'); this.set('first', 2); this.set('before', 1); this.set('cluster', cluster); });
    this.terms = [1];
    this.first = 2;
    this.bytes = 0;
  }

  close(): void { this.db.close(); }
}
