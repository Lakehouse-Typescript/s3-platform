import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

/** Version 1 was the layout of the first release, which this one cannot read. */
export const schemaVersion = 2;
export const metadataFile = 'metadata.sqlite';

const objectColumns = `
  bucket INTEGER NOT NULL, key BLOB NOT NULL,
  seq INTEGER NOT NULL,         -- orders the versions of a key, newest highest
  version TEXT,                 -- NULL is the "null" version
  marker INTEGER NOT NULL,      -- 1 for a delete marker
  modified INTEGER NOT NULL, size INTEGER NOT NULL, etag TEXT NOT NULL,
  owner TEXT NOT NULL, class TEXT NOT NULL,
  info TEXT NOT NULL,           -- JSON: metadata, tags, ACL, lock, checksums, encryption
  blob TEXT /* where the data is, see BlobReference */`;

/**
 * "objects" holds the current version of every key and "versions" the older
 * ones, so reads and listings of current objects never step over history.
 */
const definition = `
  CREATE TABLE buckets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, owner TEXT NOT NULL,
    created INTEGER NOT NULL, revision INTEGER NOT NULL, info TEXT NOT NULL
  );
  CREATE TABLE usage (bucket INTEGER PRIMARY KEY, objects INTEGER NOT NULL, bytes INTEGER NOT NULL);
  CREATE TABLE objects (${objectColumns}, PRIMARY KEY(bucket, key)) WITHOUT ROWID;
  CREATE TABLE versions (${objectColumns}, PRIMARY KEY(bucket, key, seq DESC)) WITHOUT ROWID;
  CREATE INDEX null_versions ON versions(bucket, key) WHERE version IS NULL;
  -- An ID is never used twice, or a reader could follow an old reference to the data of a new object.
  CREATE TABLE inline_blobs (id INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL);
  CREATE TABLE uploads (
    id TEXT PRIMARY KEY, bucket INTEGER NOT NULL, key BLOB NOT NULL, info TEXT NOT NULL,
    state INTEGER NOT NULL DEFAULT 0   -- 0 open, 1 completed, 2 discarded while somebody was still reading
  ) WITHOUT ROWID;
  CREATE INDEX uploads_by_key ON uploads(bucket, key, id) WHERE state = 0;
  CREATE INDEX discarded_uploads ON uploads(id) WHERE state = 2;
  -- Parts stay here after completion, when they become the segments of the object.
  CREATE TABLE parts (
    upload TEXT NOT NULL, number INTEGER NOT NULL, size INTEGER NOT NULL, etag TEXT NOT NULL,
    modified INTEGER NOT NULL, checksums TEXT, blob TEXT NOT NULL, start INTEGER,
    PRIMARY KEY(upload, number)
  ) WITHOUT ROWID;
  CREATE INDEX parts_by_start ON parts(upload, start) WHERE start IS NOT NULL;
  -- Files that a running process is still writing.
  CREATE TABLE pending (file TEXT PRIMARY KEY, instance TEXT NOT NULL) WITHOUT ROWID;
  -- Files that no object refers to any more.
  CREATE TABLE garbage (file TEXT PRIMARY KEY) WITHOUT ROWID;
  -- Keeps the parts of a multipart object in place while it is being read.
  CREATE TABLE leases (id TEXT PRIMARY KEY, upload TEXT NOT NULL, instance TEXT NOT NULL) WITHOUT ROWID;
  CREATE INDEX leases_by_upload ON leases(upload);
  CREATE TABLE documents (
    kind TEXT NOT NULL, name TEXT NOT NULL, revision INTEGER NOT NULL, value TEXT NOT NULL, PRIMARY KEY(kind, name)
  ) WITHOUT ROWID;
`;

/** What a node of a cluster needs besides. */
export const clusterSchema = `
  -- How far this node is: everything up to an entry of the log is in the other tables.
  CREATE TABLE IF NOT EXISTS cluster (id INTEGER PRIMARY KEY, cluster TEXT NOT NULL, applied INTEGER NOT NULL, term INTEGER NOT NULL, members TEXT NOT NULL);
  -- Files that objects refer to, but that this node still has to fetch from another one.
  CREATE TABLE IF NOT EXISTS missing (file TEXT PRIMARY KEY) WITHOUT ROWID;
`;

/** The kind and name of the document that holds the users, groups, roles and policies of the IAM API. */
export const identitiesDocument = ['iam', 'identities'] as const;
/** The one that holds the secret behind session tokens. */
export const sessionSecretDocument = ['iam', 'session-secret'] as const;
/** The CRC-32 of every block of the data of an object or part, in rows of up to crcRowBlocks blocks, so that no read has to trust the disk. Stores made before have none. */
const crcTable = 'CREATE TABLE IF NOT EXISTS crcs (blob TEXT NOT NULL, first INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(blob, first)) WITHOUT ROWID';
export const crcRowBlocks = 2048;
const identitiesIndex = `CREATE INDEX IF NOT EXISTS identities ON documents(kind, name, revision) WHERE kind='${identitiesDocument[0]}'`;

export function assertWalVersion(version: string): void {
  const [major = 0, minor = 0, patch = 0] = version.split('.').map(Number);
  // These releases include the SQLite WAL-reset fix.
  const patched = major > 3 || major === 3 &&
    (minor > 51 || minor === 51 && patch >= 3 || minor === 50 && patch >= 7 || minor === 44 && patch >= 6);
  if (!patched) throw new Error(`SQLite 3.51.3 or a patched release is required for concurrent WAL access, but Node.js includes ${version}`);
}

export function prepareDatabase(db: DatabaseSync, checkRecovery?: () => void): void {
  db.exec('PRAGMA busy_timeout=30000; PRAGMA trusted_schema=OFF;');
  assertWalVersion(String(db.prepare('SELECT sqlite_version() AS version').get()!.version));
  // Takes effect only while the database is still empty.
  db.exec('PRAGMA page_size=8192;');
  const mode = db.prepare('PRAGMA journal_mode=WAL').get();
  if (mode?.journal_mode !== 'wal') throw new Error('Unable to enable SQLite WAL mode');
  db.exec('PRAGMA synchronous=FULL; PRAGMA cache_size=-65536; PRAGMA wal_autocheckpoint=4096;');
  db.exec('BEGIN IMMEDIATE');
  try {
    const current = Number(db.prepare('PRAGMA user_version').get()!.user_version);
    if (current > schemaVersion) throw new Error('The storage directory was written by a newer version of this server');
    if (current > 0 && current < schemaVersion) {
      throw new Error('The storage directory was written by an older version of this server. Start that version on another port and copy its buckets, for example with "aws s3 sync"');
    }
    checkRecovery?.();
    if (current === 0) db.exec(definition + `PRAGMA user_version=${schemaVersion};`);
    // The first stores of version 2 were made without these.
    db.exec(identitiesIndex);
    db.exec(crcTable);
    db.prepare('INSERT OR IGNORE INTO documents(kind,name,revision,value) VALUES (?,?,1,?)').run(...sessionSecretDocument, randomBytes(32).toString('base64url'));
    db.exec('COMMIT');
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch { /* The original error is more useful. */ }
    throw error;
  }
}
