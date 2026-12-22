import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parentPort, workerData } from 'node:worker_threads';
import { assertWriteConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { serializeStorageError } from './sqlite-errors.js';
import { assertWalVersion, enableWal } from './sqlite-settings.js';
import type { DbMessage, DbReply, ObjectAddress, StoredPart, UploadAddress } from './sqlite-protocol.js';
import type { BucketInfo, MultipartUploadInfo, ObjectInfo, PartInfo, WriteConditions } from './types.js';

const port = parentPort!;
const root = (workerData as { root: string }).root;
const db = new DatabaseSync(join(root, 'metadata.sqlite'));
const listings = new Map<string, DatabaseSync>();
db.exec('PRAGMA busy_timeout=30000; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;');
assertWalVersion(String(db.prepare('SELECT sqlite_version() AS version').get()!.version));
enableWal(db);

function transaction<T>(action: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = action();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch { /* The original error is more useful. */ }
    throw error;
  }
}

transaction(() => {
  const schema = Number(db.prepare('PRAGMA user_version').get()!.user_version);
  if (schema > 1) throw new Error('The storage metadata version is newer than this server');
  if (schema === 1) return;
  db.exec(`
    CREATE TABLE buckets (
      name TEXT PRIMARY KEY, created_at INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE blobs (
      id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('staged','live','garbage')),
      pid INTEGER NOT NULL, host TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE pins (
      id TEXT PRIMARY KEY, blob_id TEXT NOT NULL REFERENCES blobs(id), pid INTEGER NOT NULL, host TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX pins_by_blob ON pins(blob_id);
    CREATE TABLE objects (
      bucket TEXT NOT NULL REFERENCES buckets(name), key BLOB NOT NULL,
      blob_id TEXT NOT NULL UNIQUE REFERENCES blobs(id), info TEXT NOT NULL,
      PRIMARY KEY(bucket,key)
    ) WITHOUT ROWID;
    CREATE TABLE uploads (
      id TEXT PRIMARY KEY, bucket TEXT NOT NULL REFERENCES buckets(name), key BLOB NOT NULL, info TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX uploads_by_key ON uploads(bucket,key,id);
    CREATE TABLE parts (
      upload_id TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
      number INTEGER NOT NULL, blob_id TEXT NOT NULL UNIQUE REFERENCES blobs(id), info TEXT NOT NULL,
      PRIMARY KEY(upload_id,number)
    ) WITHOUT ROWID;
    CREATE INDEX blobs_by_state ON blobs(state);
    PRAGMA user_version=1;
  `);
});

type Row = Record<string, string | number | bigint | Uint8Array | null>;
const row = (value: unknown): Row | undefined => value as Row | undefined;
const rows = (value: unknown): Row[] => value as Row[];
const keyBytes = (key: string): Buffer => Buffer.from(key, 'utf8');
const decode = <T>(value: Row, field = 'info'): T => JSON.parse(String(value[field])) as T;

function bucketInfo(bucket: string): BucketInfo {
  const result = row(db.prepare('SELECT name,created_at FROM buckets WHERE name=?').get(bucket));
  if (!result) throw new S3Error('NoSuchBucket', 'The bucket does not exist');
  return { name: String(result.name), createdAt: Number(result.created_at) };
}

function objectRow({ bucket, key }: ObjectAddress): Row | undefined {
  return row(db.prepare('SELECT blob_id,info FROM objects WHERE bucket=? AND key=?').get(bucket, keyBytes(key)));
}

function uploadRow({ bucket, key, uploadId }: UploadAddress): Row {
  bucketInfo(bucket);
  const result = row(db.prepare('SELECT info FROM uploads WHERE id=? AND bucket=? AND key=?')
    .get(uploadId, bucket, keyBytes(key)));
  if (!result) throw new S3Error('NoSuchUpload', 'The multipart upload does not exist');
  return result;
}

function partRow(uploadId: string, number: number): Row | undefined {
  return row(db.prepare('SELECT blob_id,info FROM parts WHERE upload_id=? AND number=?').get(uploadId, number));
}

function listing(id: string): DatabaseSync {
  const snapshot = listings.get(id);
  if (!snapshot) throw new Error('The listing snapshot is unavailable');
  return snapshot;
}

function endListing(id: string): void {
  const snapshot = listings.get(id);
  if (!snapshot) return;
  listings.delete(id);
  try { snapshot.exec('ROLLBACK'); } finally { snapshot.close(); }
}

function markGarbage(id: string): void {
  db.prepare("UPDATE blobs SET state='garbage' WHERE id=?").run(id);
}

function makeLive(id: string): void {
  const result = db.prepare("UPDATE blobs SET state='live' WHERE id=? AND state='staged'").run(id);
  if (Number(result.changes) !== 1) throw new Error('The staged blob is unavailable');
}

function publish(address: ObjectAddress, id: string, info: ObjectInfo, conditions: WriteConditions): void {
  bucketInfo(address.bucket);
  const previous = objectRow(address);
  assertWriteConditions(previous ? decode<ObjectInfo>(previous) : undefined, conditions);
  makeLive(id);
  db.prepare(`INSERT INTO objects(bucket,key,blob_id,info) VALUES(?,?,?,?)
    ON CONFLICT(bucket,key) DO UPDATE SET blob_id=excluded.blob_id,info=excluded.info`)
    .run(address.bucket, keyBytes(address.key), id, JSON.stringify(info));
  if (previous) markGarbage(String(previous.blob_id));
}

function pin(blobId: string, pinId: string, pid: number, host: string): void {
  db.prepare('INSERT INTO pins(id,blob_id,pid,host) VALUES(?,?,?,?)').run(pinId, blobId, pid, host);
}

function prefixEnd(prefix: Buffer): Buffer | null {
  const result = Buffer.from(prefix);
  for (let index = result.length - 1; index >= 0; index--) {
    if (result[index] !== 255) {
      result[index] = result[index]! + 1;
      return result.subarray(0, index + 1);
    }
  }
  return null;
}

function execute(message: DbMessage): unknown {
  switch (message.operation) {
    case 'listBuckets':
      return rows(db.prepare('SELECT name,created_at FROM buckets ORDER BY name').all())
        .map((item) => ({ name: String(item.name), createdAt: Number(item.created_at) }));
    case 'createBucket':
      return transaction(() => {
        const { bucket } = message.args;
        if (db.prepare('SELECT 1 FROM buckets WHERE name=?').get(bucket)) {
          throw new S3Error('BucketAlreadyOwnedByYou', 'The bucket already exists');
        }
        db.prepare('INSERT INTO buckets(name,created_at) VALUES(?,?)').run(bucket, Date.now());
      });
    case 'headBucket': return bucketInfo(message.args.bucket);
    case 'deleteBucket':
      return transaction(() => {
        const { bucket } = message.args;
        bucketInfo(bucket);
        if (db.prepare('SELECT 1 FROM objects WHERE bucket=? LIMIT 1').get(bucket) ||
          db.prepare('SELECT 1 FROM uploads WHERE bucket=? LIMIT 1').get(bucket)) {
          throw new S3Error('BucketNotEmpty', 'The bucket contains objects or multipart uploads');
        }
        db.prepare('DELETE FROM buckets WHERE name=?').run(bucket);
      });
    case 'beginListing': {
      const { id, bucket } = message.args;
      if (listings.size >= 128) throw new S3Error('SlowDown', 'Too many active listings');
      const snapshot = new DatabaseSync(join(root, 'metadata.sqlite'), { readOnly: true });
      try {
        snapshot.exec('PRAGMA busy_timeout=30000; PRAGMA query_only=ON; BEGIN');
        if (!snapshot.prepare('SELECT 1 FROM buckets WHERE name=?').get(bucket)) {
          throw new S3Error('NoSuchBucket', 'The bucket does not exist');
        }
        listings.set(id, snapshot);
      } catch (error) { snapshot.close(); throw error; }
      return;
    }
    case 'endListing': return endListing(message.args.id);
    case 'listObjects': {
      const { id, bucket, prefix, after, limit } = message.args;
      const lower = keyBytes(prefix);
      const upper = prefixEnd(lower);
      const cursor = after === undefined ? null : keyBytes(after);
      return rows(listing(id).prepare(`SELECT info FROM objects WHERE bucket=? AND key>=?
        AND (? IS NULL OR key<?) AND (? IS NULL OR key>?) ORDER BY key LIMIT ?`)
        .all(bucket, lower, upper, upper, cursor, cursor, limit)).map((item) => decode<ObjectInfo>(item));
    }
    case 'reserveBlob':
      db.prepare("INSERT INTO blobs(id,state,pid,host) VALUES(?,'staged',?,?)")
        .run(message.args.id, message.args.pid, message.args.host);
      return;
    case 'abandonBlob':
      db.prepare("UPDATE blobs SET state='garbage' WHERE id=? AND state='staged'").run(message.args.id);
      return;
    case 'publishObject':
      return transaction(() => publish(message.args, message.args.blobId, message.args.info, message.args.conditions));
    case 'pinObject':
      return transaction(() => {
        bucketInfo(message.args.bucket);
        const current = objectRow(message.args);
        if (!current) throw new S3Error('NoSuchKey', 'The object does not exist');
        const blobId = String(current.blob_id);
        pin(blobId, message.args.pinId, message.args.pid, message.args.host);
        return { blobId, info: decode<ObjectInfo>(current) };
      });
    case 'deleteObject':
      return transaction(() => {
        bucketInfo(message.args.bucket);
        const current = objectRow(message.args);
        assertWriteConditions(current ? decode<ObjectInfo>(current) : undefined, message.args.conditions, true);
        if (current) {
          db.prepare('DELETE FROM objects WHERE bucket=? AND key=?').run(message.args.bucket, keyBytes(message.args.key));
          markGarbage(String(current.blob_id));
        }
      });
    case 'createUpload':
      return transaction(() => {
        const { bucket, upload } = message.args;
        bucketInfo(bucket);
        db.prepare('INSERT INTO uploads(id,bucket,key,info) VALUES(?,?,?,?)')
          .run(upload.uploadId, bucket, keyBytes(upload.key), JSON.stringify(upload));
      });
    case 'getUpload': return decode<MultipartUploadInfo>(uploadRow(message.args));
    case 'publishPart':
      return transaction(() => {
        const { uploadId, blobId, info } = message.args;
        uploadRow(message.args);
        const previous = partRow(uploadId, info.partNumber);
        makeLive(blobId);
        db.prepare(`INSERT INTO parts(upload_id,number,blob_id,info) VALUES(?,?,?,?)
          ON CONFLICT(upload_id,number) DO UPDATE SET blob_id=excluded.blob_id,info=excluded.info`)
          .run(uploadId, info.partNumber, blobId, JSON.stringify(info));
        if (previous) markGarbage(String(previous.blob_id));
      });
    case 'listParts': {
      const upload = decode<MultipartUploadInfo>(uploadRow(message.args));
      const parts = rows(db.prepare('SELECT info FROM parts WHERE upload_id=? ORDER BY number').all(message.args.uploadId))
        .map((item) => decode<PartInfo>(item));
      return { upload, parts };
    }
    case 'snapshotParts': {
      const upload = decode<MultipartUploadInfo>(uploadRow(message.args));
      const parts: StoredPart[] = [];
      let previous = 0;
      for (const requested of message.args.parts) {
        if (requested.partNumber <= previous || requested.partNumber > 10000) {
          throw new S3Error('InvalidPartOrder', 'Parts must be ordered by part number');
        }
        previous = requested.partNumber;
        const stored = partRow(message.args.uploadId, requested.partNumber);
        const info = stored && decode<PartInfo>(stored);
        if (!stored || !info || info.etag !== requested.etag ||
          Object.entries(requested.checksums ?? {}).some(([name, value]) =>
            info.checksums?.[name as keyof NonNullable<PartInfo['checksums']>] !== value)) {
          throw new S3Error('InvalidPart', 'A requested part is missing or has a different entity tag or checksum');
        }
        parts.push({ blobId: String(stored.blob_id), info });
      }
      if (!parts.length) throw new S3Error('InvalidPart', 'At least one part is required');
      if (parts.slice(0, -1).some(({ info }) => info.size < 5 * 1024 ** 2)) {
        throw new S3Error('EntityTooSmall', 'All parts except the last must be at least 5 MiB');
      }
      return { upload, parts };
    }
    case 'pinPart':
      return transaction(() => {
        uploadRow(message.args);
        const stored = partRow(message.args.uploadId, message.args.partNumber);
        if (!stored || stored.blob_id !== message.args.blobId) {
          throw new S3Error('ConditionalRequestConflict', 'A part changed during completion');
        }
        pin(message.args.blobId, message.args.pinId, message.args.pid, message.args.host);
      });
    case 'unpin':
      return transaction(() => {
        const current = row(db.prepare(`SELECT blobs.state FROM pins JOIN blobs ON blobs.id=pins.blob_id WHERE pins.id=?`)
          .get(message.args.pinId));
        db.prepare('DELETE FROM pins WHERE id=?').run(message.args.pinId);
        return current?.state === 'garbage';
      });
    case 'pins':
      return rows(db.prepare('SELECT id,pid FROM pins WHERE host=?').all(message.args.host))
        .map((item) => ({ pinId: String(item.id), pid: Number(item.pid) }));
    case 'completeUpload':
      return transaction(() => {
        uploadRow(message.args);
        for (const part of message.args.parts) {
          if (partRow(message.args.uploadId, part.info.partNumber)?.blob_id !== part.blobId) {
            throw new S3Error('ConditionalRequestConflict', 'A part changed during completion');
          }
        }
        publish(message.args, message.args.blobId, message.args.info, message.args.conditions);
        db.prepare("UPDATE blobs SET state='garbage' WHERE id IN (SELECT blob_id FROM parts WHERE upload_id=?)")
          .run(message.args.uploadId);
        db.prepare('DELETE FROM uploads WHERE id=?').run(message.args.uploadId);
      });
    case 'abortUpload':
      return transaction(() => {
        uploadRow(message.args);
        db.prepare("UPDATE blobs SET state='garbage' WHERE id IN (SELECT blob_id FROM parts WHERE upload_id=?)")
          .run(message.args.uploadId);
        db.prepare('DELETE FROM uploads WHERE id=?').run(message.args.uploadId);
      });
    case 'listUploads': {
      const { id, bucket, afterKey, afterId, limit } = message.args;
      const key = afterKey === undefined ? null : keyBytes(afterKey);
      return rows(listing(id).prepare(`SELECT info FROM uploads WHERE bucket=? AND
        (? IS NULL OR key>? OR (key=? AND id>?)) ORDER BY key,id LIMIT ?`)
        .all(bucket, key, key, key, afterId ?? '', limit)).map((item) => decode<MultipartUploadInfo>(item));
    }
    case 'garbage':
      return rows(db.prepare(`SELECT id FROM blobs WHERE state='garbage'
        AND NOT EXISTS (SELECT 1 FROM pins WHERE pins.blob_id=blobs.id) LIMIT ?`).all(message.args.limit))
        .map((item) => String(item.id));
    case 'forgetGarbage':
      return transaction(() => {
        const remove = db.prepare("DELETE FROM blobs WHERE id=? AND state='garbage'");
        for (const id of message.args.ids) remove.run(id);
      });
    case 'staged':
      return rows(db.prepare("SELECT id,pid FROM blobs WHERE state='staged' AND host=?").all(message.args.host))
        .map((item) => ({ id: String(item.id), pid: Number(item.pid) }));
    case 'close':
      for (const id of listings.keys()) endListing(id);
      db.close();
      return;
  }
}

port.on('message', (message: DbMessage) => {
  let reply: DbReply;
  try {
    reply = { id: message.id, result: execute(message) };
  } catch (error) {
    reply = { id: message.id, error: serializeStorageError(error) };
  }
  port.postMessage(reply);
  if (message.operation === 'close') port.close();
});
port.postMessage({ ready: true });
