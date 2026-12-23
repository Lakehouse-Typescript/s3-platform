import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';
import {
  combineChecksums, createChecksum, isCombinable, multipartChecksumType, type ChecksumAlgorithm, type Checksums,
} from '../protocol/checksums.js';
import { assertNoMarker, assertWriteConditions, type WriteConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { eventKind, matchingRules, type StoredEvent } from './notifications.js';
import {
  bucketFromRow, keyBytes, nextSequence, noSuchBucket, noSuchKey, noSuchUpload, noSuchVersion, nullVersion, sequencedId,
  uploadFromRow, versionFromRow, versionSequence, type Row, type StagedBlob, type StoredInfo,
} from './records.js';
import { metadataFile, prepareDatabase } from './schema.js';
import { WriteTurn } from './write-turn.js';
import type {
  BucketInfo, ChangeOrigin, CompleteUploadInput, DeleteObjectInput, DeleteObjectResult, MultipartUploadInfo, ObjectAddress, ObjectChange,
  ObjectAttributes, ObjectVersion, PartInfo, Retention, UpdateObjectOptions, UploadAddress,
} from './types.js';
import {
  relaxedOperations, serializeError, type PublishInput, type PublishPartInput, type SerializedError, type WriterMessage, type WriterReply,
} from './writer-protocol.js';

const objectColumns = 'bucket,key,seq,version,marker,modified,size,etag,owner,class,info,blob';
const placeholders = '?,?,?,?,?,?,?,?,?,?,?,?';
export const defaultChecksum: ChecksumAlgorithm = 'crc64nvme';
export const minimumPartBytes = 5 * 1024 ** 2;

interface BucketRow { readonly id: number; readonly info: BucketInfo }

interface NewVersion {
  readonly attributes: ObjectAttributes;
  readonly marker: boolean;
  readonly size: number;
  readonly etag: string;
  readonly blob: string | null;
  readonly checksums?: Checksums | undefined;
  readonly checksumType?: 'FULL_OBJECT' | 'COMPOSITE' | undefined;
  readonly partCount?: number;
}

function storedInfo(value: NewVersion): string {
  const { owner: _owner, storageClass: _storageClass, ...attributes } = value.attributes;
  const info: StoredInfo = {
    ...attributes,
    ...(value.checksums ? { checksums: value.checksums } : {}),
    ...(value.checksumType ? { checksumType: value.checksumType } : {}),
    ...(value.partCount === undefined ? {} : { partCount: value.partCount }),
  };
  return JSON.stringify(info);
}

function lockedError(): S3Error {
  return new S3Error('AccessDenied', 'Access Denied because object protected by object lock.');
}

function assertUnlocked(version: ObjectVersion, bypassGovernance: boolean): void {
  if (version.legalHold) throw lockedError();
  const { retention } = version;
  if (retention && retention.until > Date.now() && !(retention.mode === 'GOVERNANCE' && bypassGovernance)) throw lockedError();
}

function assertRetentionChange(current: Retention | undefined, next: Retention | null, bypassGovernance: boolean): void {
  if (!current || current.until <= Date.now()) return;
  const weaker = !next || next.until < current.until || next.mode !== current.mode;
  if (!weaker) return;
  // Moving from governance to a longer compliance period only strengthens the lock, but S3 still asks for the bypass.
  if (current.mode === 'GOVERNANCE' && bypassGovernance) return;
  throw lockedError();
}

/** All changes to the metadata database. One instance per process, on its own thread. */
export class MetadataWriter {
  private readonly db: DatabaseSync;
  private readonly statements = new Map<string, StatementSync>();
  private usage = new Map<number, { objects: number; bytes: number }>();
  private synchronous = 'FULL';
  private readonly turn: WriteTurn;

  constructor(directory: string) {
    this.db = new DatabaseSync(join(directory, metadataFile));
    prepareDatabase(this.db);
    this.turn = new WriteTurn(directory, this.db);
  }

  private sql(text: string): StatementSync {
    let statement = this.statements.get(text);
    if (!statement) this.statements.set(text, statement = this.db.prepare(text));
    return statement;
  }

  private row(text: string, ...values: SQLInputValue[]): Row | undefined { return this.sql(text).get(...values) as Row | undefined; }
  private rows(text: string, ...values: SQLInputValue[]): Row[] { return this.sql(text).all(...values) as Row[]; }
  private run(text: string, ...values: SQLInputValue[]): number { return Number(this.sql(text).run(...values).changes); }

  /**
   * Runs a group of independent operations in one transaction, so concurrent
   * requests share a single disk flush. A failed operation is rolled back on its own.
   */
  execute(messages: readonly WriterMessage[]): WriterReply[] {
    const level = messages.every((message) => relaxedOperations.has(message.operation)) ? 'NORMAL' : 'FULL';
    const replies: WriterReply[] = [];
    try {
      if (level !== this.synchronous) {
        this.db.exec(`PRAGMA synchronous=${level}`);
        this.synchronous = level;
      }
      this.turn.begin();
      for (const message of messages) replies.push({ id: message.id, ...this.isolated(() => this.dispatch(message)) });
      for (const [bucket, { objects, bytes }] of this.usage) {
        this.run('UPDATE usage SET objects=objects+?,bytes=bytes+? WHERE bucket=?', objects, bytes, bucket);
      }
      this.db.exec('COMMIT');
      return replies;
    } catch (error) {
      // Nothing in this group was committed, so every caller has to hear about it.
      try { this.db.exec('ROLLBACK'); } catch { /* The transaction may not have started. */ }
      const failure = serializeError(error);
      return messages.map(({ id }) => ({ id, error: failure }));
    } finally {
      this.usage.clear();
    }
  }

  private isolated<T>(action: () => T): { result: T } | { error: SerializedError } {
    const before = new Map([...this.usage].map(([bucket, value]) => [bucket, { ...value }]));
    this.sql('SAVEPOINT operation').run();
    try {
      const result = action();
      this.sql('RELEASE operation').run();
      return { result };
    } catch (error) {
      this.sql('ROLLBACK TO operation').run();
      this.sql('RELEASE operation').run();
      this.usage = before;
      return { error: serializeError(error) };
    }
  }

  private dispatch(message: WriterMessage): unknown {
    switch (message.operation) {
      case 'createBucket': return this.createBucket(message.args);
      case 'updateBucket': return this.updateBucket(message.args.bucket, message.args.change);
      case 'deleteBucket': return this.deleteBucket(message.args.bucket);
      case 'publishObject': return this.publishObject(message.args);
      case 'updateObject': return this.updateObject(message.args);
      case 'deleteObjects': return this.deleteObjects(message.args.inputs);
      case 'createUpload': return this.createUpload(message.args.bucket, message.args.upload);
      case 'publishPart': return this.publishPart(message.args);
      case 'completeUpload': return this.completeUpload(message.args);
      case 'abortUpload': return this.abortUpload(message.args);
      case 'putDocument': return this.putDocument(message.args);
      case 'deleteDocument':
        return this.run('DELETE FROM documents WHERE kind=? AND name=?', message.args.kind, message.args.name) > 0;
      case 'reserve': this.run('INSERT INTO pending(file,instance) VALUES(?,?)', message.args.file, message.args.instance); return;
      case 'release':
        // Only a file that was never published is still pending. A file whose publication was reported as failed may belong to an object.
        this.run('INSERT OR IGNORE INTO garbage(file) SELECT file FROM pending WHERE file=?', message.args.file);
        this.run('DELETE FROM pending WHERE file=?', message.args.file);
        return;
      case 'lease':
        this.run('INSERT INTO leases(id,upload,instance) VALUES(?,?,?)', message.args.id, message.args.upload, message.args.instance);
        return;
      case 'endLease': this.run('DELETE FROM leases WHERE id=?', message.args.id); return;
      case 'recover': return this.recover(message.args.instance);
      case 'garbage':
        for (const row of this.rows(`SELECT id FROM uploads WHERE state=2
          AND NOT EXISTS (SELECT 1 FROM leases WHERE leases.upload=uploads.id) LIMIT 16`)) this.discardUpload(String(row.id));
        return this.rows('SELECT file FROM garbage LIMIT ?', message.args.limit).map((row) => String(row.file));
      case 'forget': for (const file of message.args.files) this.run('DELETE FROM garbage WHERE file=?', file); return;
      case 'checkpoint': case 'close': return;
    }
  }

  checkpoint(): void { this.turn.patiently('PRAGMA wal_checkpoint(TRUNCATE)'); }
  close(): void {
    this.turn.close();
    this.db.close();
  }

  // Buckets

  private bucket(name: string): BucketRow {
    const row = this.row('SELECT * FROM buckets WHERE name=?', name);
    if (!row) throw noSuchBucket(name);
    return { id: Number(row.id), info: bucketFromRow(row) };
  }

  private createBucket(input: { name: string; owner: string } & Partial<BucketInfo>): BucketInfo {
    const existing = this.row('SELECT owner FROM buckets WHERE name=?', input.name);
    if (existing) {
      throw existing.owner === input.owner
        ? new S3Error('BucketAlreadyOwnedByYou', 'Your previous request to create the named bucket succeeded and you already own it.',
          { details: { BucketName: input.name } })
        : new S3Error('BucketAlreadyExists', 'The requested bucket name is not available. The bucket namespace is shared by all users of ' +
          'the system. Please select a different name and try again.', { details: { BucketName: input.name } });
    }
    const info = {
      ...(input.versioning ? { versioning: input.versioning } : {}), ...(input.objectLock ? { objectLock: input.objectLock } : {}),
      configuration: input.configuration ?? {},
    };
    this.run('INSERT INTO buckets(name,owner,created,revision,info) VALUES(?,?,?,?,?)',
      input.name, input.owner, Date.now(), nextSequence(), JSON.stringify(info));
    const created = this.bucket(input.name);
    this.run('INSERT INTO usage(bucket,objects,bytes) VALUES(?,0,0)', created.id);
    return created.info;
  }

  private updateBucket(name: string, change: Partial<BucketInfo>): void {
    const { id, info } = this.bucket(name);
    const versioning = change.versioning ?? info.versioning;
    const objectLock = change.objectLock ?? info.objectLock;
    if (objectLock && versioning !== 'Enabled') {
      throw new S3Error('InvalidBucketState', change.objectLock
        ? 'Versioning must be \'Enabled\' on the bucket to apply a Object Lock configuration'
        : 'An Object Lock configuration is present on this bucket, so the versioning state cannot be changed.');
    }
    const configuration = Object.fromEntries(Object.entries({ ...info.configuration, ...change.configuration })
      .filter(([, value]) => value !== null && value !== undefined));
    this.run('UPDATE buckets SET revision=?,info=? WHERE id=?', nextSequence(info.revision),
      JSON.stringify({ ...(versioning ? { versioning } : {}), ...(objectLock ? { objectLock } : {}), configuration }), id);
  }

  private deleteBucket(name: string): void {
    const { id } = this.bucket(name);
    if (this.row('SELECT 1 FROM objects WHERE bucket=? LIMIT 1', id) || this.row('SELECT 1 FROM versions WHERE bucket=? LIMIT 1', id)) {
      throw new S3Error('BucketNotEmpty', 'The bucket you tried to delete is not empty', { details: { BucketName: name } });
    }
    // Like S3, deleting a bucket gives up its unfinished uploads.
    for (const upload of this.rows('SELECT id FROM uploads WHERE bucket=? AND state=0', id)) this.discardUpload(String(upload.id));
    this.run('DELETE FROM usage WHERE bucket=?', id);
    this.run('DELETE FROM buckets WHERE id=?', id);
  }

  // Object versions

  private count(bucket: number, objects: number, bytes: number): void {
    const usage = this.usage.get(bucket);
    if (usage) { usage.objects += objects; usage.bytes += bytes; } else this.usage.set(bucket, { objects, bytes });
  }

  private adopt(blob: StagedBlob): string {
    if ('inline' in blob) {
      // Node.js 22 stores empty data that comes from another thread as NULL.
      const data = blob.inline.byteLength ? blob.inline : new Uint8Array();
      return 'i:' + this.sql('INSERT INTO inline_blobs(data) VALUES(?)').run(data).lastInsertRowid;
    }
    if (this.run('DELETE FROM pending WHERE file=?', blob.file) !== 1) throw new Error('The staged file is no longer available');
    return 'f:' + blob.file;
  }

  /** Drops the data behind a blob reference. Files are removed later, once the transaction is durable. */
  private discard(reference: string): void {
    const target = reference.slice(2);
    if (reference.startsWith('i:')) this.run('DELETE FROM inline_blobs WHERE id=?', Number(target));
    else if (reference.startsWith('f:')) this.run('INSERT INTO garbage(file) VALUES(?)', target);
    else this.discardUpload(target);
  }

  private discardUpload(id: string): void {
    if (this.row('SELECT 1 FROM leases WHERE upload=? LIMIT 1', id)) {
      // Somebody is reading it. The garbage collector comes back for it when they are done.
      this.run('UPDATE uploads SET state=2 WHERE id=?', id);
      return;
    }
    for (const part of this.rows('SELECT blob FROM parts WHERE upload=?', id)) this.discard(String(part.blob));
    this.run('DELETE FROM parts WHERE upload=?', id);
    this.run('DELETE FROM uploads WHERE id=?', id);
  }

  private current(bucket: number, key: Buffer): Row | undefined {
    return this.row(`SELECT ${objectColumns} FROM objects WHERE bucket=? AND key=?`, bucket, key);
  }

  private find(bucket: number, key: Buffer, versionId: string): { row: Row; latest: boolean } | undefined {
    const current = this.current(bucket, key);
    if (!current) return;
    if (versionId === nullVersion) {
      if (current.version === null) return { row: current, latest: true };
      const row = this.row(`SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? AND version IS NULL`, bucket, key);
      return row && { row, latest: false };
    }
    const sequence = versionSequence(versionId);
    if (current.version === versionId) return { row: current, latest: true };
    const row = this.row(`SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? AND seq=?`, bucket, key, sequence);
    return row?.version === versionId ? { row, latest: false } : undefined;
  }

  private remove(bucket: number, key: Buffer, row: Row, latest: boolean): void {
    if (latest) this.run('DELETE FROM objects WHERE bucket=? AND key=?', bucket, key);
    else this.run('DELETE FROM versions WHERE bucket=? AND key=? AND seq=?', bucket, key, row.seq!);
    if (row.blob !== null) this.discard(String(row.blob));
    if (row.marker === 0) this.count(bucket, -1, -Number(row.size));
  }

  private archive(bucket: number, key: Buffer): void {
    this.run(`INSERT INTO versions(${objectColumns}) SELECT ${objectColumns} FROM objects WHERE bucket=? AND key=?`, bucket, key);
    this.run('DELETE FROM objects WHERE bucket=? AND key=?', bucket, key);
  }

  /** Makes a new version current, archiving or replacing the previous one as the bucket's versioning state asks. */
  private publish(bucket: BucketRow, key: string, value: NewVersion): ObjectVersion {
    const bytes = keyBytes(key);
    const previous = this.current(bucket.id, bytes);
    const { versioning } = bucket.info;
    const sequence = nextSequence(previous ? Number(previous.seq) : 0);
    if (previous) {
      if (versioning === 'Enabled') this.archive(bucket.id, bytes);
      else if (previous.version === null) this.remove(bucket.id, bytes, previous, true);
      else {
        this.archive(bucket.id, bytes);
        const row = this.row(`SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? AND version IS NULL`, bucket.id, bytes);
        if (row) this.remove(bucket.id, bytes, row, false);
      }
    }
    const modified = Date.now();
    const version = versioning === 'Enabled' ? sequencedId(sequence) : null;
    const storageClass = value.attributes.storageClass ?? 'STANDARD';
    const info = storedInfo(value);
    this.run(`INSERT INTO objects(${objectColumns}) VALUES(${placeholders})`, bucket.id, bytes, sequence, version, value.marker ? 1 : 0,
      modified, value.size, value.etag, value.attributes.owner, storageClass, info, value.blob);
    if (!value.marker) this.count(bucket.id, 1, value.size);
    return {
      ...JSON.parse(info) as StoredInfo, key, versionId: version ?? nullVersion, isLatest: true, deleteMarker: value.marker,
      lastModified: modified, size: value.size, etag: value.etag, owner: value.attributes.owner, storageClass,
    };
  }

  private assertConditions(bucket: number, key: string, conditions: WriteConditions): void {
    const row = this.current(bucket, keyBytes(key));
    assertWriteConditions(row && row.marker === 0
      ? { etag: String(row.etag), lastModified: Number(row.modified), size: Number(row.size) } : undefined, conditions);
  }

  private publishObject(input: PublishInput): ObjectVersion {
    const bucket = this.bucket(input.bucket);
    this.assertConditions(bucket.id, input.key, input.conditions);
    return this.announce(bucket, input.origin, this.publish(bucket, input.key, {
      attributes: input.attributes, marker: false, size: input.size, etag: input.etag, blob: this.adopt(input.blob),
      checksums: input.checksums, checksumType: input.checksumType,
    }));
  }

  private updateObject({ address, change, bypassGovernance = false, origin }: { address: ObjectAddress; change: ObjectChange } & UpdateObjectOptions): ObjectVersion {
    const bucket = this.bucket(address.bucket);
    const key = keyBytes(address.key);
    let found: { row: Row; latest: boolean } | undefined;
    if (address.versionId === undefined) {
      const row = this.current(bucket.id, key);
      if (!row || row.marker === 1) throw noSuchKey(address.key);
      found = { row, latest: true };
    } else {
      found = this.find(bucket.id, key, address.versionId);
      if (!found) throw noSuchVersion(address.key, address.versionId);
      if (found.row.marker === 1) throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.');
    }
    const version = versionFromRow(found.row, found.latest, address.key);
    if (change.retention !== undefined) assertRetentionChange(version.retention, change.retention, bypassGovernance);
    const { storageClass, ...rest } = change;
    const info = Object.fromEntries(Object.entries({ ...JSON.parse(String(found.row.info)) as object, ...rest })
      .filter(([, value]) => value !== null && value !== undefined));
    this.run(found.latest ? 'UPDATE objects SET info=?,class=? WHERE bucket=? AND key=? AND seq=?'
      : 'UPDATE versions SET info=?,class=? WHERE bucket=? AND key=? AND seq=?',
    JSON.stringify(info), storageClass ?? version.storageClass, bucket.id, key, found.row.seq!);
    return this.announce(bucket, origin,
      versionFromRow({ ...found.row, info: JSON.stringify(info), class: storageClass ?? version.storageClass }, found.latest, address.key));
  }

  private deleteObjects(inputs: readonly DeleteObjectInput[]): (DeleteObjectResult | SerializedError)[] {
    return inputs.map((input) => {
      if (inputs.length === 1) return this.deleteObject(input);
      const outcome = this.isolatedDelete(input);
      return 'error' in outcome ? outcome.error : outcome.result;
    });
  }

  private isolatedDelete(input: DeleteObjectInput): { result: DeleteObjectResult } | { error: SerializedError } {
    // Deletions check everything before they change anything, so no savepoint is needed.
    try { return { result: this.deleteObject(input) }; }
    catch (error) {
      if (error instanceof S3Error && error.code !== 'NoSuchBucket') return { error: serializeError(error) };
      throw error;
    }
  }

  private deleteObject(input: DeleteObjectInput): DeleteObjectResult {
    const bucket = this.bucket(input.bucket);
    const key = keyBytes(input.key);
    const conditions = input.conditions ?? {};
    const check = (row: Row | undefined) => row?.marker === 1 ? assertNoMarker(conditions) : assertWriteConditions(row &&
      { etag: String(row.etag), lastModified: Number(row.modified), size: Number(row.size) }, conditions);
    if (input.versionId !== undefined) {
      const found = this.find(bucket.id, key, input.versionId);
      check(found?.row);
      if (!found) return { versionId: input.versionId, deleteMarker: false, changed: false };
      if (found.row.marker === 0) assertUnlocked(versionFromRow(found.row, found.latest, input.key), input.bypassGovernance ?? false);
      this.remove(bucket.id, key, found.row, found.latest);
      if (found.latest) {
        const next = this.row(`SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? ORDER BY seq DESC LIMIT 1`, bucket.id, key);
        if (next) {
          this.run(`INSERT INTO objects(${objectColumns}) SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? AND seq=?`,
            bucket.id, key, next.seq!);
          this.run('DELETE FROM versions WHERE bucket=? AND key=? AND seq=?', bucket.id, key, next.seq!);
        }
      }
      return this.announceDeletion(bucket, input, { versionId: input.versionId, deleteMarker: found.row.marker === 1, changed: true });
    }
    const current = this.current(bucket.id, key);
    check(current);
    if (!bucket.info.versioning) {
      if (!current) return { deleteMarker: false, changed: false };
      this.remove(bucket.id, key, current, true);
      return this.announceDeletion(bucket, input, { deleteMarker: false, changed: true });
    }
    const marker = this.publish(bucket, input.key, {
      attributes: { metadata: { userMetadata: {} }, owner: input.owner }, marker: true, size: 0, etag: '', blob: null,
    });
    return this.announceDeletion(bucket, input, { versionId: marker.versionId, deleteMarker: true, changed: true });
  }

  // Events

  /** Keeps the events of a change until they are delivered. Being part of its transaction, neither exists without the other. */
  private record(bucket: BucketRow, origin: ChangeOrigin, name: string, key: string, version: Pick<StoredEvent, 'versionId' | 'size' | 'etag'>): void {
    for (const { id, target } of matchingRules(bucket.info, origin, name, key)) {
      const kind = eventKind(target);
      const sequence = nextSequence(Number(this.row('SELECT max(name) AS last FROM documents WHERE kind=?', kind)?.last ?? 0));
      const { events: _events, targets: _targets, ...request } = origin;
      const event: StoredEvent = { ...request, ...version, name, at: Date.now(), rule: id, bucket: bucket.info.name, bucketOwner: bucket.info.owner, key };
      this.run('INSERT INTO documents(kind,name,revision,value) VALUES(?,?,?,?)', kind, String(sequence).padStart(17, '0'), sequence, JSON.stringify(event));
    }
  }

  private announce(bucket: BucketRow, origin: ChangeOrigin | undefined, version: ObjectVersion): ObjectVersion {
    const { key, versionId, size, etag } = version;
    for (const name of origin?.events ?? []) this.record(bucket, origin!, name, key, { ...(versionId === nullVersion ? {} : { versionId }), size, etag });
    return version;
  }

  private announceDeletion(bucket: BucketRow, { key, versionId: requested, origin }: DeleteObjectInput, result: DeleteObjectResult): DeleteObjectResult {
    const outcome = requested === undefined && result.deleteMarker ? 'DeleteMarkerCreated' : 'Delete';
    const { versionId } = result;
    for (const name of origin?.events ?? []) {
      this.record(bucket, origin!, `${name}:${outcome}`, key, versionId === undefined || versionId === nullVersion ? {} : { versionId });
    }
    return result;
  }

  // Multipart uploads

  private upload({ bucket, key, uploadId }: UploadAddress, allowCompleted = false): { bucket: BucketRow; row: Row; info: MultipartUploadInfo } {
    const owner = this.bucket(bucket);
    const row = this.row('SELECT id,key,info,state FROM uploads WHERE id=? AND bucket=? AND key=?', uploadId, owner.id, keyBytes(key));
    if (!row || row.state !== 0 && !(allowCompleted && row.state === 1)) throw noSuchUpload(uploadId);
    return { bucket: owner, row, info: uploadFromRow(row) };
  }

  private createUpload(bucket: string, upload: MultipartUploadInfo): void {
    const { uploadId, key, ...info } = upload;
    this.run('INSERT INTO uploads(id,bucket,key,info) VALUES(?,?,?,?)', uploadId, this.bucket(bucket).id, keyBytes(key), JSON.stringify(info));
  }

  private publishPart(input: PublishPartInput): PartInfo {
    this.upload(input);
    const { partNumber, size, etag, checksums } = input.part;
    const previous = this.row('SELECT blob FROM parts WHERE upload=? AND number=?', input.uploadId, partNumber);
    if (previous) this.discard(String(previous.blob));
    const lastModified = Date.now();
    this.run('INSERT OR REPLACE INTO parts(upload,number,size,etag,modified,checksums,blob) VALUES(?,?,?,?,?,?,?)',
      input.uploadId, partNumber, size, etag, lastModified, checksums ? JSON.stringify(checksums) : null, this.adopt(input.blob));
    return { ...input.part, lastModified };
  }

  private abortUpload(address: UploadAddress): void {
    this.upload(address);
    this.discardUpload(address.uploadId);
  }

  /** The object a repeated completion request already created, if it is still there. */
  private completedObject(bucket: number, key: string, uploadId: string): ObjectVersion | undefined {
    const bytes = keyBytes(key);
    const reference = 'u:' + uploadId;
    const current = this.current(bucket, bytes);
    if (current?.blob === reference) return versionFromRow(current, true, key);
    const older = this.row(`SELECT ${objectColumns} FROM versions WHERE bucket=? AND key=? AND blob=?`, bucket, bytes, reference);
    return older && versionFromRow(older, false, key);
  }

  /**
   * Turns the uploaded parts into an object. The data stays where it is: the
   * parts become the segments of the object, so this takes the same short time
   * for a megabyte and for a terabyte.
   */
  private completeUpload(input: CompleteUploadInput): ObjectVersion {
    const { bucket, row, info } = this.upload(input, true);
    const stored = new Map(this.rows('SELECT number,size,etag,checksums,blob FROM parts WHERE upload=?', input.uploadId)
      .map((part) => [Number(part.number), part]));
    const algorithm = info.checksumAlgorithm ?? defaultChecksum;
    if (input.parts.some(({ partNumber }, index) => index > 0 && partNumber <= input.parts[index - 1]!.partNumber)) {
      throw new S3Error('InvalidPartOrder', 'The list of parts was not in ascending order. The parts list must be specified in order by part number.',
        { details: { UploadId: input.uploadId } });
    }
    const parts = input.parts.map((requested, index) => {
      const part = stored.get(requested.partNumber);
      const checksums = part?.checksums ? JSON.parse(String(part.checksums)) as Checksums : {};
      const mismatch = Object.entries(requested.checksums ?? {}).some(([name, value]) => checksums[name as ChecksumAlgorithm] !== value);
      if (!part || part.etag !== requested.etag || mismatch) {
        throw new S3Error('InvalidPart', 'One or more of the specified parts could not be found. The part may not have been uploaded, ' +
          "or the specified entity tag may not match the part's entity tag.", {
          details: { UploadId: input.uploadId, PartNumber: requested.partNumber, ETag: requested.etag },
        });
      }
      const size = Number(part.size);
      if (size < minimumPartBytes && index < input.parts.length - 1) {
        throw new S3Error('EntityTooSmall', 'Your proposed upload is smaller than the minimum allowed size', {
          details: { ProposedSize: size, MinSizeAllowed: minimumPartBytes, PartNumber: requested.partNumber, ETag: requested.etag },
        });
      }
      return { number: requested.partNumber, size, etag: requested.etag, checksum: checksums[algorithm] };
    });
    if (!parts.length) throw new S3Error('MalformedXML', 'At least one part must be specified');
    if (row.state === 1) {
      const existing = this.completedObject(bucket.id, input.key, input.uploadId);
      if (existing?.partCount === parts.length) return existing;
      throw noSuchUpload(input.uploadId);
    }
    this.assertConditions(bucket.id, input.key, input.conditions ?? {});
    const size = parts.reduce((total, part) => total + part.size, 0);
    if (input.expectedSize !== undefined && input.expectedSize !== size) {
      throw new S3Error('InvalidRequest', 'The provided \'x-amz-mp-object-size\' header value does not match what was computed.');
    }
    const { value, type } = this.uploadChecksum(input, info, algorithm, parts);
    const etag = createHash('md5').update(Buffer.from(parts.map((part) => part.etag).join(''), 'hex')).digest('hex') + '-' + parts.length;
    const used = new Set(parts.map((part) => part.number));
    for (const [number, part] of stored) {
      if (used.has(number)) continue;
      this.discard(String(part.blob));
      this.run('DELETE FROM parts WHERE upload=? AND number=?', input.uploadId, number);
    }
    let start = 0;
    for (const part of parts) {
      this.run('UPDATE parts SET start=? WHERE upload=? AND number=?', start, input.uploadId, part.number);
      start += part.size;
    }
    this.run('UPDATE uploads SET state=1 WHERE id=?', input.uploadId);
    const { uploadId: _uploadId, key: _key, initiatedAt: _at, initiator: _by, checksumAlgorithm: _alg, checksumType: _type,
      checksumRequested: _requested, ...attributes } = info;
    return this.announce(bucket, input.origin, this.publish(bucket, input.key, {
      attributes, marker: false, size, etag, blob: 'u:' + input.uploadId, partCount: parts.length,
      checksums: value === undefined ? undefined : { [algorithm]: value }, checksumType: value === undefined ? undefined : type,
    }));
  }

  private uploadChecksum(
    input: CompleteUploadInput, info: MultipartUploadInfo, algorithm: ChecksumAlgorithm,
    parts: readonly { size: number; checksum: string | undefined }[],
  ): { value: string | undefined; type: 'FULL_OBJECT' | 'COMPOSITE' } {
    const type = multipartChecksumType(algorithm, info.checksumType);
    if (input.checksumType && input.checksumType !== type) {
      throw new S3Error('InvalidRequest', 'The upload was created using a different checksum type. The complete request must use the same type.');
    }
    const supplied = input.checksum;
    if (supplied && supplied.algorithm !== algorithm) {
      throw new S3Error('InvalidRequest', 'The upload was created using a different checksum algorithm. The complete request must use the same algorithm.');
    }
    if (parts.some((part) => part.checksum === undefined)) return { value: undefined, type };
    const complete = parts as readonly { size: number; checksum: string }[];
    let value: string;
    if (type === 'FULL_OBJECT' && isCombinable(algorithm)) value = combineChecksums(algorithm, complete);
    else {
      const checksum = createChecksum(algorithm);
      for (const part of complete) checksum.update(Buffer.from(part.checksum, 'base64'));
      value = checksum.digest().toString('base64') + '-' + parts.length;
    }
    if (supplied && supplied.value !== value && supplied.value + '-' + parts.length !== value) {
      throw new S3Error('BadDigest', `The ${algorithm} you specified did not match the calculated checksum.`);
    }
    return { value, type };
  }

  // Documents and housekeeping

  private putDocument({ kind, name, value, revision }: { kind: string; name: string; value: string; revision?: number }): number {
    const current = this.row('SELECT revision FROM documents WHERE kind=? AND name=?', kind, name);
    if (revision !== undefined && Number(current?.revision ?? 0) !== revision) {
      throw new S3Error('OperationAborted', 'A conflicting conditional operation is currently in progress against this resource. Try again.');
    }
    const next = nextSequence(Number(current?.revision ?? 0));
    this.run('INSERT OR REPLACE INTO documents(kind,name,revision,value) VALUES(?,?,?,?)', kind, name, next, value);
    return next;
  }

  private recover(instance: string): void {
    this.run('INSERT OR IGNORE INTO garbage(file) SELECT file FROM pending WHERE instance=?', instance);
    this.run('DELETE FROM pending WHERE instance=?', instance);
    this.run('DELETE FROM leases WHERE instance=?', instance);
  }
}
