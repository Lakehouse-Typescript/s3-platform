import { join } from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';
import {
  bucketFromRow, idSequence, keyBytes, keyString, noSuchBucket, noSuchKey, noSuchUpload, noSuchVersion, nullVersion, prefixEnd,
  sequenceSlack, uploadFromRow, versionFromRow, versionSequence, type Row,
} from './records.js';
import { crcRowBlocks, identitiesDocument, metadataFile } from './schema.js';
import type { Checksums } from '../protocol/checksums.js';
import type {
  BucketInfo, BucketUsage, ListEntry, ListObjectsInput, ListPage, ListUploadsInput, ListVersionsInput, MultipartUploadInfo,
  ObjectAddress, ObjectRead, ObjectVersion, PartInfo, UploadAddress,
} from './types.js';

export interface LocatedObject {
  readonly info: ObjectVersion;
  readonly blob: string | null;
  /** Whether the data has CRCs of its blocks. This comes from the same lookup, so removing the object meanwhile cannot hide it. */
  readonly crcs: boolean;
}

export interface Segment {
  readonly number: number;
  readonly size: number;
  readonly start: number;
  readonly etag: string;
  readonly blob: string;
  readonly checksums?: Checksums;
  /** Whether the data of the part had CRCs of its blocks when it was looked up. */
  readonly crcs: boolean;
}

interface CachedBucket { readonly id: number; readonly revision: number; readonly info: BucketInfo }

/** A column that says whether the data of a row has CRCs of its blocks. */
const hasCrcs = (table: string) => `EXISTS (SELECT 1 FROM crcs WHERE crcs.blob=${table}.blob) AS has_crcs`;

function located(row: Row, latest: boolean, key: string): LocatedObject {
  return { info: versionFromRow(row, latest, key), blob: row.blob as string | null, crcs: row.has_crcs === 1 };
}

/** Rows of one common prefix to step over before seeking past all of it. */
const rowsBeforeSeek = 16;

/** Lock-free reads of the metadata database. Every statement sees all writes that were acknowledged before it. */
export class MetadataReader {
  private readonly db: DatabaseSync;
  private readonly statements = new Map<string, StatementSync>();
  private readonly buckets = new Map<string, CachedBucket>();

  constructor(directory: string) {
    this.db = new DatabaseSync(join(directory, metadataFile), { readOnly: true });
    this.db.exec('PRAGMA busy_timeout=30000; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-65536; PRAGMA query_only=ON;');
  }

  close(): void { this.db.close(); }

  private sql(text: string): StatementSync {
    let statement = this.statements.get(text);
    if (!statement) this.statements.set(text, statement = this.db.prepare(text));
    return statement;
  }

  private row(text: string, ...values: SQLInputValue[]): Row | undefined { return this.sql(text).get(...values) as Row | undefined; }
  private rows(text: string, ...values: SQLInputValue[]): Row[] { return this.sql(text).all(...values) as Row[]; }

  /** The CRC-32 of every block of the file behind a reference, if they are known. */
  allCrcs(blob: string): Uint8Array | undefined {
    const rows = this.rows('SELECT data FROM crcs WHERE blob=? ORDER BY first', blob);
    return rows.length ? Buffer.concat(rows.map(({ data }) => data as Uint8Array)) : undefined;
  }

  /** The number of blocks of the data behind a reference that have CRCs, if they are known. */
  crcBlocks(blob: string): number | undefined {
    const row = this.row('SELECT first, length(data) AS bytes FROM crcs WHERE blob=? ORDER BY first DESC LIMIT 1', blob);
    return row ? Number(row.first) + Number(row.bytes) / 4 : undefined;
  }

  /** Files with CRCs, in the order of their names, up to the one called until. */
  crcFiles(after: string, limit: number, until: string): string[] {
    return this.rows('SELECT DISTINCT blob FROM crcs WHERE blob>? AND blob<=? ORDER BY blob LIMIT ?', 'f:' + after, 'f:' + until, limit).map(({ blob }) => String(blob).slice(2));
  }

  /** The last file with CRCs in the order of names. */
  lastCrcFile(): string | undefined {
    // ';' follows ':'.
    const blob = this.row("SELECT max(blob) AS blob FROM crcs WHERE blob>'f:' AND blob<'f;'")?.blob;
    return typeof blob === 'string' ? blob.slice(2) : undefined;
  }

  /** Names of the objects and parts whose data a reference is, for messages. Looks at every object, so only the thread for listings asks. */
  owners(blob: string): string[] {
    const rows = this.rows(`SELECT key, NULL AS number FROM objects WHERE blob=?1 UNION ALL SELECT key, NULL FROM versions WHERE blob=?1
      UNION ALL SELECT uploads.key, parts.number FROM parts JOIN uploads ON uploads.id=parts.upload WHERE parts.blob=?1 LIMIT 3`, blob);
    return rows.map(({ key, number }) => {
      const name = JSON.stringify(Buffer.from(key as Uint8Array).toString('utf8'));
      return number === null ? name : `part ${String(number)} of ${name}`;
    });
  }

  /** The CRC-32 of the blocks first to last of the data behind a reference, four bytes each. Undefined if some of them are not known. */
  blockCrcs(blob: string, first: number, last: number): Uint8Array | undefined {
    const rows = this.rows('SELECT first,data FROM crcs WHERE blob=? AND first>? AND first<=? ORDER BY first', blob, first - crcRowBlocks, last);
    const result = Buffer.allocUnsafe((last - first + 1) * 4);
    let next = first;
    for (const row of rows) {
      const start = Number(row.first);
      const data = row.data as Uint8Array;
      if (start > next) return;
      const from = (next - start) * 4;
      const to = Math.min(data.byteLength, (last + 1 - start) * 4);
      if (to > from) { result.set(data.subarray(from, to), (next - first) * 4); next += (to - from) / 4; }
    }
    return next > last ? result : undefined;
  }

  /** Runs several statements against one state of the database, so a concurrent change is seen entirely or not at all. */
  snapshot<T>(action: () => T): T {
    this.db.exec('BEGIN');
    try { return action(); } finally { this.db.exec('COMMIT'); }
  }

  private bucketEntry(name: string): CachedBucket {
    const head = this.row('SELECT id,revision FROM buckets WHERE name=?', name);
    if (!head) { this.buckets.delete(name); throw noSuchBucket(name); }
    const cached = this.buckets.get(name);
    if (cached && cached.id === head.id && cached.revision === head.revision) return cached;
    const row = this.row('SELECT * FROM buckets WHERE name=?', name);
    if (!row) throw noSuchBucket(name);
    const entry = { id: Number(row.id), revision: Number(row.revision), info: bucketFromRow(row) };
    if (this.buckets.size >= 10_000) this.buckets.clear();
    this.buckets.set(name, entry);
    return entry;
  }

  /** Whether there are parts of a deleted object that nobody reads any more. */
  abandonedUploads(): boolean {
    return this.row('SELECT 1 FROM uploads WHERE state=2 AND NOT EXISTS (SELECT 1 FROM leases WHERE leases.upload=uploads.id) LIMIT 1') !== undefined;
  }

  bucket(name: string): BucketInfo { return this.bucketEntry(name).info; }

  listBuckets(input: { owner?: string; prefix?: string; after?: string; limit?: number }): BucketInfo[] {
    const lower = input.prefix ?? '';
    const upper = lower === '' ? null : prefixEnd(Buffer.from(lower));
    return this.rows(`SELECT * FROM buckets WHERE name>=? AND name>? AND (? IS NULL OR name<?) AND (? IS NULL OR owner=?) ORDER BY name LIMIT ?`,
      lower, input.after ?? '', upper?.toString() ?? null, upper?.toString() ?? null, input.owner ?? null, input.owner ?? null,
      input.limit ?? -1).map(bucketFromRow);
  }

  usage(name: string): BucketUsage {
    const row = this.row('SELECT objects,bytes FROM usage WHERE bucket=?', this.bucketEntry(name).id);
    return { objects: Number(row?.objects ?? 0), bytes: Number(row?.bytes ?? 0) };
  }

  object(address: ObjectRead): LocatedObject {
    if (!address.includeParts) return address.versionId === undefined ? this.locate(address) : this.snapshot(() => this.locate(address));
    // A null version can be overwritten between statements, even with an explicit version ID.
    return this.snapshot(() => {
      const located = this.locate(address);
      if (!located.blob?.startsWith('u:')) return located;
      const parts = this.segments(located.blob.slice(2)).map(({ number, size, start, etag, checksums }) =>
        ({ partNumber: number, size, offset: start, etag, ...(checksums ? { checksums } : {}) }));
      return { ...located, info: { ...located.info, parts } };
    });
  }

  private locate({ bucket, key, versionId }: ObjectAddress): LocatedObject {
    const { id } = this.bucketEntry(bucket);
    const bytes = keyBytes(key);
    const current = this.row(`SELECT *, ${hasCrcs('objects')} FROM objects WHERE bucket=? AND key=?`, id, bytes);
    if (versionId === undefined) {
      if (!current) throw noSuchKey(key);
      return located(current, true, key);
    }
    const sequence = versionId === nullVersion ? undefined : versionSequence(versionId);
    if (current && (current.version ?? nullVersion) === versionId) return located(current, true, key);
    const row = current && (sequence === undefined
      ? this.row(`SELECT *, ${hasCrcs('versions')} FROM versions WHERE bucket=? AND key=? AND version IS NULL`, id, bytes)
      : this.row(`SELECT *, ${hasCrcs('versions')} FROM versions WHERE bucket=? AND key=? AND seq BETWEEN ? AND ? AND version=?`, id, bytes, sequence - sequenceSlack, sequence, versionId));
    if (!row || (row.version ?? nullVersion) !== versionId) throw noSuchVersion(key, versionId);
    return located(row, false, key);
  }

  inlineData(id: number): Uint8Array | undefined {
    const data = this.row('SELECT data FROM inline_blobs WHERE id=?', id)?.data as Uint8Array | undefined;
    return data && Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  }

  /** The parts of a completed upload that overlap a byte range. */
  segments(upload: string, start = 0, end = Number.MAX_SAFE_INTEGER): Segment[] {
    const first = this.row('SELECT start FROM parts WHERE upload=? AND start<=? ORDER BY start DESC LIMIT 1', upload, start);
    if (!first) return [];
    return this.rows(`SELECT number,size,start,etag,blob,checksums,${hasCrcs('parts')} FROM parts WHERE upload=? AND start>=? AND start<? ORDER BY start,number`,
      upload, first.start!, end).map((row) => ({
      number: Number(row.number), size: Number(row.size), start: Number(row.start), etag: String(row.etag), blob: String(row.blob),
      ...(row.checksums ? { checksums: JSON.parse(String(row.checksums)) as Checksums } : {}), crcs: row.has_crcs === 1,
    }));
  }

  upload({ bucket, key, uploadId }: UploadAddress, completed = false): MultipartUploadInfo {
    const { id } = this.bucketEntry(bucket);
    const row = this.row('SELECT id,key,info FROM uploads WHERE id=? AND bucket=? AND key=? AND state<=?', uploadId, id, keyBytes(key), completed ? 1 : 0);
    if (!row) throw noSuchUpload(uploadId);
    return uploadFromRow(row);
  }

  parts(address: UploadAddress, after: number, limit: number): { parts: PartInfo[]; truncated: boolean } {
    this.upload(address);
    const rows = this.rows('SELECT number,size,etag,modified,checksums FROM parts WHERE upload=? AND number>? ORDER BY number LIMIT ?',
      address.uploadId, after, limit + 1);
    return {
      truncated: rows.length > limit,
      parts: rows.slice(0, limit).map((row) => ({
        partNumber: Number(row.number), size: Number(row.size), etag: String(row.etag), lastModified: Number(row.modified),
        ...(row.checksums ? { checksums: JSON.parse(String(row.checksums)) as Checksums } : {}),
      })),
    };
  }

  /** Processes that have notes in the database, whether or not they still run. */
  instances(): string[] {
    // Those with a colon stand for a time in which another node sent files.
    return this.rows('SELECT instance FROM pending UNION SELECT instance FROM leases').map((row) => String(row.instance)).filter((instance) => !instance.includes(':'));
  }

  /** Files that this node of a cluster still has to fetch. */
  missingFiles(after: string, limit: number): string[] {
    return this.rows('SELECT file FROM missing WHERE file>? ORDER BY file LIMIT ?', after, limit).map((row) => String(row.file));
  }
  isMissing(file: string): boolean { return this.row('SELECT 1 FROM missing WHERE file=?', file) !== undefined; }
  missingCount(): number { return Number(this.row('SELECT count(*) AS count FROM missing')!.count); }

  document(kind: string, name: string): { value: string; revision: number } | undefined {
    const row = this.row('SELECT value,revision FROM documents WHERE kind=? AND name=?', kind, name);
    return row && { value: String(row.value), revision: Number(row.revision) };
  }

  /** Asked for with each request. SQLite would read all of the document to compare its key, and does not have to with the index. */
  identitiesRevision(): number {
    const [kind, name] = identitiesDocument;
    return Number(this.row(`SELECT revision FROM documents INDEXED BY identities WHERE kind='${kind}' AND name=?`, name)?.revision ?? 0);
  }

  documentKinds(prefix: string): string[] {
    const kinds: string[] = [];
    // One step for each kind, however many documents it has.
    for (let last = prefix; ;) {
      const next = this.row('SELECT min(kind) AS kind FROM documents WHERE kind>?', last)?.kind;
      if (typeof next !== 'string' || !next.startsWith(prefix)) return kinds;
      kinds.push(last = next);
    }
  }

  documentCount(kind: string): number { return Number(this.row('SELECT count(*) AS count FROM documents WHERE kind=?', kind)!.count); }

  documents(kind: string, limit = -1, after = ''): { name: string; value: string; revision: number }[] {
    return this.rows('SELECT name,value,revision FROM documents WHERE kind=? AND name>? ORDER BY name LIMIT ?', kind, after, limit)
      .map((row) => ({ name: String(row.name), value: String(row.value), revision: Number(row.revision) }));
  }

  /**
   * Walks rows in key order and rolls keys up into common prefixes. When a
   * prefix covers many keys it seeks past them, so the cost follows the size
   * of the page and not the number of keys below each prefix.
   */
  private page<T>(
    input: { prefix?: string; delimiter?: string; limit: number }, after: string | undefined,
    scan: (from: Buffer, exclusive: boolean, upper: Buffer | null) => Iterable<Row>, convert: (row: Row, key: string) => T | undefined,
  ): ListPage<T> {
    const prefix = input.prefix ?? '';
    const delimiter = input.delimiter ?? '';
    const lower = keyBytes(prefix);
    const upper = prefixEnd(lower);
    const entries: ListEntry<T>[] = [];
    if (input.limit <= 0) return { entries, truncated: false };
    const rollUp = (key: string): string | undefined => {
      const at = delimiter === '' ? -1 : key.indexOf(delimiter, prefix.length);
      return at < 0 ? undefined : key.slice(0, at + delimiter.length);
    };
    let from: Buffer | null = lower;
    let exclusive = false;
    if (after !== undefined && after !== '') {
      const bytes = keyBytes(after);
      if (Buffer.compare(bytes, lower) >= 0) {
        // A marker inside a common prefix means that the prefix was already returned.
        const group = after.startsWith(prefix) ? rollUp(after) : undefined;
        from = group === undefined ? bytes : prefixEnd(keyBytes(group));
        exclusive = group === undefined;
      }
    }
    while (from) {
      let group: string | undefined;
      let skipped = 0;
      let next: Buffer | null = null;
      for (const row of scan(from, exclusive, upper)) {
        const key = keyString(row.key!);
        if (group !== undefined && key.startsWith(group)) {
          if (++skipped < rowsBeforeSeek) continue;
          next = prefixEnd(keyBytes(group));
          break;
        }
        const item = convert(row, key);
        if (item === undefined) continue;
        const full = entries.length === input.limit;
        if (full) return { entries, truncated: true };
        const rolled = rollUp(key);
        if (rolled === undefined) entries.push({ item });
        else { entries.push({ prefix: rolled }); group = rolled; skipped = 0; }
      }
      from = next;
      exclusive = false;
    }
    return { entries, truncated: false };
  }

  listObjects(input: ListObjectsInput): ListPage<ObjectVersion> {
    const { id } = this.bucketEntry(input.bucket);
    return this.page(input, input.after,
      (from, exclusive, upper) => this.sql(`SELECT * FROM objects WHERE bucket=? AND key${exclusive ? '>' : '>='}?${
        upper ? ' AND key<?' : ''} ORDER BY key`).iterate(id, from, ...(upper ? [upper] : [])) as Iterable<Row>,
      (row, key) => row.marker === 1 ? undefined : versionFromRow(row, true, key));
  }

  listVersions(input: ListVersionsInput): ListPage<ObjectVersion> {
    const { id } = this.bucketEntry(input.bucket);
    const { keyMarker, versionIdMarker } = input;
    const scan = (from: Buffer, exclusive: boolean, upper: Buffer | null) => {
      const range = `bucket=? AND key${exclusive ? '>' : '>='}?${upper ? ' AND key<?' : ''}`;
      const values = [id, from, ...(upper ? [upper] : [])];
      return this.sql(`SELECT *,1 AS latest FROM objects WHERE ${range} UNION ALL SELECT *,0 FROM versions WHERE ${range} ORDER BY key,seq DESC`)
        .iterate(...values, ...values) as Iterable<Row>;
    };
    const convert = (row: Row, key: string) => versionFromRow(row, row.latest === 1, key);
    if (keyMarker === undefined || !versionIdMarker) return this.page(input, keyMarker, scan, convert);
    // Finish the versions of the marker key first, then continue with the keys after it.
    const bytes = keyBytes(keyMarker);
    const known = versionIdMarker === nullVersion ? undefined : versionSequence(versionIdMarker);
    const sequence = known === undefined
      ? this.row(`SELECT seq FROM objects WHERE bucket=? AND key=? AND version IS NULL
          UNION ALL SELECT seq FROM versions WHERE bucket=? AND key=? AND version IS NULL`, id, bytes, id, bytes)?.seq
      // The marker may be gone by now. Its ID still tells where it was.
      : this.row(`SELECT seq FROM objects WHERE bucket=? AND key=? AND version=?
          UNION ALL SELECT seq FROM versions WHERE bucket=? AND key=? AND seq BETWEEN ? AND ? AND version=?`,
      id, bytes, versionIdMarker, id, bytes, known - sequenceSlack, known, versionIdMarker)?.seq ?? known;
    const rest = sequence === undefined || !keyMarker.startsWith(input.prefix ?? '') ? [] : this.rows(
      `SELECT * FROM versions WHERE bucket=? AND key=? AND seq<? ORDER BY seq DESC LIMIT ?`, id, bytes, sequence, input.limit + 1);
    const entries: ListEntry<ObjectVersion>[] = rest.slice(0, input.limit).map((row) => ({ item: versionFromRow(row, false, keyMarker) }));
    if (rest.length > input.limit) return { entries, truncated: true };
    if (entries.length === input.limit) {
      const more = this.page({ ...input, limit: 1 }, keyMarker, scan, convert);
      return { entries, truncated: more.entries.length > 0 };
    }
    const page = this.page({ ...input, limit: input.limit - entries.length }, keyMarker, scan, convert);
    return { entries: [...entries, ...page.entries], truncated: page.truncated };
  }

  listUploads(input: ListUploadsInput): ListPage<MultipartUploadInfo> {
    const { id } = this.bucketEntry(input.bucket);
    const { keyMarker, uploadIdMarker } = input;
    const scan = (from: Buffer, exclusive: boolean, upper: Buffer | null) =>
      this.sql(`SELECT id,key,info FROM uploads WHERE bucket=? AND state=0 AND key${exclusive ? '>' : '>='}?${
        upper ? ' AND key<?' : ''} ORDER BY key,id`).iterate(id, from, ...(upper ? [upper] : [])) as Iterable<Row>;
    const convert = (row: Row) => uploadFromRow(row);
    if (keyMarker === undefined || !uploadIdMarker) return this.page(input, keyMarker, scan, convert);
    const rest = idSequence(uploadIdMarker) === undefined ? [] : this.rows(
      'SELECT id,key,info FROM uploads WHERE bucket=? AND state=0 AND key=? AND id>? ORDER BY id LIMIT ?',
      id, keyBytes(keyMarker), uploadIdMarker, input.limit + 1);
    const entries: ListEntry<MultipartUploadInfo>[] = rest.slice(0, input.limit).map((row) => ({ item: uploadFromRow(row) }));
    if (rest.length > input.limit) return { entries, truncated: true };
    if (entries.length === input.limit) {
      return { entries, truncated: this.page({ ...input, limit: 1 }, keyMarker, scan, convert).entries.length > 0 };
    }
    const page = this.page({ ...input, limit: input.limit - entries.length }, keyMarker, scan, convert);
    return { entries: [...entries, ...page.entries], truncated: page.truncated };
  }

  /** Every file that metadata refers to, for consistency checks. */
  *references(): Generator<{ readonly file: string; readonly size: number }> {
    for (const row of this.db.prepare(`SELECT blob,size FROM objects WHERE blob LIKE 'f:%' UNION ALL SELECT blob,size FROM versions WHERE blob LIKE 'f:%'
      UNION ALL SELECT blob,size FROM parts WHERE blob LIKE 'f:%'`).iterate() as Iterable<Row>) {
      yield { file: String(row.blob).slice(2), size: Number(row.size) };
    }
  }

  /** Files that are being written or waiting to be removed. */
  transientFiles(): Set<string> {
    return new Set(this.rows('SELECT file FROM pending UNION ALL SELECT file FROM garbage').map((row) => String(row.file)));
  }

  bucketNames(): string[] { return this.rows('SELECT name FROM buckets ORDER BY name').map((row) => String(row.name)); }
}
