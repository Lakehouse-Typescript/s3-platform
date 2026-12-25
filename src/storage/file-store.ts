import { createHmac, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, open, readdir, realpath, stat } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { dirname, join, resolve } from 'node:path';
import { logFile } from '../cluster/log.js';
import { ClusterNode } from '../cluster/node.js';
import type { ClusterConfiguration } from '../cluster/transport.js';
import { sealBuffer, sealedSize } from '../crypto/sealed-stream.js';
import { objectBody, type ObjectBody } from '../protocol/body.js';
import { createChecksum, multipartChecksumType, type ChecksumAlgorithm, type Checksums } from '../protocol/checksums.js';
import { digestStream } from '../protocol/digest-stream.js';
import { S3Error } from '../protocol/errors.js';
import {
  BlobFiles, BlockCrcs, blockBytes, blocksOf, CrcWindows, crcWindowBlocks, InlineSource, isLocal, isMissing, readPlain, readSealed, type BlobSource,
  type BlobWriter, type BlockCheck,
} from './blob-files.js';
import { blockCrcs } from './block-check.js';
import { Claim, InstanceLock } from './instance-lock.js';
import { MetadataReader, type LocatedObject, type Segment } from './reader.js';
import { idSequence, nextSequence, sequencedId, type StagedBlob } from './records.js';
import { readBuffers } from './read-buffers.js';
import { replicationTargets, scanKind, type ReplicationResult, type ReplicationScan } from './replication.js';
import { identitiesDocument, sessionSecretDocument } from './schema.js';
import { ThreadClient } from './thread-client.js';
import type {
  BucketChange, BucketInfo, BucketUsage, ByteRange, CompleteUploadInput, CopyDataInput, CreateBucketInput, CreateUploadInput,
  DeleteObjectInput, DeleteObjectResult, ListObjectsInput, ListPage, ListUploadsInput, ListVersionsInput, MultipartUploadInfo,
  NewObjectAttributes, ObjectAddress, ObjectAttributes, ObjectChange, ObjectPart, ObjectStore, ObjectVersion, OpenObject, PartInfo, PutObjectInput, UpdateObjectOptions, UploadAddress,
} from './types.js';
import { restoreError, type ExistingVersions, type SerializedError, type WriterArgs, type WriterOperation, type WriterResult } from './writer-protocol.js';

const recycle = (piece: Uint8Array): void => { readBuffers.give(piece); };
const defaultChecksum: ChecksumAlgorithm = 'crc64nvme';
/** Objects up to this size live inside the database, so writing one costs a share of a single disk flush. */
const defaultInlineBytes = 65_536;
/** Multipart objects with more parts than this in the requested range take a lease instead of opening every file. */
const maxOpenSegments = 16;
/** Objects in the database larger than this have CRCs of blocks, so that a range of one is checked without all of it. */
const inlineCrcBytes = 1024 * 1024;
/** After a repair of a file has failed, others wait this long. */
const repairPauseMs = 60_000;
/** Repairs and examinations of files that run at once. Up to the second number wait, and the scrub waits while that many do. */
const [repairsAtOnce, queuedRepairs] = [2, 100];
/** The scrub reads files in pieces of this size, a multiple of the size of a block. */
const scrubBytes = 512 * 1024;

/** Settings of a file store. */
export interface FileObjectStoreOptions {
  readonly directory: string;
  /** Largest object kept inside the database. */
  readonly inlineBytes?: number;
  /** Makes this server a node of a cluster, whose nodes all have the same objects. Only the one that leads can write. */
  readonly cluster?: ClusterConfiguration;
  /** Opens the directory of a node of a cluster just to look at it. */
  readonly inspect?: boolean;
  readonly onError?: (error: unknown) => void;
}

/** What verify found. */
export interface VerificationReport {
  readonly objects: number;
  readonly bytes: number;
  /** Objects whose data is missing, truncated or does not match its checksum. */
  readonly damaged: readonly { readonly bucket: string; readonly key: string; readonly versionId: string; readonly reason: string }[];
  /** Files that no metadata refers to. */
  readonly orphans: readonly string[];
}

async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, 'r');
  try { await directory.sync(); } finally { await directory.close(); }
}

/** The entity tag. For keys that the server does not hold it must not reveal the MD5 of the content. */
function entityTag(md5: string, attributes: Pick<ObjectAttributes, 'encryption'>, dataKey: Uint8Array | undefined): string {
  if (!dataKey || !attributes.encryption || attributes.encryption.algorithm === 'AES256') return md5;
  return createHmac('sha256', dataKey).update(md5).digest('hex').slice(0, 32);
}

function attributesOnly(input: NewObjectAttributes): ObjectAttributes {
  const { metadata, owner, storageClass, tags, acl, retention, legalHold, encryption } = input;
  return {
    metadata: { userMetadata: {}, ...metadata }, owner, ...(storageClass === undefined ? {} : { storageClass }), ...(tags && Object.keys(tags).length ? { tags } : {}),
    ...(acl ? { acl } : {}), ...(retention ? { retention } : {}), ...(legalHold ? { legalHold } : {}), ...(encryption ? { encryption } : {}),
  };
}

/** Stores objects durably in a local directory. Create it with FileObjectStore.open. */
export class FileObjectStore implements ObjectStore {
  private garbageFlight: Promise<number> | undefined;
  private garbageWanted = false;
  /** Files that this node of a cluster is reading, with the number of readers. */
  private readonly reading = new Map<string, number>();
  private recoveryFlight: Promise<void> | undefined;
  private recoveryTimer: NodeJS.Timeout | undefined;
  private closeFlight: Promise<void> | undefined;
  private closing = false;
  /** Damaged files that this node of a cluster replaces with copies of others. */
  private readonly repairs = new Map<string, Promise<void>>();
  /** Files that are being compared with their CRCs, because their data did not decrypt. */
  private readonly checking = new Map<string, Promise<void>>();
  /** Ends repairs and checks when the store closes. */
  private readonly stopping = new AbortController();
  /** When repairs of files failed, recently. */
  private readonly failedRepairs = new Map<string, number>();
  /** Repairs and examinations that run now, and those that wait for one of them to end. */
  private repairing = 0;
  private readonly waitingRepairs: (() => void)[] = [];
  /** Garbage that could not be removed while it was in use. */
  private readonly heldBack = new Set<string>();
  private scrubbedBytes = 0;
  private damagedFiles = 0;
  private repairedFiles = 0;
  /** The data file behind an opened object, for copies that never pass through this process. */
  private readonly fileOf = new WeakMap<OpenObject, { readonly file: string; readonly crcs: boolean }>();

  private constructor(
    readonly directory: string,
    private readonly writer: ThreadClient,
    private readonly scanner: ThreadClient,
    private readonly reader: MetadataReader,
    private readonly files: BlobFiles,
    private readonly instance: InstanceLock,
    private readonly inlineBytes: number,
    private readonly onError: ((error: unknown) => void) | undefined,
    readonly cluster: ClusterNode | undefined,
    /** Whether somebody else looks after the directory. */
    private readonly inspecting: boolean,
  ) {}

  static async open(options: FileObjectStoreOptions): Promise<FileObjectStore> {
    if (!options.directory) throw new TypeError('A storage directory is required');
    const inlineBytes = options.inlineBytes ?? defaultInlineBytes;
    if (!Number.isSafeInteger(inlineBytes) || inlineBytes < 0 || inlineBytes > 16 * 1024 ** 2) throw new TypeError('Invalid inline object size');
    const requested = resolve(options.directory);
    await mkdir(requested, { recursive: true, mode: 0o700 });
    const directory = await realpath(requested);
    for (const name of ['blobs', 'instances']) await mkdir(join(directory, name), { recursive: true, mode: 0o700 });
    await syncDirectory(directory);
    await syncDirectory(dirname(directory));
    const { cluster } = options;
    const inspecting = !cluster && existsSync(join(directory, logFile));
    if (inspecting && !options.inspect) throw new Error(`${directory} belongs to a node of a cluster. Start it with the options for the cluster`);
    let node: ClusterNode | undefined;
    const writer = cluster
      ? new ThreadClient('../cluster/writer-thread.js', { directory, name: cluster.name, nodes: Object.keys(cluster.nodes) }, (notice) => { node?.notice(notice); })
      : new ThreadClient('./writer-thread.js', { directory });
    let scanner: ThreadClient | undefined;
    let instance: InstanceLock | undefined;
    try {
      await writer.ready;
      scanner = new ThreadClient('./reader-thread.js', { directory });
      await scanner.ready;
      const lock = instance = InstanceLock.acquire(join(directory, 'instances'));
      const reader = new MetadataReader(directory);
      node = cluster && new ClusterNode({
        configuration: cluster, directory, writer, files: () => files, onGarbage: () => { store.scheduleGarbage(); }, onError: (error) => { store.report(error); },
        resync: (bucket) => store.replicateAgain(bucket), verify: (file) => store.verifyFetched(file), missing: { list: (after, limit) => reader.missingFiles(after, limit), has: (file) => reader.isMissing(file) }, settled: async () => { await store.garbageFlight?.catch(() => {}); },
      });
      const files = new BlobFiles(join(directory, 'blobs'), {
        reserve: async (file) => { await writer.call('reserve', { file, instance: lock.id }); },
        release: async (file) => { await writer.call('release', { file }); store.scheduleGarbage(); },
      }, node);
      const store: FileObjectStore = new FileObjectStore(directory, writer, scanner, reader, files, instance, inlineBytes, options.onError, node, inspecting);
      if (inspecting) return store;
      await store.recover();
      await store.collectGarbage();
      store.recoveryTimer = setInterval(() => store.scheduleRecovery(), 60_000);
      store.recoveryTimer.unref();
      await node?.start();
      return store;
    } catch (error) {
      await node?.close();
      instance?.release();
      await scanner?.call('close', undefined).catch(() => {});
      await writer.call('close', undefined).catch(() => {});
      throw error;
    }
  }

  private write<K extends WriterOperation>(operation: K, args: WriterArgs<K>): Promise<WriterResult<K>> {
    // Other nodes keep a file only until somebody else leads.
    const term = args && typeof args === 'object' && 'blob' in args && 'file' in args.blob ? args.blob.term : undefined;
    return this.writer.call(operation, args, term) as Promise<WriterResult<K>>;
  }

  private report(error: unknown): void {
    try { this.onError?.(error); } catch { /* Background work continues independently. */ }
  }

  /** Resolves when the store has broken down, so that only a new start can help. */
  async breakdown(): Promise<Error> {
    const error = await this.writer.stopped;
    return this.closing ? new Promise(() => {}) : error;
  }

  // Recovery and garbage collection

  private async recover(): Promise<void> {
    const directory = join(this.directory, 'instances');
    // Every process locks its file before it writes to the database, but after a power failure the file may be missing.
    const vanished = this.reader.instances().filter((instance) => !InstanceLock.exists(directory, instance));
    for (const instance of vanished) await this.write('recover', { instance });
    for (const { id, remove } of InstanceLock.abandoned(directory, this.instance.id)) {
      await this.write('recover', { instance: id });
      remove();
    }
  }

  private scheduleRecovery(): void {
    if (this.closing || this.recoveryFlight) return;
    const flight = (async () => { await this.recover(); await this.collectGarbage(); })()
      .catch((error: unknown) => this.report(error))
      .finally(() => { this.recoveryFlight = undefined; });
    this.recoveryFlight = flight;
  }

  private scheduleGarbage(): void {
    if (this.closing || this.inspecting) return;
    this.garbageWanted = true;
    if (this.garbageFlight) return;
    void this.collectGarbage().catch((error: unknown) => this.report(error));
  }

  /** Removes files that no object refers to. Returns how many were removed. */
  collectGarbage(): Promise<number> {
    if (this.garbageFlight) return this.garbageFlight;
    const flight = (async () => {
      let removed = 0;
      for (;;) {
        this.garbageWanted = false;
        while (this.reader.abandonedUploads() && (!this.cluster || this.cluster.leads && !this.closing)) await this.write('dropUploads', undefined);
        const found = await this.write('garbage', { limit: 512 + this.reading.size });
        const kept = found.filter((file) => this.reading.has(file));
        for (const file of kept) this.heldBack.add(file);
        const files = found.filter((file) => !kept.includes(file));
        if (files.length) await this.files.remove(files);
        if (found.length) await this.write('forget', { files, kept });
        removed += files.length;
        if (!files.length && !this.garbageWanted) return removed;
      }
    })().finally(() => { this.garbageFlight = undefined; });
    this.garbageFlight = flight;
    return flight;
  }

  // Buckets

  async listBuckets(input: { readonly owner?: string; readonly prefix?: string; readonly after?: string; readonly limit?: number } = {}): Promise<readonly BucketInfo[]> {
    return this.reader.listBuckets(input);
  }
  createBucket(input: CreateBucketInput): Promise<BucketInfo> { return this.write('createBucket', input); }
  async getBucket(bucket: string): Promise<BucketInfo> { return this.reader.bucket(bucket); }
  updateBucket(bucket: string, change: BucketChange): Promise<void> { return this.write('updateBucket', { bucket, change }); }
  async deleteBucket(bucket: string): Promise<void> {
    await this.write('deleteBucket', { bucket });
    this.scheduleGarbage();
  }
  async bucketUsage(bucket: string): Promise<BucketUsage> { return this.reader.usage(bucket); }

  // Listings

  listObjects(input: ListObjectsInput): Promise<ListPage<ObjectVersion>> {
    return this.scanner.call('listObjects', input) as Promise<ListPage<ObjectVersion>>;
  }
  listVersions(input: ListVersionsInput): Promise<ListPage<ObjectVersion>> {
    return this.scanner.call('listVersions', input) as Promise<ListPage<ObjectVersion>>;
  }
  listUploads(input: ListUploadsInput): Promise<ListPage<MultipartUploadInfo>> {
    return this.scanner.call('listUploads', input) as Promise<ListPage<MultipartUploadInfo>>;
  }

  // Reads

  async getObject(address: ObjectAddress): Promise<ObjectVersion> { return this.reader.object(address).info; }

  async objectParts(address: ObjectAddress): Promise<readonly ObjectPart[]> {
    const { blob } = this.reader.object(address);
    if (!blob?.startsWith('u:')) return [];
    return this.reader.segments(blob.slice(2)).map(({ number, size, start, etag, checksums }) =>
      ({ partNumber: number, size, offset: start, etag, ...(checksums ? { checksums } : {}) }));
  }

  private async source(blob: string): Promise<BlobSource | undefined> {
    if (blob.startsWith('i:')) {
      const data = this.reader.inlineData(Number(blob.slice(2)));
      return data && new InlineSource(data);
    }
    try { return await this.files.open(blob.slice(2)); }
    catch (error) { if (isMissing(error)) return this.cluster?.source(blob.slice(2)); throw error; }
  }

  async openObject(address: ObjectAddress): Promise<OpenObject> {
    // Replacing an object removes its old data soon afterwards. When that happens
    // between the lookup and the open, look again: the new object is already there.
    for (let attempt = 0; ; attempt++) {
      const located = this.reader.object(address);
      const opened = await this.openLocated(located);
      if (opened) return opened;
      if (attempt >= 10) throw new Error(`The data of object ${JSON.stringify(address.key)} is missing`);
    }
  }

  private async openLocated({ info, blob, crcs: known }: LocatedObject): Promise<OpenObject | undefined> {
    if (blob === null) return { info, read: () => readPlain(new InlineSource(new Uint8Array()), 0, 0), close: () => Promise.resolve() };
    if (blob.startsWith('u:')) return this.openSegments(info, blob.slice(2));
    const source = await this.source(blob);
    if (!source) return;
    const checks = info.encryption ? undefined : this.checks(blob, JSON.stringify(info.key), info.checksumType === 'COMPOSITE' ? undefined : info.checksums, known);
    let closed = false;
    const opened: OpenObject = {
      info,
      read: (range, dataKey) => info.encryption ? this.watched(blob, source, readRange(source, info.size, range, dataKey)) : readRange(source, info.size, range, dataKey, checks),
      recycle,
      close: async () => { if (!closed) { closed = true; await source.close(); } },
    };
    if (blob.startsWith('f:')) this.fileOf.set(opened, { file: blob.slice(2), crcs: known });
    return opened;
  }

  /** What reads of the data behind a reference compare it with. Known says whether it had CRCs when the object was looked up. */
  private checks(blob: string, name: string, checksums: Checksums | undefined, known: boolean): Checks {
    const again = this.cluster && blob.startsWith('f:') ? (position: number, length: number, valid: (data: Uint8Array) => Promise<boolean>, damaged: boolean, source: BlobSource) => {
      // A node that does not have the file yet fetches it anyway.
      if (isLocal(source)) this.repair(blob.slice(2), () => Promise.resolve(name), source, damaged);
      return this.cluster!.readElsewhere(blob.slice(2), position, length, valid);
    } : undefined;
    return { name, checksums, known, blocks: (first, last) => this.reader.blockCrcs(blob, first, last), ...(again ? { again } : {}) };
  }

  /**
   * Replaces a file that is damaged on this node with the copy of another one. A read says which file it found damaged:
   * it may have been replaced since. A read that failed for another reason than a CRC that does not match says that the
   * damage is not certain, and the file is compared first. After a repair has failed, others wait for a while.
   */
  private repair(file: string, name: () => Promise<string>, read?: BlobSource & { identity(): Promise<string> }, certain = true): void {
    if (this.repairs.has(file) || this.closing || (this.failedRepairs.get(file) ?? -Infinity) > performance.now() - repairPauseMs) return;
    // Files that were not repaired now are found again by reads and the scrub.
    if (this.repairs.size + this.checking.size >= queuedRepairs) return;
    const release = this.keep([file]);
    // Before the read closes the file.
    const damaged = read?.identity().catch(() => undefined);
    let failed = false;
    const flight = this.limited(async () => {
      const crcs = this.crcsOf(file);
      if (!crcs || this.closing) return;
      if (damaged) {
        const [now, identity] = await Promise.all([stat(this.files.path(file)).catch(() => undefined), damaged]);
        if (!now || identity !== undefined && `${now.dev}:${now.ino}` !== identity) return;
      }
      if (!certain && (await this.compare(file, crcs, () => Promise.resolve()))?.damaged !== true) return;
      const owner = await name();
      this.damagedFiles++;
      this.report(new Error(`The data of ${owner} is damaged on this node, and the file ${file} is replaced with the copy of another node`));
      try {
        await this.cluster!.replace(file, crcs, this.stopping.signal);
      } catch (error) {
        // An object that has been deleted meanwhile needs no repair.
        if (!this.crcsOf(file)) return;
        failed = true;
        throw error;
      }
      this.repairedFiles++;
      this.report(new Error(`The file ${file} of ${owner} is repaired`));
    }).catch((error: unknown) => { if (!this.closing) this.report(error); }).finally(() => {
      release();
      this.repairs.delete(file);
      if (!failed) return;
      for (const [known, at] of this.failedRepairs) if (at <= performance.now() - repairPauseMs) this.failedRepairs.delete(known);
      this.failedRepairs.set(file, performance.now());
    });
    this.repairs.set(file, flight);
  }

  /** Data that does not decrypt may be damaged on disk. A node of a cluster then checks its file, and has it repaired. */
  private async *watched(blob: string, source: BlobSource, data: AsyncGenerator<Uint8Array>): AsyncGenerator<Uint8Array> {
    try { yield* data; } catch (error) {
      if (this.cluster && blob.startsWith('f:') && isLocal(source)) this.examine(blob.slice(2));
      throw error;
    }
  }

  /** Compares a file with its CRCs once, whoever asks meanwhile. */
  private examine(file: string): void {
    if (this.checking.has(file) || this.closing || this.repairs.size + this.checking.size >= queuedRepairs) return;
    const flight = this.limited(() => this.scrubFile(file, () => Promise.resolve())).then(() => {}, (error: unknown) => { if (!this.closing) this.report(error); });
    this.checking.set(file, flight.finally(() => { this.checking.delete(file); }));
  }

  /** Runs a repair or an examination once fewer than so many others run. */
  private async limited<T>(work: () => Promise<T>): Promise<T> {
    // A slot that ends goes straight to the next one that waits.
    if (this.repairing < repairsAtOnce) this.repairing++;
    else await new Promise<void>((resolve) => { this.waitingRepairs.push(resolve); });
    try { return await work(); } finally {
      const next = this.waitingRepairs.shift();
      if (next) next(); else this.repairing--;
    }
  }

  /**
   * Compares all data files of this node with the CRCs of their blocks, at most so many bytes a second. A damaged one is
   * replaced with the copy of another node in a cluster, and reported otherwise. Files written before there were CRCs are left out.
   */
  async scrub({ bytesPerSecond = Infinity, signal, after: from = '', until = this.lastScrubFile(), progress }: {
    readonly bytesPerSecond?: number; readonly signal?: AbortSignal;
    /** Begins after the file of this name, where an earlier pass stopped. */
    readonly after?: string;
    /** Ends with the file of this name. Without an end, a pass could chase new files for ever and never get back to old ones. */
    readonly until?: string | undefined;
    /** Learns of each file that has been checked. */
    readonly progress?: (file: string) => void;
  } = {}): Promise<{ files: number; bytes: number }> {
    const started = performance.now();
    let [files, bytes, read] = [0, 0, 0];
    const pace = async (count: number) => {
      signal?.throwIfAborted();
      read += count;
      const wait = started + read / bytesPerSecond * 1000 - performance.now();
      if (wait > 0) await sleep(wait, undefined, { signal });
    };
    const stopped = signal && new Promise<void>((resolve) => { signal.addEventListener('abort', () => { resolve(); }, { once: true }); });
    for (let after = from; until !== undefined;) {
      const batch = this.reader.crcFiles(after, 100, until);
      if (!batch.length) break;
      for (const file of batch) {
        signal?.throwIfAborted();
        try {
          const size = await this.scrubFile(file, pace);
          if (size !== undefined) { files++; bytes += size; }
        } catch (error) {
          // One file that cannot be checked must not keep the others from being checked.
          if (signal?.aborted || this.stopping.signal.aborted) throw error;
          this.report(new Error(`The file ${file} could not be compared with its CRCs`, { cause: error }));
        }
        progress?.(file);
        // Damaged files that wait for repairs must not pile up.
        while (this.repairs.size + this.checking.size >= queuedRepairs && !signal?.aborted) {
          await Promise.race([...this.repairs.values(), ...this.checking.values(), ...(stopped ? [stopped] : [])]);
        }
      }
      after = batch.at(-1)!;
    }
    return { files, bytes };
  }

  /** The file that a scrub that begins now ends with. Files that come later have their turn in the next pass. */
  lastScrubFile(): string | undefined { return this.reader.lastCrcFile(); }

  /** Gives the size of the file, or undefined if it has no CRCs or is not here. */
  private async scrubFile(file: string, pace: (bytes: number) => Promise<void>): Promise<number | undefined> {
    const crcs = this.crcsOf(file);
    if (!crcs || this.repairs.has(file)) return;
    const release = this.keep([file]);
    try {
      const result = await this.compare(file, crcs, pace);
      // If its object has gone meanwhile, so have the CRCs.
      if (result?.damaged && this.crcsOf(file)) {
        // Finding the names looks at every object. A repair does that when it begins.
        if (this.cluster) this.repair(file, async () => await this.ownersOf(file) ?? `the file ${file}`);
        else {
          this.damagedFiles++;
          const found = await this.ownersOf(file);
          this.report(new Error(`The stored data failed its integrity check: the file ${file}${found ? ` of ${found}` : ''} does not match its CRCs`));
        }
      }
      return result?.size;
    } finally { release(); }
  }

  /** The names of the objects that a file belongs to, for messages. */
  private async ownersOf(file: string): Promise<string | undefined> {
    const owners = await (this.scanner.call('owners', 'f:' + file) as Promise<string[]>).catch((): string[] => []);
    return owners.length ? owners.join(', ') : undefined;
  }

  /** The CRCs of the blocks of a file, if it belongs to an object. */
  private crcsOf(file: string): CrcWindows | undefined {
    const blocks = this.reader.crcBlocks('f:' + file);
    return blocks === undefined ? undefined : new CrcWindows(blocks, (first, last) => this.reader.blockCrcs('f:' + file, first, last));
  }

  /**
   * Reads a file of this node and compares it with its CRCs. A file that cannot be read is damaged. Undefined if it is not here,
   * or if its object is gone.
   */
  private async compare(file: string, crcs: CrcWindows, pace: (bytes: number) => Promise<void>): Promise<{ size: number; damaged: boolean } | undefined> {
    let source: BlobSource;
    let size: number;
    // Files do not change. A repair puts the same bytes in their place.
    let before: string;
    try {
      const details = await stat(this.files.path(file));
      [size, before] = [details.size, `${details.dev}:${details.ino}`];
      source = await this.files.open(file);
    } catch (error) { if (isMissing(error)) return; throw error; }
    // Damage in a file that has been replaced meanwhile, by a repair, is gone.
    const damaged = async () => {
      const now = await stat(this.files.path(file)).catch(() => undefined);
      return { size, damaged: now !== undefined && `${now.dev}:${now.ino}` === before };
    };
    try {
      if (Math.ceil(size / blockBytes) !== crcs.blocks) return await damaged();
      for (let position = 0; position < size; position += scrubBytes) {
        this.stopping.signal.throwIfAborted();
        let piece: Uint8Array;
        try { piece = await source.read(position, Math.min(scrubBytes, size - position)); }
        catch { return await damaged(); }
        const length = piece.byteLength;
        const found = await blockCrcs(piece, blockBytes);
        readBuffers.give(piece);
        this.scrubbedBytes += length;
        for (let index = 0; index < found.length; index++) {
          const expected = crcs.at(position / blockBytes + index);
          if (expected === undefined) return;
          if (found[index] !== expected) return await damaged();
        }
        await pace(length);
      }
      return { size, damaged: false };
    } finally { await source.close(); }
  }

  /** A file that this node has fetched from another one has to match its CRCs, or is fetched again from one whose copy does. */
  private async verifyFetched(file: string): Promise<void> {
    const crcs = this.crcsOf(file);
    if (!crcs) return;
    await this.repairs.get(file);
    const release = this.keep([file]);
    const flight = (async () => {
      if ((await this.compare(file, crcs, () => Promise.resolve()))?.damaged !== true) return;
      this.damagedFiles++;
      this.report(new Error(`The file ${file} that this node fetched is damaged, and is fetched again from another node`));
      await this.cluster!.replace(file, crcs, this.stopping.signal);
      this.repairedFiles++;
    })();
    this.repairs.set(file, flight.catch(() => {}));
    try { await flight; } catch (error) {
      // The file stays missing, and the node tries again later, less often each time.
      if (!this.stopping.signal.aborted) this.report(error);
      throw error;
    } finally {
      release();
      this.repairs.delete(file);
    }
  }

  /** For monitoring. */
  scrubCounts(): { readonly scrubbedBytes: number; readonly damagedFiles: number; readonly repairedFiles: number } {
    const { scrubbedBytes, damagedFiles, repairedFiles } = this;
    return { scrubbedBytes, damagedFiles, repairedFiles };
  }

  /** Keeps files on this node until the function that it returns is called. The node has to be the only process here. */
  private keep(files: readonly string[]): () => void {
    for (const file of files) this.reading.set(file, (this.reading.get(file) ?? 0) + 1);
    return () => {
      let garbage = false;
      for (const file of files) {
        const others = this.reading.get(file)! - 1;
        if (others) { this.reading.set(file, others); continue; }
        this.reading.delete(file);
        // Removing it had to wait.
        if (this.heldBack.delete(file)) garbage = true;
      }
      if (garbage) this.scheduleGarbage();
    };
  }

  private async openSegments(info: ObjectVersion, upload: string): Promise<OpenObject | undefined> {
    // Opened files survive their removal. With many parts, a lease keeps the parts and their files in place instead.
    const opened = new Map<string, BlobSource>();
    let segments: Segment[] | undefined;
    const closeAll = async () => { await Promise.all([...opened.values()].map((source) => source.close())); };
    const partCount = info.partCount ?? 1;
    let lease: string | undefined;
    let release: (() => void) | undefined;
    if (partCount > maxOpenSegments && this.cluster) {
      // Any node may be reading it, and the one that leads would not know of a lease.
      segments = this.reader.segments(upload);
      if (!segments.length && info.size > 0) return;
      release = this.keep(segments.flatMap(({ blob }) => blob.startsWith('f:') ? [blob.slice(2)] : []));
      // Small parts are in memory, so there is nothing to close.
      for (const { blob } of segments.filter(({ blob: reference }) => reference.startsWith('i:'))) {
        const source = await this.source(blob);
        if (!source) { release(); return; }
        opened.set(blob, source);
      }
    } else if (partCount > maxOpenSegments) {
      lease = randomUUID();
      await this.write('lease', { id: lease, upload, instance: this.instance.id });
      if (!this.reader.segments(upload, 0, 1).length && info.size > 0) {
        await this.write('endLease', { id: lease });
        return;
      }
    } else {
      segments = this.reader.segments(upload);
      try {
        for (const segment of segments) {
          const source = await this.source(segment.blob);
          if (!source) { await closeAll(); return; }
          opened.set(segment.blob, source);
        }
      } catch (error) { await closeAll(); throw error; }
      if (!opened.size && info.size > 0) return;
    }
    const readSegments = async function* (this: FileObjectStore, range?: ByteRange, dataKey?: Uint8Array): AsyncGenerator<Uint8Array> {
      const { start, end } = checkedRange(range, info.size);
      if (start === end) return;
      for (const segment of segments ?? this.reader.segments(upload, start, end)) {
        if (segment.start >= end || segment.start + segment.size <= start) continue;
        const source = opened.get(segment.blob) ?? await this.source(segment.blob);
        if (!source) throw new Error('A part of the object is missing');
        const checks = info.encryption ? undefined : this.checks(segment.blob, `part ${segment.number} of ${JSON.stringify(info.key)}`, segment.checksums, segment.crcs);
        const data = readSegment(source, segment, start, end, dataKey, checks);
        try { yield* info.encryption ? this.watched(segment.blob, source, data) : data; }
        finally { if (!opened.has(segment.blob)) await source.close(); }
      }
    }.bind(this);
    let closed = false;
    return {
      info, read: readSegments, recycle,
      close: async () => {
        if (closed) return;
        closed = true;
        await closeAll();
        release?.();
        if (lease !== undefined) {
          await this.write('endLease', { id: lease });
          this.scheduleGarbage();
        }
      },
    };
  }

  // Writes

  /** Stores data where no request can see it yet: in memory for small objects, otherwise in a durable file. */
  private async stage(body: ObjectBody, dataKey?: Uint8Array): Promise<{ blob: StagedBlob; size: number }> {
    let size = 0;
    let chunks: Uint8Array[] = [];
    let file: BlobWriter | undefined;
    try {
      if ((body.size ?? 0) > this.inlineBytes) file = await this.files.create(dataKey);
      for await (const chunk of body) {
        size += chunk.byteLength;
        if (file) { await file.write(chunk); continue; }
        chunks.push(chunk);
        if (size <= this.inlineBytes) continue;
        file = await this.files.create(dataKey);
        for (const earlier of chunks) await file.write(earlier);
        chunks = [];
      }
      if (file) return { blob: await file.finish(), size };
    } catch (error) {
      await file?.abort().catch((failure: unknown) => this.report(failure));
      throw error;
    }
    const data = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, size);
    if (dataKey) return { blob: { inline: sealBuffer(dataKey, data) }, size };
    // Small data is compared with the checksum of the object. Large data, which a setting allows here, has CRCs of blocks for ranges.
    if (size <= inlineCrcBytes) return { blob: { inline: data }, size };
    const crcs = new BlockCrcs();
    crcs.update(data);
    return { blob: { inline: data, crcs: crcs.finish() }, size };
  }

  private async publish<T>(blob: StagedBlob, action: () => Promise<T>): Promise<T> {
    try {
      const result = await action();
      this.scheduleGarbage();
      return result;
    } catch (error) {
      if ('file' in blob) {
        await this.files.discard(blob.file).catch((failure: unknown) => this.report(failure));
        // Unless it is certain that nothing refers to the file, the other nodes have to keep it.
        if (blob.term !== undefined && error instanceof S3Error && error.code !== 'ServiceUnavailable' && error.code !== 'SlowDown') this.cluster?.drop(blob.file, blob.term);
      }
      throw error;
    }
  }

  async putObject(input: PutObjectInput, body: ObjectBody): Promise<ObjectVersion> {
    const { blob, size } = await this.stage(body, input.dataKey);
    return this.publish(blob, () => {
      const { md5, checksums } = body.digests();
      return this.write('publishObject', {
        bucket: input.bucket, key: input.key, attributes: attributesOnly(input), size, etag: entityTag(md5, input, input.dataKey),
        checksums, checksumType: 'FULL_OBJECT', blob, conditions: input.conditions ?? {}, ...(input.origin ? { origin: input.origin } : {}),
        ...(input.replica ? { replica: input.replica } : {}),
      });
    });
  }

  async copyObject(input: CopyDataInput, sourceDataKey?: Uint8Array): Promise<ObjectVersion> {
    const { source } = input;
    const { info } = source;
    const checksum = input.checksum ?? defaultChecksum;
    const opened = info.encryption || input.dataKey || this.cluster ? undefined : this.fileOf.get(source);
    // An unencrypted file whose digests are known can be copied by the kernel.
    if (opened !== undefined && info.checksums?.[checksum] !== undefined && /^[0-9a-f]{32}$/u.test(info.etag)) {
      let file: string | undefined;
      try { file = await this.files.clone(opened.file); }
      catch (error) { if (!isMissing(error)) throw error; }
      // The copy has the same bytes, and so the same CRCs. If they went with the source meanwhile, the data is read and proven.
      const crcs = file === undefined ? undefined : this.reader.allCrcs('f:' + opened.file);
      if (file !== undefined && opened.crcs && !crcs) { await this.files.discard(file); file = undefined; }
      if (file !== undefined) {
        const staged = { file, ...(crcs ? { crcs } : {}) };
        return this.publish(staged, () => this.write('publishObject', {
          bucket: input.bucket, key: input.key, attributes: attributesOnly(input), size: info.size, etag: info.etag,
          checksums: { [checksum]: info.checksums![checksum]! }, checksumType: 'FULL_OBJECT', blob: staged, conditions: input.conditions ?? {},
          ...(input.origin ? { origin: input.origin } : {}),
        }));
      }
    }
    return this.putObject(input, objectBody(source.read(undefined, sourceDataKey), [checksum], info.size));
  }

  async deleteObject(input: DeleteObjectInput): Promise<DeleteObjectResult> {
    const [result] = await this.deleteObjects([input]);
    if (result instanceof Error) throw result;
    return result!;
  }

  async deleteObjects(inputs: readonly DeleteObjectInput[]): Promise<readonly (DeleteObjectResult | Error)[]> {
    if (!inputs.length) return [];
    let results: Awaited<WriterResult<'deleteObjects'>>;
    try { results = await this.write('deleteObjects', { inputs }); }
    catch (error) {
      // A single refused deletion undoes its transaction. Callers expect it in place, like in a larger batch.
      if (inputs.length === 1 && error instanceof S3Error && error.code !== 'NoSuchBucket') return [error];
      throw error;
    }
    this.scheduleGarbage();
    return results.map((result) => 'failure' in result ? restoreError(result as SerializedError) : result);
  }

  updateObject(address: ObjectAddress, change: ObjectChange, options: UpdateObjectOptions = {}): Promise<ObjectVersion> {
    return this.write('updateObject', { address, change, ...options });
  }

  // Multipart uploads

  async createUpload(input: CreateUploadInput): Promise<MultipartUploadInfo> {
    const checksumAlgorithm = input.checksumAlgorithm ?? defaultChecksum;
    const sequence = nextSequence();
    const upload: MultipartUploadInfo = {
      ...attributesOnly(input), key: input.key, uploadId: sequencedId(sequence), initiatedAt: Date.now(), initiator: input.initiator,
      checksumAlgorithm, checksumType: multipartChecksumType(checksumAlgorithm, input.checksumType),
      ...(input.checksumAlgorithm ? { checksumRequested: true } : {}), ...(input.replica ? { replica: input.replica } : {}),
    };
    await this.write('createUpload', { bucket: input.bucket, upload });
    return upload;
  }

  /** Finds an unfinished upload, or with `completed` also one that has become an object. */
  async getUpload(address: UploadAddress, options: { readonly completed?: boolean } = {}): Promise<MultipartUploadInfo> {
    return this.reader.upload(address, options.completed);
  }

  async putPart(address: UploadAddress, partNumber: number, body: ObjectBody, dataKey?: Uint8Array): Promise<PartInfo> {
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000) {
      throw new S3Error('InvalidArgument', 'Part number must be an integer between 1 and 10000, inclusive');
    }
    const upload = this.reader.upload(address);
    const { blob, size } = await this.stage(body, dataKey);
    return this.publish(blob, () => {
      const { md5, checksums } = body.digests();
      return this.write('publishPart', {
        bucket: address.bucket, key: address.key, uploadId: address.uploadId, blob,
        part: { partNumber, size, etag: entityTag(md5, upload, dataKey), checksums },
      });
    });
  }

  async listParts(address: UploadAddress, after: number, limit: number): Promise<{ parts: PartInfo[]; truncated: boolean }> {
    return this.reader.parts(address, after, limit);
  }

  async completeUpload(input: CompleteUploadInput): Promise<ObjectVersion> {
    if (idSequence(input.uploadId) === undefined) this.reader.upload(input);
    const result = await this.write('completeUpload', input);
    this.scheduleGarbage();
    return result;
  }

  async abortUpload(address: UploadAddress): Promise<void> {
    await this.write('abortUpload', { bucket: address.bucket, key: address.key, uploadId: address.uploadId });
    this.scheduleGarbage();
  }

  // Documents: small JSON records for other parts of the server, such as identities

  document(kind: string, name: string): { value: string; revision: number } | undefined { return this.reader.document(kind, name); }
  /** What the IAM API manages, as JSON. */
  identities(): { readonly value: string; readonly revision: number } | undefined { return this.reader.document(...identitiesDocument); }
  identitiesRevision(): number { return this.reader.identitiesRevision(); }
  /** Made with the store, and the same for every process that uses it. */
  sessionSecret(): string { return this.reader.document(...sessionSecretDocument)!.value; }
  async putIdentities(value: string, revision: number): Promise<void> { await this.putDocument(...identitiesDocument, value, revision); }
  documents(kind: string, limit?: number, after?: string): { name: string; value: string; revision: number }[] { return this.reader.documents(kind, limit, after); }
  putDocument(kind: string, name: string, value: string, revision?: number): Promise<number> {
    return this.write('putDocument', { kind, name, value, ...(revision === undefined ? {} : { revision }) });
  }
  deleteDocument(kind: string, name: string): Promise<boolean> { return this.write('deleteDocument', { kind, name }); }

  /** The kinds of documents that start with a prefix. */
  documentKinds(prefix: string): string[] { return this.reader.documentKinds(prefix); }
  documentCount(kind: string): number { return this.reader.documentCount(kind); }

  // Replication: see services/replication.ts

  settleReplication(target: string, name: string, result: ReplicationResult): Promise<void> { return this.write('settleReplication', { target, name, result }); }
  resumeReplication(target: string, name: string): Promise<void> { return this.write('resumeReplication', { target, name }); }
  queueReplication(found: ExistingVersions): Promise<void> { return this.write('queueReplication', found); }

  /**
   * Sends every version of a bucket to its replication destinations again, or to one of them. For a destination that lost
   * its data or never had it. What is there already is not sent a second time.
   */
  async replicateAgain(bucket: string, target?: string): Promise<readonly string[]> {
    const known = replicationTargets(await this.getBucket(bucket));
    const targets = target === undefined ? known : known.filter((item) => item === target);
    const scan: ReplicationScan = { verify: true };
    for (const item of targets) await this.putDocument(scanKind(item), bucket, JSON.stringify(scan));
    return targets;
  }

  /** Takes a role that only one of the processes on this directory can have. Ends with the process at the latest. */
  claim(role: string): Claim | undefined { return Claim.take(this.directory, role); }

  // Maintenance

  /** Reads everything back and compares it with the metadata. Safe to run while the store is in use. */
  async verify(options: { readonly dataKey?: (info: ObjectVersion) => Uint8Array | undefined } = {}): Promise<VerificationReport> {
    const damaged: VerificationReport['damaged'][number][] = [];
    let objects = 0;
    let bytes = 0;
    const known = new Set<string>();
    for (const bucket of this.reader.bucketNames()) {
      let marker: { keyMarker: string; versionIdMarker: string } | undefined;
      for (;;) {
        const page = await this.listVersions({ bucket, limit: 1000, ...marker });
        for (const { item } of page.entries) {
          if (!item || item.deleteMarker) continue;
          objects++;
          const reason = await this.damage(bucket, item, options.dataKey);
          if (reason === undefined) bytes += item.size;
          else damaged.push({ bucket, key: item.key, versionId: item.versionId, reason });
        }
        const last = page.entries.at(-1)?.item;
        if (!page.truncated || !last) break;
        marker = { keyMarker: last.key, versionIdMarker: last.versionId };
      }
    }
    // Look at the directories before the references: a file published in between is then always known.
    const present: string[] = [];
    for (const directory of await readdir(join(this.directory, 'blobs'))) {
      for (const name of await readdir(join(this.directory, 'blobs', directory)).catch(() => [])) present.push(directory + '/' + name);
    }
    this.reader.snapshot(() => {
      for (const file of this.reader.transientFiles()) known.add(file);
      for (const { file } of this.reader.references()) known.add(file);
    });
    const orphans: string[] = [];
    for (const file of present) {
      // A node of a cluster gives files their names once they are complete. A copy that replaces a damaged file is next to it.
      if (!known.has(file.replace(/\.(?:part|repair)$/u, '')) && await stat(this.files.path(file)).then(() => true, () => false)) orphans.push(file);
    }
    return { objects, bytes, damaged, orphans };
  }

  /** What is wrong with the data of a version. */
  private async damage(bucket: string, { key, versionId }: ObjectVersion, resolveKey?: (info: ObjectVersion) => Uint8Array | undefined): Promise<string | undefined> {
    const locate = () => {
      try { return this.reader.object({ bucket, key, versionId }); }
      catch (error) { if (error instanceof S3Error && error.status === 404) return; throw error; }
    };
    for (;;) {
      const located = locate();
      if (!located) return;
      const problem = await this.inspect(bucket, located, resolveKey);
      // If it was replaced meanwhile, parts of two objects have been compared.
      if (problem === undefined || locate()?.blob === located.blob) return problem;
    }
  }

  private async inspect(bucket: string, { info, blob }: LocatedObject, resolveKey?: (info: ObjectVersion) => Uint8Array | undefined): Promise<string | undefined> {
    let opened: OpenObject | undefined;
    try {
      const dataKey = info.encryption && resolveKey?.(info);
      if (info.encryption && !dataKey) return await this.encryptedDamage(blob, info);
      opened = await this.openObject({ bucket, key: info.key, versionId: info.versionId });
      if (info.checksumType === 'COMPOSITE') return await this.partDamage(blob, info, opened, dataKey);
      const [algorithm, expected] = Object.entries(info.checksums ?? {})[0] as [ChecksumAlgorithm, string] | undefined ?? [];
      const body = objectBody(opened.read(undefined, dataKey), algorithm ? [algorithm] : []);
      let size = 0;
      for await (const chunk of body) size += chunk.byteLength;
      if (size !== info.size) return `expected ${info.size} bytes but found ${size}`;
      const { md5, checksums } = body.digests();
      if (algorithm && checksums[algorithm] !== expected) return `the ${algorithm} checksum does not match`;
      if (!info.encryption && /^[0-9a-f]{32}$/u.test(info.etag) && md5 !== info.etag) return 'the MD5 digest does not match';
      return;
    } catch (error) { return error instanceof Error ? error.message : 'the object cannot be read'; }
    finally { await opened?.close(); }
  }

  /** Checks an object whose checksum is not that of its data, but that of the checksums of its parts. */
  private async partDamage(blob: string | null, info: ObjectVersion, opened: OpenObject, dataKey?: Uint8Array): Promise<string | undefined> {
    for (const { number, start, size, etag, checksums = {} } of this.reader.segments(blob?.slice(2) ?? '')) {
      const algorithms = Object.keys(checksums) as ChecksumAlgorithm[];
      const body = objectBody(opened.read({ start, end: start + size }, dataKey), algorithms);
      let found = 0;
      for await (const chunk of body) found += chunk.byteLength;
      if (found !== size) return `expected ${size} bytes in part ${number} but found ${found}`;
      const digests = body.digests();
      for (const algorithm of algorithms) if (digests.checksums[algorithm] !== checksums[algorithm]) return `the ${algorithm} checksum of part ${number} does not match`;
      if (!info.encryption && /^[0-9a-f]{32}$/u.test(etag) && digests.md5 !== etag) return `the MD5 digest of part ${number} does not match`;
    }
    return;
  }

  /** Without the key, at least check that every stored byte range is present. */
  private async encryptedDamage(blob: string | null, info: ObjectVersion): Promise<string | undefined> {
    const pieces = blob?.startsWith('u:') ? this.reader.segments(blob.slice(2)) : [{ blob: blob!, size: info.size }];
    for (const piece of pieces) {
      const source = await this.source(piece.blob);
      if (!source) return 'the data is missing';
      try { const size = sealedSize(piece.size); if (size > 0) await source.read(size - 1, 1); } finally { await source.close(); }
    }
    return;
  }

  /** How many data files this node of a cluster still has to fetch from another one. */
  missingFiles(): number { return this.reader.missingCount(); }

  /** Fails unless the store can read and write. */
  async check(): Promise<void> {
    this.reader.listBuckets({ limit: 1 });
    await Promise.all([this.write('forget', { files: [] }), this.scanner.call('check', undefined)]);
  }

  /** Lets `await using` close the store. */
  [Symbol.asyncDispose](): Promise<void> { return this.close(); }

  close(): Promise<void> {
    if (this.closeFlight) return this.closeFlight;
    this.closing = true;
    this.stopping.abort();
    if (this.recoveryTimer) clearInterval(this.recoveryTimer);
    this.closeFlight = (async () => {
      await this.recoveryFlight;
      await this.garbageFlight?.catch(() => {});
      await this.files.close();
      if (!this.inspecting) await this.collectGarbage().catch((error: unknown) => this.report(error));
      await this.cluster?.close();
      await Promise.all(this.checking.values());
      await Promise.all(this.repairs.values());
      this.reader.close();
      await this.scanner.call('close', undefined).catch((error: unknown) => this.report(error));
      try { await this.writer.call('close', undefined); } finally { this.instance.release(); }
    })();
    return this.closeFlight;
  }
}

function checkedRange(range: ByteRange | undefined, size: number): ByteRange {
  const { start, end } = range ?? { start: 0, end: size };
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || end > size) throw new RangeError('Invalid byte range');
  return { start, end };
}

interface Expected { readonly name: string; readonly checksums: Checksums | undefined }

/** Compares data with its checksum. The last piece is held back until that is done, so nobody takes damaged data for complete. */
async function* checkedData(data: AsyncIterable<Uint8Array>, size: number, { name, checksums }: Expected): AsyncGenerator<Uint8Array> {
  const [algorithm, expected] = Object.entries(checksums ?? {})[0] as [ChecksumAlgorithm, string] | undefined ?? [];
  if (algorithm === undefined) { yield* data; return; }
  const digests = digestStream({ size, algorithms: [algorithm], sections: false });
  try {
    let last: Uint8Array | undefined;
    for await (const piece of data) {
      await digests.update(piece);
      if (last) yield last;
      last = piece;
    }
    if ((await digests.finish()).get(algorithm)?.toString('base64') !== expected) {
      throw new Error(`The stored data failed its integrity check: the ${algorithm} checksum of ${name} does not match`);
    }
    if (last) yield last;
  } finally { digests.close(); }
}

/** What the data behind a reference has to match. Data from before there were CRCs of blocks has only the checksum of all of it. */
interface Checks extends Expected {
  /** Whether the data had CRCs when its object was looked up. Removing the object removes them, also while somebody reads it. */
  readonly known: boolean;
  blocks(first: number, last: number): Uint8Array | undefined;
  readonly again?: (...args: [...Parameters<NonNullable<BlockCheck['again']>>, source: BlobSource]) => ReturnType<NonNullable<BlockCheck['again']>>;
}

/** Reads a range. Encrypted data proves itself piece by piece, and plain data block by block. */
function readRange(source: BlobSource, size: number, range?: ByteRange, dataKey?: Uint8Array, checks?: Checks): AsyncGenerator<Uint8Array> {
  const { start, end } = checkedRange(range, size);
  if (dataKey) return readSealed(source, dataKey, size, start, end);
  if (!checks || start === end) return readPlain(source, start, end);
  const { first, last } = blocksOf(start, end);
  const whole = end - start === size;
  // Without its CRCs, only the checksum of all of the data can prove it.
  const unchecked = () => { if (checks.known && !(whole && Object.keys(checks.checksums ?? {}).length)) throw replaced(checks.name); };
  const more = (from: number, until: number) => checks.blocks(from, until) ?? throwing(replaced(checks.name));
  if (source instanceof InlineSource) {
    const crcs = !whole && size > inlineCrcBytes ? checks.blocks(first, last) : undefined;
    if (crcs) return readPlain(source, start, end, { size, loaded: { first, crcs }, more, name: checks.name });
    if (!whole && size > inlineCrcBytes) unchecked();
    return readInline(source, start, end, checks);
  }
  const crcs = checks.blocks(first, Math.min(last, first + crcWindowBlocks - 1));
  const { again } = checks;
  if (crcs) {
    return readPlain(source, start, end, {
      size, loaded: { first, crcs }, more, name: checks.name, ...(again ? { again: (position, length, valid, damaged) => again(position, length, valid, damaged, source) } : {}),
    });
  }
  unchecked();
  const data = readPlain(source, start, end);
  return whole ? checkedData(data, size, checks) : data;
}

/** Data whose object was replaced or deleted while it was read has no CRCs any more. A client that asks again gets what is there now. */
function replaced(name: string): S3Error {
  return new S3Error('InternalError', `The data of ${name} was replaced or deleted while it was read. Please try again`);
}

function throwing(error: Error): never { throw error; }

/** Small data is in memory. Checking all of it costs less than finding CRCs of blocks would. */
async function* readInline(source: InlineSource, start: number, end: number, { name, checksums }: Expected): AsyncGenerator<Uint8Array> {
  const [algorithm, expected] = Object.entries(checksums ?? {})[0] as [ChecksumAlgorithm, string] | undefined ?? [];
  if (algorithm !== undefined) {
    const checksum = createChecksum(algorithm);
    checksum.update(source.data);
    if (checksum.digest().toString('base64') !== expected) throw new Error(`The stored data failed its integrity check: the ${algorithm} checksum of ${name} does not match`);
  }
  yield* readPlain(source, start, end);
}

function readSegment(source: BlobSource, segment: Segment, start: number, end: number, dataKey?: Uint8Array, checks?: Checks): AsyncGenerator<Uint8Array> {
  return readRange(source, segment.size, {
    start: Math.max(0, start - segment.start), end: Math.min(segment.size, end - segment.start),
  }, dataKey, checks);
}
