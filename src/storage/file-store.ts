import { createHash, randomUUID } from 'node:crypto';
import { mkdir, open, realpath, rename, unlink, type FileHandle } from 'node:fs/promises';
import { hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { checksumAlgorithm, createChecksum, type ChecksumAlgorithm } from '../protocol/checksums.js';
import { S3Error } from '../protocol/errors.js';
import { SqliteClient } from './sqlite-client.js';
import type { StoredPart, UploadChecksum } from './sqlite-protocol.js';
import type {
  BucketInfo, ByteRange, CompletedPart, MultipartUploadInfo, ObjectInfo, ObjectMetadata, ObjectStore,
  OpenObject, PartInfo, WriteConditions,
} from './types.js';

const defaultChecksum: ChecksumAlgorithm = 'crc64nvme';
const maxObjectBytes = 50 * 1024 ** 4;
const maxRequestBytes = 5 * 1024 ** 3;

export interface FileObjectStoreOptions {
  readonly directory: string;
  readonly onError?: (error: unknown) => void;
}

interface StagedBlob {
  readonly id: string;
  readonly size: number;
  readonly md5: string;
  readonly checksums: Partial<Record<ChecksumAlgorithm, string>>;
}

async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, 'r');
  try { await directory.sync(); } finally { await directory.close(); }
}

async function removeIfPresent(path: string): Promise<void> {
  try { await unlink(path); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
}

function metadataOnly(metadata: ObjectMetadata): ObjectMetadata {
  return {
    userMetadata: { ...metadata.userMetadata },
    ...(metadata.contentType === undefined ? {} : { contentType: metadata.contentType }),
    ...(metadata.contentEncoding === undefined ? {} : { contentEncoding: metadata.contentEncoding }),
    ...(metadata.contentDisposition === undefined ? {} : { contentDisposition: metadata.contentDisposition }),
    ...(metadata.contentLanguage === undefined ? {} : { contentLanguage: metadata.contentLanguage }),
    ...(metadata.cacheControl === undefined ? {} : { cacheControl: metadata.cacheControl }),
    ...(metadata.expires === undefined ? {} : { expires: metadata.expires }),
  };
}

async function* readFile(file: FileHandle, info: Pick<ObjectInfo, 'size' | 'checksums' | 'checksumType'>, range?: ByteRange): AsyncGenerator<Buffer> {
  const start = range?.start ?? 0;
  const end = range?.end ?? info.size;
  if (start < 0 || end < start || end > info.size || !Number.isSafeInteger(start) || !Number.isSafeInteger(end)) {
    throw new RangeError('Invalid file range');
  }
  if ((await file.stat()).size !== info.size) {
    throw new S3Error('InternalError', 'The stored object failed its integrity check');
  }
  const checksums = info.checksumType === 'FULL_OBJECT' && start === 0 && end === info.size
    ? Object.entries(info.checksums ?? {}).flatMap(([name, expected]) => {
        const algorithm = checksumAlgorithm(name);
        return algorithm && expected ? [{ checksum: createChecksum(algorithm), expected }] : [];
      })
    : [];
  let remaining = end - start;
  let pending: Buffer | undefined;
  if (remaining > 0) {
    const stream = file.createReadStream({ autoClose: false, start, end: end - 1 });
    for await (const chunk of stream) {
      const bytes = chunk as Buffer;
      remaining -= bytes.length;
      for (const { checksum } of checksums) checksum.update(bytes);
      // Hold the final chunk until integrity has been checked.
      if (pending) yield pending;
      pending = bytes;
    }
  }
  if (remaining !== 0 || checksums.some(({ checksum, expected }) => checksum.digest().toString('base64') !== expected)) {
    throw new S3Error('InternalError', 'The stored object failed its integrity check');
  }
  if (pending) yield pending;
}

function checksumType(algorithm: ChecksumAlgorithm, requested?: 'FULL_OBJECT' | 'COMPOSITE'): 'FULL_OBJECT' | 'COMPOSITE' {
  const type = requested ?? (algorithm === 'crc64nvme' ? 'FULL_OBJECT' : 'COMPOSITE');
  if (type === 'FULL_OBJECT' && !['crc32', 'crc32c', 'crc64nvme'].includes(algorithm) ||
    type === 'COMPOSITE' && algorithm === 'crc64nvme') {
    throw new S3Error('InvalidRequest', 'The checksum algorithm does not support the requested type');
  }
  return type;
}

export class FileObjectStore implements ObjectStore {
  private garbageFlight: Promise<number> | undefined;
  private closing = false;
  private closeFlight: Promise<void> | undefined;
  private recoveryFlight: Promise<void> | undefined;
  private recoveryTimer: NodeJS.Timeout | undefined;
  private readonly host = hostname();

  private constructor(
    readonly directory: string,
    private readonly database: SqliteClient,
    private readonly onError: ((error: unknown) => void) | undefined,
  ) {}

  static async open(options: FileObjectStoreOptions): Promise<FileObjectStore> {
    if (!options.directory) throw new TypeError('A storage directory is required');
    const requested = resolve(options.directory);
    await mkdir(requested, { recursive: true, mode: 0o700 });
    const directory = await realpath(requested);
    await mkdir(join(directory, 'blobs'), { recursive: true, mode: 0o700 });
    await mkdir(join(directory, 'staging'), { recursive: true, mode: 0o700 });
    await syncDirectory(directory);
    await syncDirectory(dirname(directory));
    const database = new SqliteClient(directory);
    const store = new FileObjectStore(directory, database, options.onError);
    try {
      await database.ready;
      await store.recover();
      await store.collectGarbage();
      store.recoveryTimer = setInterval(() => store.scheduleRecovery(), 60_000);
      store.recoveryTimer.unref();
      return store;
    } catch (error) {
      await database.call('close', undefined).catch(() => {});
      throw error;
    }
  }

  private async recover(): Promise<void> {
    const staged = await this.database.call('staged', { host: this.host });
    for (const { id, pid } of staged) {
      try { process.kill(pid, 0); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') {
          await this.database.call('abandonBlob', { id });
        }
      }
    }
    const pins = await this.database.call('pins', { host: this.host });
    for (const { pinId, pid } of pins) {
      try { process.kill(pid, 0); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') await this.database.call('unpin', { pinId });
      }
    }
  }

  private report(error: unknown): void {
    try { this.onError?.(error); } catch { /* Background cleanup continues independently. */ }
  }

  private scheduleRecovery(): void {
    if (this.closing || this.recoveryFlight) return;
    const flight = (async () => { await this.recover(); await this.collectGarbage(); })();
    this.recoveryFlight = flight;
    void flight.catch((error: unknown) => this.report(error)).finally(() => {
      if (this.recoveryFlight === flight) this.recoveryFlight = undefined;
    });
  }

  private scheduleGarbage(): void {
    if (!this.closing) void this.collectGarbage().catch((error: unknown) => this.report(error));
  }

  async collectGarbage(): Promise<number> {
    if (this.garbageFlight) return this.garbageFlight;
    const work = async () => {
      let removed = 0;
      for (let batch = 0; batch < 16; batch++) {
        const ids = await this.database.call('garbage', { limit: 256 });
        if (!ids.length) break;
        for (const id of ids) {
          await removeIfPresent(join(this.directory, 'blobs', id + '.blob'));
          await removeIfPresent(join(this.directory, 'staging', id + '.tmp'));
        }
        await syncDirectory(join(this.directory, 'blobs'));
        await syncDirectory(join(this.directory, 'staging'));
        await this.database.call('forgetGarbage', { ids });
        removed += ids.length;
        if (ids.length < 256) break;
      }
      return removed;
    };
    const flight = work();
    this.garbageFlight = flight;
    try { return await flight; }
    finally { if (this.garbageFlight === flight) this.garbageFlight = undefined; }
  }

  private async stage(
    body: AsyncIterable<Uint8Array>, algorithms: readonly ChecksumAlgorithm[], maximumBytes = maxObjectBytes,
  ): Promise<StagedBlob> {
    const id = randomUUID();
    const temporary = join(this.directory, 'staging', id + '.tmp');
    const destination = join(this.directory, 'blobs', id + '.blob');
    await this.database.call('reserveBlob', { id, pid: process.pid, host: this.host });
    let file: FileHandle | undefined;
    try {
      file = await open(temporary, 'wx', 0o600);
      const md5 = createHash('md5');
      const checksums = new Map([...new Set(algorithms)].map((algorithm) => [algorithm, createChecksum(algorithm)]));
      let size = 0;
      for await (const bytes of body) {
        if (!(bytes instanceof Uint8Array) || bytes.byteLength > maximumBytes - size) {
          throw new S3Error('EntityTooLarge', 'The object exceeds the storage size limit');
        }
        size += bytes.byteLength;
        md5.update(bytes);
        for (const checksum of checksums.values()) checksum.update(bytes);
        let offset = 0;
        while (offset < bytes.byteLength) {
          const { bytesWritten } = await file.write(bytes, offset, bytes.byteLength - offset);
          if (!bytesWritten) throw new Error('The object file could not be written');
          offset += bytesWritten;
        }
      }
      await file.sync();
      await file.close();
      file = undefined;
      await rename(temporary, destination);
      await syncDirectory(join(this.directory, 'blobs'));
      await syncDirectory(join(this.directory, 'staging'));
      return {
        id, size, md5: md5.digest('hex'),
        checksums: Object.fromEntries([...checksums].map(([algorithm, checksum]) => [algorithm, checksum.digest().toString('base64')])),
      };
    } catch (error) {
      await file?.close().catch(() => {});
      await this.database.call('abandonBlob', { id }).catch(() => {});
      this.scheduleGarbage();
      throw error;
    }
  }

  private async abandon(id: string): Promise<void> {
    await this.database.call('abandonBlob', { id });
    this.scheduleGarbage();
  }

  listBuckets(): Promise<readonly BucketInfo[]> { return this.database.call('listBuckets', undefined); }
  createBucket(bucket: string): Promise<void> { return this.database.call('createBucket', { bucket }); }
  headBucket(bucket: string): Promise<BucketInfo> { return this.database.call('headBucket', { bucket }); }
  deleteBucket(bucket: string): Promise<void> { return this.database.call('deleteBucket', { bucket }); }

  async *listObjects(bucket: string, prefix: string, after?: string): AsyncGenerator<ObjectInfo> {
    const id = randomUUID();
    await this.database.call('beginListing', { id, bucket });
    try {
      let cursor = after;
      for (;;) {
        const page = await this.database.call('listObjects', {
          id, bucket, prefix, ...(cursor === undefined ? {} : { after: cursor }), limit: 1024,
        });
        yield* page;
        if (page.length < 1024) return;
        cursor = page[page.length - 1]!.key;
      }
    } finally { await this.database.call('endListing', { id }); }
  }

  private async openPinned(blobId: string, pinId: string): Promise<FileHandle> {
    let file: FileHandle | undefined;
    try {
      file = await open(join(this.directory, 'blobs', blobId + '.blob'), 'r');
      const garbage = await this.database.call('unpin', { pinId });
      if (garbage) this.scheduleGarbage();
      return file;
    } catch (error) {
      await file?.close().catch(() => {});
      await this.database.call('unpin', { pinId }).catch((failure: unknown) => this.report(failure));
      throw error;
    }
  }

  async openObject(bucket: string, key: string): Promise<OpenObject> {
    const pinId = randomUUID();
    const { blobId, info } = await this.database.call('pinObject', { bucket, key, pinId, pid: process.pid, host: this.host });
    const file = await this.openPinned(blobId, pinId);
    let closed = false;
    return {
      info,
      read(range) {
        if (closed) throw new Error('The object is closed');
        return readFile(file, info, range);
      },
      async close() { if (!closed) { closed = true; await file.close(); } },
    };
  }

  async putObject(
    bucket: string, key: string, body: AsyncIterable<Uint8Array>, metadata: ObjectMetadata,
    conditions: WriteConditions, checksum: ChecksumAlgorithm = defaultChecksum,
  ): Promise<ObjectInfo> {
    const staged = await this.stage(body, [checksum], maxRequestBytes);
    const info: ObjectInfo = {
      ...metadataOnly(metadata), key, size: staged.size, etag: staged.md5, lastModified: Date.now(),
      checksums: staged.checksums, checksumType: 'FULL_OBJECT',
    };
    try {
      await this.database.call('publishObject', { bucket, key, blobId: staged.id, info, conditions });
    } catch (error) {
      await this.abandon(staged.id).catch((failure: unknown) => this.report(failure));
      throw error;
    }
    this.scheduleGarbage();
    return info;
  }

  async deleteObject(bucket: string, key: string, conditions: WriteConditions): Promise<void> {
    await this.database.call('deleteObject', { bucket, key, conditions });
    this.scheduleGarbage();
  }

  async createMultipartUpload(
    bucket: string, key: string, metadata: ObjectMetadata, checksum?: UploadChecksum,
  ): Promise<MultipartUploadInfo> {
    const algorithm = checksum?.algorithm ?? defaultChecksum;
    const upload: MultipartUploadInfo = {
      ...metadataOnly(metadata), key, uploadId: randomUUID(), initiatedAt: Date.now(),
      checksumAlgorithm: algorithm, checksumType: checksumType(algorithm, checksum?.type),
    };
    await this.database.call('createUpload', { bucket, upload });
    return upload;
  }

  async putPart(
    bucket: string, key: string, uploadId: string, partNumber: number,
    body: AsyncIterable<Uint8Array>, checksum?: ChecksumAlgorithm,
  ): Promise<PartInfo> {
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
      throw new S3Error('InvalidArgument', 'Invalid part number');
    }
    const upload = await this.database.call('getUpload', { bucket, key, uploadId });
    const algorithms = [upload.checksumAlgorithm ?? defaultChecksum, ...(checksum ? [checksum] : [])];
    const staged = await this.stage(body, algorithms, maxRequestBytes);
    const info: PartInfo = {
      partNumber, etag: staged.md5, size: staged.size, lastModified: Date.now(), checksums: staged.checksums,
    };
    try {
      await this.database.call('publishPart', { bucket, key, uploadId, blobId: staged.id, info });
    } catch (error) {
      await this.abandon(staged.id).catch((failure: unknown) => this.report(failure));
      throw error;
    }
    this.scheduleGarbage();
    return info;
  }

  private async *readParts(bucket: string, key: string, uploadId: string, parts: StoredPart[]): AsyncGenerator<Buffer> {
    for (const part of parts) {
      const pinId = randomUUID();
      await this.database.call('pinPart', { bucket, key, uploadId, partNumber: part.info.partNumber,
        blobId: part.blobId, pinId, pid: process.pid, host: this.host });
      const file = await this.openPinned(part.blobId, pinId);
      try { yield* readFile(file, { ...part.info, checksumType: 'FULL_OBJECT' }); } finally { await file.close(); }
    }
  }

  async completeMultipartUpload(
    bucket: string, key: string, uploadId: string, requested: readonly CompletedPart[], conditions: WriteConditions,
    supplied?: { readonly algorithm: ChecksumAlgorithm; readonly value: string },
    requestedType?: 'FULL_OBJECT' | 'COMPOSITE',
  ): Promise<ObjectInfo> {
    const { upload, parts } = await this.database.call('snapshotParts', { bucket, key, uploadId, parts: requested });
    const algorithm = upload.checksumAlgorithm ?? defaultChecksum;
    const type = checksumType(algorithm, upload.checksumType);
    if (requestedType && requestedType !== type) {
      throw new S3Error('BadDigest', 'The completion checksum type differs from the upload');
    }
    if (supplied && supplied.algorithm !== algorithm) {
      throw new S3Error('InvalidRequest', 'The completion checksum algorithm differs from the upload');
    }
    const staged = await this.stage(this.readParts(bucket, key, uploadId, parts), type === 'FULL_OBJECT' ? [algorithm] : []);
    try {
      let value: string;
      if (type === 'FULL_OBJECT') {
        value = staged.checksums[algorithm]!;
      } else {
        const aggregate = createChecksum(algorithm);
        for (const part of parts) {
          const checksum = part.info.checksums?.[algorithm];
          if (!checksum) throw new S3Error('InvalidPart', 'A part is missing its checksum');
          aggregate.update(Buffer.from(checksum, 'base64'));
        }
        value = aggregate.digest().toString('base64') + '-' + parts.length;
      }
      if (supplied && supplied.value !== value) throw new S3Error('BadDigest', 'The object checksum does not match');
      const etag = createHash('md5')
        .update(Buffer.concat(parts.map((part) => Buffer.from(part.info.etag, 'hex')))).digest('hex') + '-' + parts.length;
      const info: ObjectInfo = {
        ...metadataOnly(upload), key, size: staged.size, etag, lastModified: Date.now(),
        checksums: { [algorithm]: value }, checksumType: type, partCount: parts.length,
      };
      await this.database.call('completeUpload', { bucket, key, uploadId, blobId: staged.id, info, parts, conditions });
      this.scheduleGarbage();
      return info;
    } catch (error) {
      await this.abandon(staged.id).catch((failure: unknown) => this.report(failure));
      throw error;
    }
  }

  async abortMultipartUpload(bucket: string, key: string, uploadId: string): Promise<void> {
    await this.database.call('abortUpload', { bucket, key, uploadId });
    this.scheduleGarbage();
  }

  listParts(bucket: string, key: string, uploadId: string): Promise<{ upload: MultipartUploadInfo; parts: PartInfo[] }> {
    return this.database.call('listParts', { bucket, key, uploadId });
  }

  async *listMultipartUploads(bucket: string): AsyncGenerator<MultipartUploadInfo> {
    const id = randomUUID();
    await this.database.call('beginListing', { id, bucket });
    try {
      let afterKey: string | undefined;
      let afterId: string | undefined;
      for (;;) {
        const page = await this.database.call('listUploads', {
          id, bucket, ...(afterKey === undefined ? {} : { afterKey }), ...(afterId === undefined ? {} : { afterId }), limit: 1024,
        });
        yield* page;
        if (page.length < 1024) return;
        afterKey = page[page.length - 1]!.key;
        afterId = page[page.length - 1]!.uploadId;
      }
    } finally { await this.database.call('endListing', { id }); }
  }

  close(): Promise<void> {
    if (this.closeFlight) return this.closeFlight;
    this.closing = true;
    if (this.recoveryTimer) clearInterval(this.recoveryTimer);
    this.closeFlight = (async () => {
      await this.recoveryFlight?.catch((error: unknown) => this.report(error));
      await this.garbageFlight?.catch((error: unknown) => this.report(error));
      await this.collectGarbage().catch((error: unknown) => this.report(error));
      await this.database.call('close', undefined);
    })();
    return this.closeFlight;
  }
}
