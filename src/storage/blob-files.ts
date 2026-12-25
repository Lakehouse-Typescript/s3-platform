import { randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { access, copyFile, mkdir, open, rename, rmdir, unlink, type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { crc32 } from 'node:zlib';
import { blockCrcs } from './block-check.js';
import { readBuffers } from './read-buffers.js';
import { Sealer, sealedChunkBytes, sealedOffset, sealedSaltBytes, sealedSize, sealedTagBytes, Unsealer } from '../crypto/sealed-stream.js';

const flushBytes = 1024 ** 2;
const readBytes = 512 * 1024;
/** Plain data is checked in blocks of this size. Reads of a range cover whole blocks. */
export const blockBytes = 64 * 1024;
const filesPerDirectory = 4096;
const reservedFiles = 32;

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

export function isMissing(error: unknown): boolean { return errorCode(error) === 'ENOENT'; }

/** Shares one fsync between everybody who needs a directory flushed. */
class DirectorySync {
  private readonly running = new Map<string, Promise<void>>();
  private readonly queued = new Map<string, Promise<void>>();

  sync(path: string): Promise<void> {
    const queued = this.queued.get(path);
    if (queued) return queued;
    // A flush that is already running may have started before the caller's change, so wait for the next one.
    const next = (async () => {
      await this.running.get(path)?.catch(() => {});
      this.queued.delete(path);
      const flight = (async () => {
        const directory = await open(path, 'r');
        try { await directory.sync(); } finally { await directory.close(); }
      })();
      this.running.set(path, flight);
      try { await flight; } finally { if (this.running.get(path) === flight) this.running.delete(path); }
    })();
    this.queued.set(path, next);
    return next;
  }
}

export interface FileReservations {
  reserve(file: string): Promise<void>;
  /** Gives a name back. If its file was not published, it becomes garbage. */
  release(file: string): Promise<void>;
}

/** Sends a new file to other machines while it is written here. */
export interface FileCopy {
  /** The time for which the others keep the file. */
  readonly term: number;
  write(chunks: readonly Uint8Array[]): Promise<void>;
  /** Resolves once enough of them have the file on disk. */
  finish(): Promise<void>;
  abort(): void;
}

export interface FileCopies {
  copy(file: string): FileCopy;
  /** Says that a file which was sent will not be used. */
  drop(file: string, term: number): void;
  /** Finds a file that is not here. */
  source(file: string): Promise<BlobSource | undefined>;
  /** Stops writing a file that is about to be deleted. */
  forget(file: string): Promise<void>;
}

/** The name of a file that is not complete yet, or was not when the server stopped. */
const partOf = (path: string): string => path + '.part';
/** A copy of a damaged file from another node of a cluster, next to it until it is complete. */
export const repairOf = (path: string): string => path + '.repair';

/** Immutable data files. Names are reserved in the database first, so a crash cannot leave unknown files behind. */
export class BlobFiles {
  private readonly directories = new DirectorySync();
  private readonly available: string[] = [];
  private directory = '';
  private used = 0;
  private refill: Promise<void> | undefined;

  constructor(private readonly root: string, private readonly reservations: FileReservations, private readonly copies?: FileCopies) {}

  path(file: string): string { return join(this.root, file); }

  private nextName(): string {
    if (this.directory === '' || this.used >= filesPerDirectory) {
      this.directory = Math.floor(Date.now() / 1000).toString(36) + randomBytes(3).toString('hex');
      this.used = 0;
    }
    this.used++;
    return this.directory + '/' + randomBytes(16).toString('hex');
  }

  private async reserveMore(): Promise<void> {
    const names = Array.from({ length: reservedFiles }, () => this.nextName());
    await Promise.all(names.map((name) => this.reservations.reserve(name)));
    this.available.push(...names);
  }

  private async take(): Promise<string> {
    for (;;) {
      const name = this.available.pop();
      if (this.available.length < reservedFiles / 2) {
        this.refill ??= this.reserveMore().finally(() => { this.refill = undefined; });
        // Whoever waits for the names below reports the failure.
        this.refill.catch(() => {});
      }
      if (name !== undefined) return name;
      await this.refill;
    }
  }

  private async withDirectory<T>(file: string, action: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try { return await action(); }
      catch (error) {
        // Another process may have removed the directory while it was empty.
        if (!isMissing(error) || attempt >= 5) throw error;
        await mkdir(join(this.root, file.split('/')[0]!), { recursive: true, mode: 0o700 });
        await this.directories.sync(this.root);
      }
    }
  }

  async create(dataKey?: Uint8Array): Promise<BlobWriter> {
    const file = await this.take();
    try {
      const handle = await this.withDirectory(file, () => open(this.path(file), 'wx', 0o600));
      const directory = this.syncDirectoryOf(file);
      directory.catch(() => {});
      let copy: FileCopy | undefined;
      try { copy = this.copies?.copy(file); } catch (error) { await handle.close(); throw error; }
      return new BlobWriter(file, handle, directory, () => this.discard(file), dataKey ? new Sealer(dataKey) : undefined, copy);
    } catch (error) {
      await this.discard(file);
      throw error;
    }
  }

  /** Copies a whole file, sharing its blocks when the file system can. */
  async clone(source: string): Promise<string> {
    const file = await this.take();
    try {
      await this.withDirectory(file, () => copyFile(this.path(source), this.path(file), constants.COPYFILE_EXCL | constants.COPYFILE_FICLONE));
      const handle = await open(this.path(file), 'r+');
      try { await handle.datasync(); } finally { await handle.close(); }
      await this.syncDirectoryOf(file);
      return file;
    } catch (error) {
      await this.discard(file);
      throw error;
    }
  }

  /** Stores a file that comes from another machine under the name that it has there. */
  async receive(file: string, body: AsyncIterable<Uint8Array>, signal: AbortSignal): Promise<void> {
    const part = partOf(this.path(file));
    const writer = new BlobWriter(file, await this.withDirectory(file, () => open(part, 'w', 0o600)), Promise.resolve(), () => Promise.resolve(), undefined, undefined, false);
    try {
      for await (const chunk of body) {
        signal.throwIfAborted();
        await writer.write(chunk);
      }
      await writer.finish();
      signal.throwIfAborted();
      await rename(part, this.path(file));
      await this.syncDirectoryOf(file);
    } catch (error) {
      await writer.abort();
      throw error;
    }
  }

  exists(file: string): Promise<boolean> { return access(this.path(file)).then(() => true, () => false); }

  private syncDirectoryOf(file: string): Promise<void> { return this.directories.sync(join(this.root, file.split('/')[0]!)); }

  /** Lets the garbage collector remove a file, unless it was published after all. */
  discard(file: string): Promise<void> { return this.reservations.release(file); }

  /** Deletes files for good. Without the flush they could be back after a power failure, when nobody knows them any more. */
  async remove(files: readonly string[]): Promise<void> {
    const directories = new Set<string>();
    for (const file of files) {
      await this.copies?.forget(file);
      for (const path of this.copies ? [this.path(file), partOf(this.path(file)), repairOf(this.path(file))] : [this.path(file)]) {
        try { await unlink(path); }
        catch (error) { if (!isMissing(error)) throw error; }
      }
      directories.add(file.split('/')[0]!);
    }
    await Promise.all([...directories].map((directory) => this.settleRemoval(directory)));
  }

  private async settleRemoval(directory: string): Promise<void> {
    const path = join(this.root, directory);
    let removed = false;
    if (directory !== this.directory) {
      try { await rmdir(path); removed = true; }
      catch (error) {
        removed = isMissing(error);
        if (!removed && !['ENOTEMPTY', 'EEXIST'].includes(errorCode(error) ?? '')) throw error;
      }
    }
    try { await this.directories.sync(removed ? this.root : path); }
    catch (error) {
      if (!isMissing(error)) throw error;
      // Another process removed the directory in the meantime.
      await this.directories.sync(this.root);
    }
  }

  async open(file: string): Promise<BlobSource> { return new FileSource(await open(this.path(file), 'r')); }

  async close(): Promise<void> {
    await this.refill?.catch(() => {});
    await Promise.all(this.available.splice(0).map((file) => this.reservations.release(file).catch(() => {})));
  }
}

export class BlobWriter {
  private chunks: Uint8Array[] = [];
  private bytes = 0;
  private flight: Promise<void> | undefined;
  /** Of the bytes in the file, encrypted or not, so that a copy can be checked without a key. A file from another node has them there. */
  private readonly crcs: BlockCrcs | undefined;

  constructor(
    readonly file: string, private readonly handle: FileHandle, private readonly directory: Promise<void>,
    private readonly discard: () => Promise<void>, private readonly sealer?: Sealer, private readonly copy?: FileCopy, crcs = true,
  ) {
    this.crcs = crcs ? new BlockCrcs() : undefined;
    if (sealer) this.queue(sealer.salt);
  }

  private queue(bytes: Uint8Array): void {
    this.crcs?.update(bytes);
    this.chunks.push(bytes);
    this.bytes += bytes.byteLength;
  }

  /** Buffers data and writes it in large pieces while the next piece is still arriving. */
  async write(bytes: Uint8Array): Promise<void> {
    if (this.sealer) for (const piece of this.sealer.push(bytes)) this.queue(piece); else this.queue(bytes);
    if (this.bytes < flushBytes) return;
    await this.flight;
    this.flight = this.flush();
    this.flight.catch(() => {});
  }

  private async flush(): Promise<void> {
    let chunks = this.chunks;
    this.chunks = [];
    this.bytes = 0;
    const copied = chunks.length ? this.copy?.write(chunks) : undefined;
    copied?.catch(() => {});
    while (chunks.length) {
      // The system call accepts a limited number of buffers.
      const batch = chunks.slice(0, 1000);
      let { bytesWritten } = await this.handle.writev(batch);
      if (bytesWritten <= 0) throw new Error('The object file could not be written');
      let done = 0;
      while (done < batch.length && bytesWritten >= batch[done]!.byteLength) bytesWritten -= batch[done++]!.byteLength;
      const rest = chunks.slice(done);
      if (bytesWritten > 0) rest[0] = rest[0]!.subarray(bytesWritten);
      chunks = rest;
    }
    await copied;
  }

  /** Makes the file durable. It still needs to be published in the database. Returns the term that this has to happen in. */
  async finish(): Promise<{ file: string; term?: number; crcs?: Uint8Array }> {
    if (this.sealer) for (const piece of this.sealer.finish()) this.queue(piece);
    await this.flight;
    await this.flush();
    const copied = this.copy?.finish();
    copied?.catch(() => {});
    await this.handle.datasync();
    await this.handle.close();
    await this.directory;
    await copied;
    return { file: this.file, ...(this.copy ? { term: this.copy.term } : {}), ...(this.crcs ? { crcs: this.crcs.finish() } : {}) };
  }

  async abort(): Promise<void> {
    this.copy?.abort();
    await this.flight?.catch(() => {});
    await this.handle.close().catch(() => {});
    await this.directory.catch(() => {});
    await this.discard();
  }
}

export interface BlobSource {
  read(position: number, length: number): Promise<Uint8Array> | Uint8Array;
  close(): Promise<void>;
}

/** Whether data comes from a file of this node. */
export const isLocal = (source: BlobSource): source is BlobSource & { identity(): Promise<string> } => source instanceof FileSource;

class FileSource implements BlobSource {
  constructor(private readonly handle: FileHandle) {}

  /** Tells apart a file from the one that replaces it under the same name. */
  async identity(): Promise<string> {
    const { dev, ino } = await this.handle.stat();
    return `${dev}:${ino}`;
  }

  async read(position: number, length: number): Promise<Uint8Array> {
    const buffer = readBuffers.take(length);
    for (let offset = 0; offset < length;) {
      const { bytesRead } = await this.handle.read(buffer, offset, length - offset, position + offset);
      if (!bytesRead) throw new Error('The object file is shorter than its metadata says');
      offset += bytesRead;
    }
    return buffer;
  }

  close(): Promise<void> { return this.handle.close(); }
}

export class InlineSource implements BlobSource {
  constructor(readonly data: Uint8Array) {}

  read(position: number, length: number): Uint8Array {
    if (position + length > this.data.byteLength) throw new Error('The stored object data is shorter than its metadata says');
    return this.data.subarray(position, position + length);
  }

  close(): Promise<void> { return Promise.resolve(); }
}

/** Reads consecutive pieces, fetching the next one while the caller is busy with the current one. */
async function* readAhead(
  source: BlobSource, pieces: Iterator<{ position: number; length: number }>,
): AsyncGenerator<Uint8Array> {
  const start = (): Promise<Uint8Array> | Uint8Array | undefined => {
    const piece = pieces.next();
    if (piece.done) return;
    const flight = source.read(piece.value.position, piece.value.length);
    if (flight instanceof Promise) flight.catch(() => {});
    return flight;
  };
  let next = start();
  try {
    while (next) {
      const value: Uint8Array = await next;
      next = start();
      yield value;
    }
  } finally {
    // The file must stay open until a read that has started is over.
    if (next instanceof Promise) await next.catch(() => {});
  }
}

/** Computes the CRC-32 of each block of data that comes in pieces of any size. */
export class BlockCrcs {
  /** Four bytes for each block that is done, in a buffer that grows. */
  private done = Buffer.allocUnsafe(1024);
  private count = 0;
  private current = 0;
  private filled = 0;

  update(bytes: Uint8Array): void {
    for (let offset = 0; offset < bytes.byteLength;) {
      const take = Math.min(blockBytes - this.filled, bytes.byteLength - offset);
      this.current = crc32(bytes.subarray(offset, offset + take), this.current);
      this.filled += take;
      offset += take;
      if (this.filled === blockBytes) this.push();
    }
  }

  private push(): void {
    if ((this.count + 1) * 4 > this.done.byteLength) {
      const larger = Buffer.allocUnsafe(this.done.byteLength * 2);
      this.done.copy(larger, 0, 0, this.count * 4);
      this.done = larger;
    }
    this.done.writeUInt32BE(this.current, this.count++ * 4);
    this.current = 0;
    this.filled = 0;
  }

  /** Four bytes for each block, the last one may be shorter. */
  finish(): Uint8Array {
    if (this.filled) this.push();
    return this.done.subarray(0, this.count * 4);
  }
}

/** The CRCs of so many blocks are looked up at once: those of 1 GiB of data. */
export const crcWindowBlocks = 16_384;

/** The CRCs of the blocks of a file, looked up in windows, so that a huge file does not need all of them at once. */
export class CrcWindows {
  private window: { first: number; crcs: Buffer } | undefined;

  constructor(readonly blocks: number, private readonly lookup: (first: number, last: number) => Uint8Array | undefined) {}

  /** The CRC of a block, or undefined if the CRCs are gone, with the object that the file belonged to. */
  at(block: number): number | undefined {
    let window = this.window;
    if (!window || block < window.first || block >= window.first + window.crcs.byteLength / 4) {
      const crcs = this.lookup(block, Math.min(this.blocks, block + crcWindowBlocks) - 1);
      if (!crcs) return undefined;
      window = this.window = { first: block, crcs: Buffer.from(crcs.buffer, crcs.byteOffset, crcs.byteLength) };
    }
    return window.crcs.readUInt32BE((block - window.first) * 4);
  }
}

/** What plain data has to match. */
export interface BlockCheck {
  readonly size: number;
  /** The CRCs that are known already, beginning with the first block that the read touches. */
  readonly loaded: { readonly first: number; readonly crcs: Uint8Array };
  /** Looks up the CRCs of the blocks first to last, four bytes each, when the read gets beyond those that are loaded. */
  readonly more: (first: number, last: number) => Uint8Array | Promise<Uint8Array>;
  readonly name: string;
  /** Reads a piece from somewhere else that passes the test, when the one here is damaged, or could not be read if damaged is false. */
  readonly again?: (position: number, length: number, valid: (data: Uint8Array) => Promise<boolean>, damaged: boolean) => Promise<Uint8Array | undefined>;
}

/** The first block of a piece that does not match its CRC. The CRCs begin with the block called first. */
function damagedBlock(found: Uint32Array, { first, crcs }: BlockCheck['loaded'], position: number): number | undefined {
  const expected = Buffer.from(crcs.buffer, crcs.byteOffset, crcs.byteLength);
  for (let index = 0; index < found.length; index++) {
    const block = position / blockBytes + index;
    if (found[index] !== expected.readUInt32BE((block - first) * 4)) return block;
  }
  return undefined;
}

/** The blocks that a range of data of some size touches. */
export function blocksOf(start: number, end: number): { first: number; last: number } {
  return { first: Math.floor(start / blockBytes), last: Math.ceil(end / blockBytes) - 1 };
}

/** Reads a range. With a check, it reads whole blocks and compares each with its CRC-32 before it gives out any byte of it. */
export async function* readPlain(source: BlobSource, start: number, end: number, check?: BlockCheck): AsyncGenerator<Uint8Array> {
  if (start >= end) return;
  const from = check ? check.loaded.first * blockBytes : start;
  const to = check ? Math.min(check.size, end + blockBytes - 1 - (end + blockBytes - 1) % blockBytes) : end;
  function* pieces() {
    for (let position = from; position < to; position += readBytes) yield { position, length: Math.min(readBytes, to - position) };
  }
  let position = from;
  let window = check?.loaded;
  /** The CRCs of the piece that begins at position, looked up in windows of many blocks. */
  const crcsOf = async (length: number) => {
    const first = position / blockBytes;
    const last = Math.ceil((position + length) / blockBytes) - 1;
    if (last >= window!.first + window!.crcs.byteLength / 4) {
      const until = Math.min(Math.ceil(to / blockBytes), first + crcWindowBlocks) - 1;
      window = { first, crcs: await check!.more(first, until) };
    }
    return window!;
  };
  const valid = (length: number) => async (piece: Uint8Array) => piece.byteLength === length && damagedBlock(await blockCrcs(piece, blockBytes), await crcsOf(length), position) === undefined;
  const here = readAhead(source, pieces());
  // After a file here could not be read, such as one that is too short, the rest comes from another node.
  let failure: { error: unknown } | undefined;
  try {
    while (position < to) {
      let data: Uint8Array | undefined;
      if (!failure) {
        try {
          const next = await here.next();
          if (next.done) break;
          data = next.value;
        } catch (error) {
          if (!check?.again) throw error;
          failure = { error };
        }
      }
      if (data === undefined) {
        const length = Math.min(readBytes, to - position);
        data = await check!.again!(position, length, valid(length), false);
        if (!data) throw failure!.error;
      } else if (check) {
        const block = damagedBlock(await blockCrcs(data, blockBytes), await crcsOf(data.byteLength), position);
        if (block !== undefined) {
          const other = await check.again?.(position, data.byteLength, valid(data.byteLength), true);
          if (!other) throw new Error(`The stored data failed its integrity check: block ${block} of ${check.name} does not match its CRC-32${check.again ? ' on any node' : ''}`);
          readBuffers.give(data);
          data = other;
        }
      }
      const piece = position >= start && position + data.byteLength <= end ? data
        : data.subarray(Math.max(0, start - position), Math.min(data.byteLength, end - position));
      position += data.byteLength;
      yield piece;
    }
  } finally {
    await here.return(undefined);
  }
}

export async function* readSealed(
  source: BlobSource, dataKey: Uint8Array, size: number, start: number, end: number,
): AsyncGenerator<Uint8Array> {
  if (start >= end) return;
  const unsealer = new Unsealer(dataKey, await source.read(0, sealedSaltBytes));
  const chunksPerRead = readBytes / sealedChunkBytes;
  const last = Math.ceil(end / sealedChunkBytes);
  let chunk = Math.floor(start / sealedChunkBytes);
  function* pieces() {
    for (let first = chunk; first < last; first += chunksPerRead) {
      const position = sealedOffset(first);
      yield { position, length: Math.min(sealedOffset(Math.min(last, first + chunksPerRead)), sealedSize(size)) - position };
    }
  }
  for await (const data of readAhead(source, pieces())) {
    for (let offset = 0; offset < data.byteLength; offset += sealedChunkBytes + sealedTagBytes, chunk++) {
      const plain = unsealer.open(chunk, data.subarray(offset, offset + sealedChunkBytes + sealedTagBytes));
      const base = chunk * sealedChunkBytes;
      yield plain.subarray(Math.max(0, start - base), Math.min(plain.byteLength, end - base));
    }
    readBuffers.give(data);
  }
}
