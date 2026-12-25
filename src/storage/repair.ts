import { stat } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import type { ClusterNode } from '../cluster/node.js';
import type { Checksums } from '../protocol/checksums.js';
import { blockBytes, CrcWindows, isLocal, isMissing, type BlobFiles, type BlobSource } from './blob-files.js';
import { blockCrcs } from './block-check.js';
import type { Checks } from './integrity.js';
import { readBuffers } from './read-buffers.js';
import type { MetadataReader } from './reader.js';
import { crcRowBlocks } from './schema.js';
import type { ThreadClient, ReaderCommands } from './thread-client.js';

/** After a repair of a file has failed, others wait this long. */
const repairPauseMs = 60_000;
/** Repairs and examinations of files that run at once. Up to the second number wait, and the scrub waits while that many do. */
const [repairsAtOnce, queuedRepairs] = [2, 100];
/** The scrub reads files in pieces of this size, a multiple of the size of a block. */
const scrubBytes = 512 * 1024;

export interface ScrubOptions {
  readonly bytesPerSecond?: number; readonly signal?: AbortSignal;
  /** Begins after the file of this name, where an earlier pass stopped. */
  readonly after?: string;
  /** Ends with the file of this name. Without an end, a pass could chase new files for ever and never get back to old ones. */
  readonly until?: string | undefined;
  /** Learns of each file that has been checked. */
  readonly progress?: (file: string) => void;
}

export class FileRepair {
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
  private scrubbedBytes = 0;
  private damagedFiles = 0;
  private repairedFiles = 0;

  constructor(
    private readonly files: BlobFiles,
    private readonly reader: MetadataReader,
    private readonly scanner: ThreadClient<ReaderCommands>,
    private readonly cluster: ClusterNode | undefined,
    private readonly keep: (files: readonly string[]) => () => void,
    private readonly report: (error: unknown) => void,
  ) {}

  private get closing(): boolean { return this.stopping.signal.aborted; }
  stop(): void { this.stopping.abort(); }

  async drain(): Promise<void> {
    await Promise.all(this.checking.values());
    await Promise.all(this.repairs.values());
  }

  /** What reads of the data behind a reference compare it with. Known says whether it had CRCs when the object was looked up. */
  checks(blob: string, name: string, checksums: Checksums | undefined, known: boolean, size: number): Checks {
    const again = this.cluster && blob.startsWith('f:') ? (position: number, length: number, valid: (data: Uint8Array) => Promise<boolean>, damaged: boolean, source: BlobSource) => {
      // A node that does not have the file yet fetches it anyway.
      if (isLocal(source)) this.repair(blob.slice(2), () => Promise.resolve(name), source, damaged);
      return this.cluster!.readElsewhere(blob.slice(2), position, length, valid);
    } : undefined;
    // A single SQLite row covers 128 MiB. Keep that row with small readers and
    // leave larger files on the windowed path, regardless of the requested range.
    const saved = known && size <= crcRowBlocks * blockBytes ? this.reader.blockCrcs(blob, 0, Math.ceil(size / blockBytes) - 1) : undefined;
    const blocks = (first: number, last: number) => saved?.subarray(first * 4, (last + 1) * 4) ?? this.reader.blockCrcs(blob, first, last);
    return { name, checksums, known, blocks, ...(again ? { again } : {}) };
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
  async *watched(blob: string, source: BlobSource, data: AsyncGenerator<Uint8Array>): AsyncGenerator<Uint8Array> {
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
  async scrub({ bytesPerSecond = Infinity, signal, after: from = '', until = this.lastScrubFile(), progress }: ScrubOptions = {}): Promise<{ files: number; bytes: number }> {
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
    const owners = await this.scanner.call('owners', 'f:' + file).catch((): string[] => []);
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
  async verifyFetched(file: string): Promise<void> {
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
}
