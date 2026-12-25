import { createChecksum, type ChecksumAlgorithm, type Checksums } from '../protocol/checksums.js';
import { digestStream } from '../protocol/digest-stream.js';
import { BlockCrcs, blocksOf, crcWindowBlocks, InlineSource, readPlain, readSealed, type BlobSource, type BlockCheck } from './blob-files.js';
import { readBuffers } from './read-buffers.js';
import type { Segment } from './reader.js';
import type { ByteRange } from './types.js';

/** Objects in the database larger than this have CRCs of blocks, so that a range of one is checked without all of it. */
export const inlineCrcBytes = 1024 * 1024;

export function checkedRange(range: ByteRange | undefined, size: number): ByteRange {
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
export interface Checks extends Expected {
  /** Whether the data had CRCs when its object was looked up. Removing the object removes them, also while somebody reads it. */
  readonly known: boolean;
  blocks(first: number, last: number): Uint8Array | undefined;
  readonly again?: (...args: [...Parameters<NonNullable<BlockCheck['again']>>, source: BlobSource]) => ReturnType<NonNullable<BlockCheck['again']>>;
}

/** Reads a range. Encrypted data proves itself piece by piece, and plain data block by block. */
export function readRange(source: BlobSource, size: number, range?: ByteRange, dataKey?: Uint8Array, checks?: Checks): AsyncGenerator<Uint8Array> {
  const { start, end } = checkedRange(range, size);
  if (dataKey) return readSealed(source, dataKey, size, start, end);
  if (!checks || start === end) return readPlain(source, start, end);
  const { first, last } = blocksOf(start, end);
  const whole = end - start === size;
  if (source instanceof InlineSource && (whole || size <= inlineCrcBytes)) return readInline(source, start, end, checks);
  if (!checks.known) {
    const data = readPlain(source, start, end);
    return whole ? checkedData(data, size, checks) : data;
  }
  return verifiedRange(source, size, start, end, first, last, checks);
}

/**
 * A writer may retire the database rows while an open handle still owns the old bytes.
 * Only in that case, rebuild one file's block checks from the original object or part
 * digest. Verify the digest before using any rebuilt CRC, even for a one-byte range.
 */
async function* verifiedRange(
  source: BlobSource, size: number, start: number, end: number, first: number, last: number, checks: Checks,
): AsyncGenerator<Uint8Array> {
  let recovered: Uint8Array | undefined;
  const load = async (from: number, until: number) => {
    if (!recovered) {
      const known = checks.blocks(from, until);
      if (known) return known;
      if (!Object.keys(checks.checksums ?? {}).length) throw new Error(`Missing block checksums for ${checks.name}`);
      const blocks = new BlockCrcs();
      for await (const piece of checkedData(readPlain(source, 0, size), size, checks)) {
        blocks.update(piece);
        if (!(source instanceof InlineSource)) readBuffers.give(piece);
      }
      recovered = blocks.finish();
    }
    return recovered.subarray(from * 4, (until + 1) * 4);
  };
  const crcs = await load(first, Math.min(last, first + crcWindowBlocks - 1));
  const { again } = checks;
  yield* readPlain(source, start, end, {
    size, loaded: { first, crcs }, more: load, name: checks.name,
    ...(again ? { again: (position, length, valid, damaged) => again(position, length, valid, damaged, source) } : {}),
  });
}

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

export function readSegment(source: BlobSource, segment: Segment, start: number, end: number, dataKey?: Uint8Array, checks?: Checks): AsyncGenerator<Uint8Array> {
  return readRange(source, segment.size, {
    start: Math.max(0, start - segment.start), end: Math.min(segment.size, end - segment.start),
  }, dataKey, checks);
}
