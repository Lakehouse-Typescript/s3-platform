import { randomUUID } from 'node:crypto';
import type { BlobSource } from './blob-files.js';
import { checkedRange, readSegment, type Checks } from './integrity.js';
import { readBuffers } from './read-buffers.js';
import type { MetadataReader, Segment } from './reader.js';
import type { FileRepair } from './repair.js';
import type { ByteRange, ObjectVersion, OpenObject } from './types.js';

/** Multipart objects with more parts than this in the requested range take a lease instead of opening every file. */
const maxOpenSegments = 16;

interface MultipartStore {
  readonly reader: MetadataReader;
  readonly repair: FileRepair;
  readonly clustered: boolean;
  source(blob: string): Promise<BlobSource | undefined>;
  keep(files: readonly string[]): () => void;
  lease(id: string): Promise<void>;
  endLease(id: string): Promise<void>;
}

export async function openSegments(info: ObjectVersion, upload: string, store: MultipartStore): Promise<OpenObject | undefined> {
  // Opened files survive their removal. With many parts, a lease keeps the parts and their files in place instead.
  const opened = new Map<string, BlobSource>();
  const retained = new Map<string, Checks>();
  const checksFor = (segment: Segment) => store.repair.checks(
    segment.blob, `part ${segment.number} of ${JSON.stringify(info.key)}`, segment.checksums, segment.crcs, segment.size,
  );
  let segments: Segment[] | undefined;
  const closeAll = async () => { await Promise.all([...opened.values()].map((source) => source.close())); };
  const partCount = info.partCount ?? 1;
  let lease: string | undefined;
  let release: (() => void) | undefined;
  if (partCount > maxOpenSegments && store.clustered) {
    // Any node may be reading it, and the one that leads would not know of a lease.
    segments = store.reader.segments(upload);
    if (segments.length !== partCount) return;
    release = store.keep(segments.flatMap(({ blob }) => blob.startsWith('f:') ? [blob.slice(2)] : []));
    // Small parts are in memory, so there is nothing to close.
    try {
      for (const { blob } of segments) {
        if (!blob.startsWith('i:')) continue;
        const source = await store.source(blob);
        if (!source) { release(); return; }
        opened.set(blob, source);
      }
    } catch (error) { release(); throw error; }
  } else if (partCount > maxOpenSegments) {
    lease = randomUUID();
    await store.lease(lease);
    let present: boolean;
    try { present = store.reader.segments(upload, 0, 1).length > 0; }
    catch (error) { await store.endLease(lease); throw error; }
    if (!present) { await store.endLease(lease); return; }
  } else {
    segments = store.reader.segments(upload);
    try {
      for (const segment of segments) {
        if (!info.encryption) retained.set(segment.blob, checksFor(segment));
        const source = await store.source(segment.blob);
        if (!source) { await closeAll(); return; }
        opened.set(segment.blob, source);
      }
    } catch (error) { await closeAll(); throw error; }
    if (segments.length !== partCount) { await closeAll(); return; }
  }
  const readSegments = async function* (range?: ByteRange, dataKey?: Uint8Array): AsyncGenerator<Uint8Array> {
    const { start, end } = checkedRange(range, info.size);
    if (start === end) return;
    for (const segment of segments ?? store.reader.segments(upload, start, end)) {
      if (segment.start >= end || segment.start + segment.size <= start) continue;
      const checks = info.encryption ? undefined : retained.get(segment.blob) ?? checksFor(segment);
      const source = opened.get(segment.blob) ?? await store.source(segment.blob);
      if (!source) throw new Error('A part of the object is missing');
      try {
        const data = readSegment(source, segment, start, end, dataKey, checks);
        yield* info.encryption ? store.repair.watched(segment.blob, source, data) : data;
      } finally { if (!opened.has(segment.blob)) await source.close(); }
    }
  };
  return {
    info, read: readSegments, recycle: piece => readBuffers.give(piece),
    close: async () => {
      try { await closeAll(); } finally {
        release?.();
        if (lease !== undefined) await store.endLease(lease);
      }
    },
  };
}
