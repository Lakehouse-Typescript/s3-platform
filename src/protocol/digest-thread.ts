import { parentPort, receiveMessageOnPort } from 'node:worker_threads';
import type { ChecksumAlgorithm } from './checksums.js';
import { Digests } from './digests.js';
import { Md5, md5Lanes, updateTogether, type Md5Piece } from './md5.js';

/** A piece of a stream. The first one has the options. */
export interface DigestMessage {
  readonly stream: number;
  readonly start?: { readonly algorithms: readonly ChecksumAlgorithm[]; readonly sections: boolean };
  /** Without data, the message says that nobody needs the digests of the stream any more. */
  readonly data?: SharedArrayBuffer;
  readonly length: number;
  /** Where sections end within the piece. */
  readonly ends: readonly number[];
  readonly last: boolean;
}

export interface DigestReply {
  readonly stream: number;
  readonly data: SharedArrayBuffer;
  /** SHA-256 of the sections that ended in the piece. */
  readonly sections: readonly string[];
  readonly checksums?: ReturnType<Digests['finish']>;
}

interface Stream {
  readonly digests: Digests;
  /** Half of the work would be MD5, so it is computed for several streams at once. */
  readonly md5?: Md5;
}

const port = parentPort!;
const streams = new Map<number, Stream>();
/** Among this many messages there are usually some of enough different streams. */
const lookAhead = 16;

function open({ algorithms, sections }: NonNullable<DigestMessage['start']>): Stream {
  if (!md5Lanes || !algorithms.includes('md5')) return { digests: new Digests(algorithms, sections) };
  return { digests: new Digests(algorithms.filter((algorithm) => algorithm !== 'md5'), sections), md5: new Md5() };
}

/** Takes the next message of each stream out of the queue, for as many streams as can be hashed together. */
function takeBatch(queue: DigestMessage[]): DigestMessage[] {
  const batch = new Map<number, DigestMessage>();
  for (const message of queue) {
    if (!batch.has(message.stream)) batch.set(message.stream, message);
    if (batch.size >= md5Lanes) break;
  }
  for (const message of batch.values()) queue.splice(queue.indexOf(message), 1);
  return [...batch.values()];
}

function digestSections({ digests }: Stream, bytes: Uint8Array, ends: readonly number[]): string[] {
  const sections: string[] = [];
  let from = 0;
  for (const end of ends) {
    if (end > from) digests.update(bytes.subarray(from, end));
    sections.push(digests.endSection());
    from = end;
  }
  if (from < bytes.byteLength) digests.update(bytes.subarray(from));
  return sections;
}

function digest(batch: readonly DigestMessage[]): void {
  const pieces: Md5Piece[] = [];
  const finished: (() => void)[] = [];
  for (const { stream: id, start, data, length, ends, last } of batch) {
    if (start) streams.set(id, open(start));
    const stream = streams.get(id)!;
    if (last) streams.delete(id);
    if (!data) continue;
    const bytes = new Uint8Array(data, 0, length);
    const { digests, md5 } = stream;
    if (md5) pieces.push({ md5, bytes, last });
    const sections = digestSections(stream, bytes, ends);
    finished.push(() => {
      const checksums = last ? { checksums: [...digests.finish(), ...(md5 ? [['md5', md5.state] as const] : [])] } : {};
      port.postMessage({ stream: id, data, sections, ...checksums } satisfies DigestReply);
    });
  }
  updateTogether(pieces);
  for (const reply of finished) reply();
}

port.on('message', (first: DigestMessage) => {
  const queue = [first];
  while (queue.length) {
    while (queue.length < lookAhead) {
      const next = receiveMessageOnPort(port) as { readonly message: DigestMessage } | undefined;
      if (!next) break;
      queue.push(next.message);
    }
    digest(takeBatch(queue));
  }
});
