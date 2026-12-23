import { parentPort } from 'node:worker_threads';
import type { ChecksumAlgorithm } from './checksums.js';
import { Digests } from './digests.js';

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

const port = parentPort!;
const streams = new Map<number, Digests>();

port.on('message', ({ stream, start, data, length, ends, last }: DigestMessage) => {
  if (start) streams.set(stream, new Digests(start.algorithms, start.sections));
  const digests = streams.get(stream)!;
  if (last) streams.delete(stream);
  if (!data) return;
  const bytes = new Uint8Array(data, 0, length);
  const sections: string[] = [];
  let from = 0;
  for (const end of ends) {
    if (end > from) digests.update(bytes.subarray(from, end));
    sections.push(digests.endSection());
    from = end;
  }
  if (from < length) digests.update(bytes.subarray(from));
  port.postMessage({ stream, data, sections, ...(last ? { checksums: digests.finish() } : {}) } satisfies DigestReply);
});
