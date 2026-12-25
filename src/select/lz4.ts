/**
 * Unpacks a block in the format of LZ4, which is the input from begin to finish, into output from start on and up to limit.
 * Returns where it stopped, or undefined if the block is damaged or does not fit.
 */
function unpack(input: Uint8Array, begin: number, finish: number, output: Buffer, start: number, limit: number): number | undefined {
  let position = begin;
  let written = start;
  /** A length of 15 goes on in the next bytes, as long as they are 255. */
  const more = (first: number): number => {
    let value = first;
    if (value !== 15) return value;
    for (;;) {
      const byte = position < finish ? input[position++]! : undefined;
      if (byte === undefined) return NaN;
      value += byte;
      if (byte !== 255) return value;
    }
  };
  while (position < finish) {
    const token = input[position++]!;
    const literals = more(token >> 4);
    if (!(position + literals <= finish && written + literals <= limit)) return;
    if (literals) output.set(input.subarray(position, position + literals), written);
    position += literals;
    written += literals;
    // The last sequence has no match.
    if (position === finish) break;
    const offset = position + 2 <= finish ? input[position]! + input[position + 1]! * 256 : NaN;
    position += 2;
    const length = more(token & 15) + 4;
    // A match cannot reach back before its own block.
    if (!(offset > 0 && offset <= written - start && written + length <= limit)) return;
    if (offset >= length) output.copyWithin(written, written - offset, written - offset + length);
    // The copy may overlap what it writes, and then repeats it.
    else for (let index = 0; index < length; index += 1) output[written + index] = output[written - offset + index]!;
    written += length;
  }
  return written;
}

/** Unpacks a block in the format of LZ4. Undefined if it is damaged, or does not have the size that it should. */
export function unlz4(input: Uint8Array, expected: number, output = Buffer.allocUnsafe(expected)): Buffer | undefined {
  return unpack(input, 0, input.length, output, 0, expected) === expected ? output : undefined;
}

/**
 * Unpacks what Hadoop writes for LZ4: blocks, each with its size unpacked in four bytes with the highest first,
 * and then one or more chunks of LZ4 that make up that size, each after its own size in the same way.
 * A size of zero ends the stream, as Hadoop writes after a large block. Some programs write a plain block instead, as Arrow knows.
 */
export function unlz4Hadoop(input: Uint8Array, expected: number): Buffer | undefined {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const output = Buffer.allocUnsafe(expected);
  const plain = () => unlz4(input, expected, output);
  let position = 0;
  let written = 0;
  while (position < input.length) {
    if (position + 4 > input.length) return plain();
    const end = written + view.getUint32(position);
    position += 4;
    // Hadoop writes an empty block only at the end, and no empty chunks.
    if (end === written && position === input.length) break;
    if (end === written || end > expected || position + 4 > input.length) return plain();
    while (written < end) {
      const packed = position + 4 <= input.length ? view.getUint32(position) : 0;
      position += 4;
      const reached = packed > 0 && position + packed <= input.length ? unpack(input, position, position + packed, output, written, end) : undefined;
      if (reached === undefined || reached === written) return plain();
      position += packed;
      written = reached;
    }
  }
  return written === expected ? output : plain();
}
