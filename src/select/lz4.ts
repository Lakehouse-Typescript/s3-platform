/** Unpacks a block in the format of LZ4. Undefined if it is damaged, or does not have the size that it should. */
export function unlz4(input: Uint8Array, expected: number): Buffer | undefined {
  const output = Buffer.allocUnsafe(expected);
  let position = 0;
  let written = 0;
  /** A length of 15 goes on in the next bytes, as long as they are 255. */
  const more = (start: number): number => {
    let value = start;
    if (value !== 15) return value;
    for (;;) {
      const byte = input[position++];
      if (byte === undefined) return NaN;
      value += byte;
      if (byte !== 255) return value;
    }
  };
  while (position < input.length) {
    const token = input[position++]!;
    const literals = more(token >> 4);
    if (!(position + literals <= input.length && written + literals <= expected)) return;
    output.set(input.subarray(position, position + literals), written);
    position += literals;
    written += literals;
    // The last sequence has no match.
    if (position === input.length) break;
    const offset = (input[position] ?? NaN) + (input[position + 1] ?? NaN) * 256;
    position += 2;
    const length = more(token & 15) + 4;
    if (!(offset > 0 && offset <= written && written + length <= expected)) return;
    if (offset >= length) output.copyWithin(written, written - offset, written - offset + length);
    // The copy may overlap what it writes, and then repeats it.
    else for (let index = 0; index < length; index += 1) output[written + index] = output[written - offset + index]!;
    written += length;
  }
  return written === expected ? output : undefined;
}

/**
 * Unpacks what Hadoop writes for LZ4: blocks, each after its size unpacked and packed, in four bytes with the highest first.
 * Some programs write a plain block instead, as Arrow knows.
 */
export function unlz4Hadoop(input: Uint8Array, expected: number): Buffer | undefined {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const parts: Buffer[] = [];
  let position = 0;
  let total = 0;
  while (position + 8 <= input.length) {
    const [size, packed] = [view.getUint32(position), view.getUint32(position + 4)];
    position += 8;
    const part = position + packed <= input.length && total + size <= expected ? unlz4(input.subarray(position, position + packed), size) : undefined;
    if (!part) return unlz4(input, expected);
    parts.push(part);
    position += packed;
    total += size;
  }
  return position === input.length && total === expected ? Buffer.concat(parts, total) : unlz4(input, expected);
}
