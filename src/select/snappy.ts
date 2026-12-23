/** Unpacks a block in the format of Snappy. Undefined if it is damaged, or does not have the size that it should. */
export function unsnappy(input: Uint8Array, expected: number): Buffer | undefined {
  let position = 0;
  let size = 0;
  for (let shift = 0; ; shift += 7) {
    const byte = input[position++];
    if (byte === undefined || shift > 28) return;
    size += (byte & 127) * 2 ** shift;
    if (byte < 128) break;
  }
  if (size !== expected) return;
  const output = Buffer.allocUnsafe(size);
  let written = 0;
  const number = (bytes: number) => {
    let value = 0;
    for (let index = 0; index < bytes; index += 1) value += (input[position + index] ?? NaN) * 256 ** index;
    position += bytes;
    return value;
  };
  while (position < input.length) {
    const tag = input[position++]!;
    if ((tag & 3) === 0) {
      const short = tag >> 2;
      const length = (short < 60 ? short : number(short - 59)) + 1;
      if (!(position + length <= input.length && written + length <= size)) return;
      output.set(input.subarray(position, position + length), written);
      position += length;
      written += length;
      continue;
    }
    const length = (tag & 3) === 1 ? (tag >> 2 & 7) + 4 : (tag >> 2) + 1;
    const offset = (tag & 3) === 1 ? (tag >> 5) * 256 + number(1) : number((tag & 3) === 2 ? 2 : 4);
    if (!(offset > 0 && offset <= written && written + length <= size)) return;
    if (offset >= length) output.copyWithin(written, written - offset, written - offset + length);
    // The copy may overlap what it writes, and then repeats it.
    else for (let index = 0; index < length; index += 1) output[written + index] = output[written - offset + index]!;
    written += length;
  }
  return written === size ? output : undefined;
}
