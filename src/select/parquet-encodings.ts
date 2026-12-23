/** Reads the bytes of a page one after the other. Throws a RangeError where they end too early. */
export class PageBytes {
  position = 0;
  constructor(readonly bytes: Buffer) {}

  take(length: number): Buffer {
    if (length < 0 || length > this.bytes.length - this.position) throw new RangeError('A page ends too early');
    return this.bytes.subarray(this.position, this.position += length);
  }

  integer(): number { return this.take(4).readUInt32LE(); }

  varint(): number {
    let value = 0;
    for (let factor = 1; factor < 2 ** 49; factor *= 128) {
      const byte = this.take(1)[0]!;
      value += (byte & 127) * factor;
      if (byte < 128) return value;
    }
    throw new RangeError('A number is too long');
  }

  /** A 64-bit number that may be negative. */
  zigzag(): bigint {
    let value = 0n;
    for (let shift = 0n; shift < 70n; shift += 7n) {
      const byte = this.take(1)[0]!;
      value |= BigInt(byte & 127) << shift;
      if (byte < 128) return value >> 1n ^ -(value & 1n);
    }
    throw new RangeError('A number is too long');
  }
}

/** Reads numbers that take the same few bits each, from the lowest bit on. */
function unpack(bytes: Buffer, width: number, count: number, output: Uint32Array, start: number): void {
  const mask = 2 ** width;
  let [buffer, available, position] = [0, 0, 0];
  for (let index = 0; index < count; index += 1) {
    while (available < width) { buffer += bytes[position++]! * 2 ** available; available += 8; }
    output[start + index] = buffer % mask;
    buffer = Math.floor(buffer / mask);
    available -= width;
  }
}

/** The mixture of repeated and packed numbers that levels and references to a dictionary have. */
export function readRuns(page: PageBytes, width: number, count: number): Uint32Array {
  const output = new Uint32Array(count);
  if (width > 32) throw new RangeError('A number has too many bits');
  if (width === 0) return output;
  for (let filled = 0; filled < count;) {
    const head = page.varint();
    if (head & 1) {
      const packed = Math.floor(head / 2) * 8;
      const wanted = Math.min(packed, count - filled);
      // The last run may be cut off after the last number.
      const bytes = page.take(Math.min(packed / 8 * width, page.bytes.length - page.position));
      if (bytes.length * 8 < wanted * width) throw new RangeError('A page ends too early');
      unpack(bytes, width, wanted, output, filled);
      filled += wanted;
    } else {
      const length = Math.floor(head / 2);
      if (!length) throw new RangeError('A page has an empty run');
      const value = page.take(Math.ceil(width / 8)).readUIntLE(0, Math.ceil(width / 8));
      output.fill(value, filled, filled += Math.min(length, count - filled));
    }
  }
  return output;
}

/** Numbers that are stored as differences from one to the next. */
export function readDeltas(page: PageBytes, limit: number): bigint[] {
  const [blockSize, blockParts, total] = [page.varint(), page.varint(), page.varint()];
  const partSize = blockSize / blockParts;
  if (total > limit || !Number.isInteger(partSize) || partSize < 8 || partSize % 8 || blockSize > 1 << 20) throw new RangeError('The head of a delta encoding is wrong');
  const values: bigint[] = [];
  let value = page.zigzag();
  if (total) values.push(value);
  while (values.length < total) {
    const minimum = page.zigzag();
    const widths = page.take(blockParts);
    for (const width of widths) {
      if (values.length >= total) break;
      if (width > 64) throw new RangeError('A number has too many bits');
      const packed = page.take(partSize / 8 * width);
      let [buffer, available, position] = [0n, 0, 0];
      const mask = (1n << BigInt(width)) - 1n;
      for (let index = 0; index < partSize && values.length < total; index += 1) {
        while (available < width) { buffer |= BigInt(packed[position++]!) << BigInt(available); available += 8; }
        value = BigInt.asIntN(64, value + minimum + (buffer & mask));
        buffer >>= BigInt(width);
        available -= width;
        values.push(value);
      }
    }
  }
  return values;
}

export function readDeltaLengths(page: PageBytes, limit: number): Buffer[] {
  return readDeltas(page, limit).map((length) => page.take(Number(length)));
}

/** Texts that begin like the one before them. Together they can be far longer than the page, so each one is announced. */
export function readDeltaTexts(page: PageBytes, limit: number, announce: (bytes: number) => void): Buffer[] {
  const prefixes = readDeltas(page, limit);
  const suffixes = readDeltaLengths(page, limit);
  if (prefixes.length !== suffixes.length) throw new RangeError('A page has texts without an end');
  let previous = Buffer.alloc(0);
  return suffixes.map((suffix, index) => {
    const shared = Number(prefixes[index]);
    if (shared < 0 || shared > previous.length) throw new RangeError('A text begins like one that is shorter');
    announce(shared + suffix.length);
    previous = shared ? Buffer.concat([previous.subarray(0, shared), suffix]) : Buffer.from(suffix);
    return previous;
  });
}

/** Numbers whose first bytes come first, then all their second bytes, and so on. */
export function joinStreams(bytes: Buffer, width: number): Buffer {
  const output = Buffer.allocUnsafe(bytes.length);
  const count = bytes.length / width;
  if (!Number.isInteger(count)) throw new RangeError('A page ends too early');
  for (let index = 0; index < count; index += 1) for (let byte = 0; byte < width; byte += 1) output[index * width + byte] = bytes[byte * count + index]!;
  return output;
}
