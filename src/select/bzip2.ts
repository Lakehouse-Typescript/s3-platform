import { S3Error } from '../protocol/errors.js';

const invalid = (): never => { throw new S3Error('InvalidCompressionFormat', 'The object is not in the BZIP2 format, or it is damaged.'); };

const blockMagic = 0x314159265359;
const endMagic = 0x177245385090;

const crcTable = Uint32Array.from({ length: 256 }, (_, index) => {
  let value = index << 24;
  for (let bit = 0; bit < 8; bit += 1) value = value < 0 ? value << 1 ^ 0x04c11db7 : value << 1;
  return value >>> 0;
});

/** Thrown inside when a block goes on in a piece that has not arrived. */
const incomplete = Symbol('incomplete');

class Bits {
  position = 0;
  constructor(readonly bytes: Uint8Array) {}

  read(count: number): number {
    let value = 0;
    for (let left = count; left > 0;) {
      const byte = this.bytes[this.position >> 3];
      if (byte === undefined) throw incomplete;
      const available = 8 - (this.position & 7);
      const taken = Math.min(available, left);
      value = value * 2 ** taken + (byte >> available - taken & (1 << taken) - 1);
      this.position += taken;
      left -= taken;
    }
    return value;
  }

  align(): void { this.position = this.position + 7 & ~7; }
}

/** How many bits the first look at a symbol takes. Most symbols are not longer. */
const shortBits = 10;
const longestCode = 20;

interface HuffmanTable {
  /** For every beginning of a short symbol, its value and its length. Zero if it is longer. */
  readonly short: Uint32Array;
  /** The first value of 20 bits that is too large for symbols of a length. */
  readonly ends: Uint32Array;
  readonly offsets: Int32Array;
  readonly symbols: Uint16Array;
}

function huffmanTable(lengths: Uint8Array): HuffmanTable {
  const [short, ends, offsets, symbols] = [new Uint32Array(1 << shortBits), new Uint32Array(longestCode + 1), new Int32Array(longestCode + 1), new Uint16Array(lengths.length)];
  let [code, count] = [0, 0];
  for (let length = 1; length <= longestCode; length += 1) {
    offsets[length] = count - code;
    for (let symbol = 0; symbol < lengths.length; symbol += 1) {
      if (lengths[symbol] !== length) continue;
      if (length <= shortBits) short.fill(symbol << 5 | length, code << shortBits - length, code + 1 << shortBits - length);
      symbols[count++] = symbol;
      code += 1;
    }
    if (code > 1 << length) invalid();
    ends[length] = code << longestCode - length;
    code <<= 1;
  }
  return { short, ends, offsets, symbols };
}

function readSymbol(bits: Bits, { short, ends, offsets, symbols }: HuffmanTable): number {
  const { bytes, position } = bits;
  const at = position >> 3;
  // Bytes after the end count as zeros here. The new position shows whether they were needed.
  const next = ((bytes[at]! << 24 | bytes[at + 1]! << 16 | bytes[at + 2]! << 8 | bytes[at + 3]!) << (position & 7)) >>> 32 - longestCode;
  const entry = short[next >> longestCode - shortBits]!;
  let length = entry & 31;
  let symbol = entry >> 5;
  if (!length) {
    length = shortBits + 1;
    while (length <= longestCode && next >= ends[length]!) length += 1;
    symbol = length > longestCode ? -1 : symbols[(next >> longestCode - length) + offsets[length]!] ?? -1;
  }
  bits.position = position + length;
  if (bits.position > bytes.length * 8) throw incomplete;
  return symbol < 0 ? invalid() : symbol;
}

function readTables(bits: Bits, symbolCount: number): { readonly tables: HuffmanTable[]; readonly selectors: Uint8Array } {
  const tableCount = bits.read(3);
  const selectorCount = bits.read(15);
  if (tableCount < 2 || tableCount > 6 || !selectorCount) invalid();
  const recent = Array.from({ length: tableCount }, (_, index) => index);
  const selectors = new Uint8Array(selectorCount);
  for (let index = 0; index < selectorCount; index += 1) {
    let place = 0;
    while (bits.read(1)) if (++place >= tableCount) invalid();
    const [table] = recent.splice(place, 1);
    recent.unshift(table!);
    selectors[index] = table!;
  }
  const tables = Array.from({ length: tableCount }, () => {
    const lengths = new Uint8Array(symbolCount);
    let length = bits.read(5);
    for (let symbol = 0; symbol < symbolCount; symbol += 1) {
      while (bits.read(1)) length += bits.read(1) ? -1 : 1;
      if (length < 1 || length > longestCode) invalid();
      lengths[symbol] = length;
    }
    return huffmanTable(lengths);
  });
  return { tables, selectors };
}

/** Undoes the run lengths that bzip2 begins with, and checks the result. */
function expandRuns(links: Uint32Array, count: number, origin: number, expected: number): Buffer {
  let output = Buffer.allocUnsafe(count + 1024);
  let [size, crc, run, previous] = [0, 0xffffffff, 0, -1];
  let position = links[origin]! >>> 8;
  for (let index = 0; index < count; index += 1) {
    const entry = links[position]!;
    const byte = entry & 255;
    position = entry >>> 8;
    let copies = 1;
    if (run === 4) { copies = byte; run = 0; }
    else { run = byte === previous ? run + 1 : 1; previous = byte; }
    if (size + copies > output.length) output = Buffer.concat([output], output.length * 2);
    for (; copies > 0; copies -= 1) {
      output[size++] = previous;
      crc = crc << 8 ^ crcTable[crc >>> 24 ^ previous]!;
    }
    if (run === 0) previous = -1;
  }
  if (~crc >>> 0 !== expected) invalid();
  return output.subarray(0, size);
}

function readBlock(bits: Bits, blockSize: number): Buffer {
  const expected = bits.read(32);
  // An old way of dealing with repetitive data, which no program has written for decades.
  if (bits.read(1)) invalid();
  const origin = bits.read(24);
  const groups = bits.read(16);
  const used: number[] = [];
  for (let group = 0; group < 16; group += 1) {
    if (!(groups >> 15 - group & 1)) continue;
    const members = bits.read(16);
    for (let index = 0; index < 16; index += 1) if (members >> 15 - index & 1) used.push(group * 16 + index);
  }
  if (!used.length) invalid();
  // The bytes, with the one that came last at the front.
  const alphabet = Uint8Array.from(used);
  const { tables, selectors } = readTables(bits, alphabet.length + 2);
  const end = alphabet.length + 1;
  const links = new Uint32Array(blockSize);
  const totals = new Uint32Array(257);
  let [count, selector, left] = [0, 0, 0];
  let table = tables[0]!;
  let [run, weight] = [0, 1];
  const add = (byte: number, copies: number) => {
    if (count + copies > blockSize) invalid();
    links.fill(byte, count, count + copies);
    totals[byte + 1]! += copies;
    count += copies;
  };
  for (;;) {
    if (left === 0) {
      if (selector >= selectors.length) invalid();
      table = tables[selectors[selector++]!]!;
      left = 50;
    }
    left -= 1;
    const symbol = readSymbol(bits, table);
    if (symbol <= 1) {
      run += weight << symbol;
      weight *= 2;
      if (run > blockSize) invalid();
      continue;
    }
    if (run) { add(alphabet[0]!, run); run = 0; }
    weight = 1;
    if (symbol === end) break;
    const byte = alphabet[symbol - 1]!;
    for (let index = symbol - 1; index > 0; index -= 1) alphabet[index] = alphabet[index - 1]!;
    alphabet[0] = byte;
    if (count >= blockSize) invalid();
    links[count++] = byte;
    totals[byte + 1]! += 1;
  }
  if (origin >= count) invalid();
  for (let index = 1; index <= 256; index += 1) totals[index]! += totals[index - 1]!;
  for (let index = 0; index < count; index += 1) links[totals[links[index]! & 255]!++]! |= index << 8;
  return expandRuns(links, count, origin, expected);
}

/** Unpacks bzip2 data, also if several files were put together. */
export async function* bunzip2(source: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  let bits = new Bits(new Uint8Array(0));
  let blockSize = 0;
  let started = false;
  let combined = 0;
  /** Reads one part: the head of a file, a block, or an end. Undefined if there is nothing more. */
  const part = (last: boolean): Buffer | undefined => {
    if (blockSize === 0) {
      if (last && started && bits.position >> 3 === bits.bytes.length) return;
      if (bits.read(24) !== 0x425a68) invalid();
      const level = bits.read(8) - 48;
      if (level < 1 || level > 9) invalid();
      blockSize = level * 100_000;
      combined = 0;
      started = true;
      return Buffer.alloc(0);
    }
    const magic = bits.read(48);
    if (magic === blockMagic) {
      const expected = bits.read(32);
      bits.position -= 32;
      const block = readBlock(bits, blockSize);
      combined = ((combined << 1 | combined >>> 31) ^ expected) >>> 0;
      return block;
    }
    if (magic !== endMagic || bits.read(32) !== combined) invalid();
    bits.align();
    blockSize = 0;
    return Buffer.alloc(0);
  };
  const parts = function* (last: boolean) {
    for (;;) {
      const before = bits.position;
      let result: Buffer | undefined;
      try { result = part(last); }
      catch (error) {
        if (error !== incomplete) throw error;
        if (last) invalid();
        bits.position = before;
        return;
      }
      if (!result) return;
      if (result.length) yield result;
    }
  };
  for await (const piece of source) {
    // Most blocks need several pieces. Trying after each of them would do the same work again and again.
    const rest = bits.bytes.subarray(bits.position >> 3);
    const next = new Bits(Buffer.concat([rest, piece]));
    next.position = bits.position & 7;
    bits = next;
    if (bits.bytes.length < blockSize * 1.1 + 1000) continue;
    yield* parts(false);
  }
  yield* parts(true);
}
