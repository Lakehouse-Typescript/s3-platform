import { loadModule } from './web-assembly.js';
import { xxhashModule } from './xxhash-wasm.js';

interface XxHashKernels {
  readonly memory: { readonly buffer: ArrayBuffer };
  /** Continues XXH64 with whole stripes. */
  xxh64(start: number, end: number): void;
  /** Continues XXH3 with whole blocks. */
  xxh3Blocks(start: number, end: number): void;
  /** Continues XXH3 with whole stripes, which begin at a place in the secret. */
  xxh3Stripes(start: number, end: number, secret: number): void;
}

const kernels = loadModule<XxHashKernels>(xxhashModule)!;
const memory = new Uint8Array(kernels.memory.buffer);
const secret = Buffer.from('b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db7240a4a4b7b3671fcb79e64eccc0e578825ad07dccff7221' +
  'b8084674f743248ee03590e6813a264c3c2852bb91c300cb88d0658b1b532ea371644897a20df94e3819ef46a9deacd8' +
  'a8fa763fe39c343ff9dcbbc7c70b4f1d8a51e04bcdb45931c89f7ec9d9787364eac5ac8334d3ebc3c581a0fffa1363eb' +
  '170ddd51b7f0da49d316552629d4689e2b16be587d47a1fc8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e', 'hex');
memory.set(secret);
const accumulators = 192;
const inputStart = 256;
const windowBytes = 256 * 1024;

const mask = (1n << 64n) - 1n;
const prime32 = [0x9e3779b1n, 0x85ebca77n, 0xc2b2ae3dn] as const;
const [prime1, prime2, prime3, prime4, prime5] = [
  0x9e3779b185ebca87n, 0xc2b2ae3d27d4eb4fn, 0x165667b19e3779f9n, 0x85ebca77c2b2ae63n, 0x27d4eb2f165667c5n,
] as const;
const [mix1, mix2] = [0x165667919e3779f9n, 0x9fb21c651e98df25n] as const;

const wrap = (value: bigint) => BigInt.asUintN(64, value);
const rotate = (value: bigint, bits: bigint) => wrap(value << bits | value >> 64n - bits);
const shiftXor = (value: bigint, bits: bigint) => value ^ value >> bits;
const fold = (a: bigint, b: bigint) => { const product = a * b; return product & mask ^ product >> 64n; };
function swap(value: bigint): bigint {
  const bytes = Buffer.allocUnsafe(8);
  bytes.writeBigUInt64LE(value);
  return bytes.readBigUInt64BE();
}

const avalanche64 = (hash: bigint) => shiftXor(wrap(shiftXor(wrap(shiftXor(hash, 33n) * prime2), 29n) * prime3), 32n);
const avalanche3 = (hash: bigint) => shiftXor(wrap(shiftXor(hash, 37n) * mix1), 32n);

const secret32 = (offset: number) => BigInt(secret.readUInt32LE(offset));
const secret64 = (offset: number) => secret.readBigUInt64LE(offset);
const secretPair = (offset: number) => secret64(offset) ^ secret64(offset + 8);

/** Input of a certain length, read from the start or, with negative offsets, from the end. */
class Input {
  readonly length: number;
  readonly size: bigint;

  constructor(private readonly bytes: Buffer) {
    this.length = bytes.length;
    this.size = BigInt(bytes.length);
  }

  private at(offset: number): number { return offset < 0 ? this.length + offset : offset; }
  read32(offset: number): bigint { return BigInt(this.bytes.readUInt32LE(this.at(offset))); }
  read64(offset: number): bigint { return this.bytes.readBigUInt64LE(this.at(offset)); }

  /** One to three bytes and their number, spread over 32 bits. */
  tiny(): number {
    const { bytes, length } = this;
    return (bytes[0]! << 16 | bytes[length >> 1]! << 24 | bytes[length - 1]! | length << 8) >>> 0;
  }

  /** Mixes 16 bytes with the secret. */
  mix(offset: number, secretOffset: number): bigint {
    const start = this.at(offset);
    return fold(this.read64(start) ^ secret64(secretOffset), this.read64(start + 8) ^ secret64(secretOffset + 8));
  }

  sum(offset: number): bigint { return this.read64(this.at(offset)) + this.read64(this.at(offset) + 8); }
}

/** The pairs of places that XXH3 mixes for 17 to 128 bytes: from the outside to the middle, but it begins in the middle. */
const outsideIn = (length: number) => [3, 2, 1, 0].filter((step) => length > step * 32);

/** XXH3 of up to 240 bytes, which has a formula for each range of lengths. */
function shortHash64(input: Input): bigint {
  const { length, size } = input;
  if (length === 0) return avalanche64(secretPair(56));
  if (length <= 3) return avalanche64(BigInt(input.tiny()) ^ secret32(0) ^ secret32(4));
  if (length <= 8) {
    const keyed = input.read32(-4) + (input.read32(0) << 32n) ^ secretPair(8);
    const mixed = wrap((keyed ^ rotate(keyed, 49n) ^ rotate(keyed, 24n)) * mix2);
    return shiftXor(wrap((mixed ^ (mixed >> 35n) + size) * mix2), 28n);
  }
  if (length <= 16) {
    const [low, high] = [input.read64(0) ^ secretPair(24), input.read64(-8) ^ secretPair(40)];
    return avalanche3(wrap(size + swap(low) + high + fold(low, high)));
  }
  let sum = size * prime1;
  if (length <= 128) {
    for (const step of outsideIn(length)) sum += input.mix(step * 16, step * 32) + input.mix(-16 * (step + 1), step * 32 + 16);
    return avalanche3(wrap(sum));
  }
  for (let round = 0; round < 8; round++) sum += input.mix(round * 16, round * 16);
  sum = avalanche3(wrap(sum));
  for (let round = 8; round < length >> 4; round++) sum += input.mix(round * 16, (round - 8) * 16 + 3);
  return avalanche3(wrap(sum + input.mix(-16, 119)));
}

type Pair = readonly [low: bigint, high: bigint];

function mixPair([low, high]: Pair, input: Input, first: number, second: number, secretOffset: number): Pair {
  return [
    wrap(low + input.mix(first, secretOffset)) ^ wrap(input.sum(second)),
    wrap(high + input.mix(second, secretOffset + 16)) ^ wrap(input.sum(first)),
  ];
}

/** The same for 128 bits. */
function shortHash128(input: Input): Pair {
  const { length, size } = input;
  if (length === 0) return [avalanche64(secretPair(64)), avalanche64(secretPair(80))];
  if (length <= 3) {
    const low = input.tiny();
    const swapped = Buffer.allocUnsafe(4);
    swapped.writeUInt32LE(low);
    const reversed = swapped.readUInt32BE();
    const high = (reversed << 13 | reversed >>> 19) >>> 0;
    return [avalanche64(BigInt(low) ^ secret32(0) ^ secret32(4)), avalanche64(BigInt(high) ^ secret32(8) ^ secret32(12))];
  }
  if (length <= 8) {
    const keyed = input.read32(0) + (input.read32(-4) << 32n) ^ secretPair(16);
    const product = keyed * wrap(prime1 + (size << 2n));
    const high = wrap((product >> 64n) + ((product & mask) << 1n));
    const low = shiftXor(wrap(shiftXor(product & mask ^ high >> 3n, 35n) * mix2), 28n);
    return [low, avalanche3(high)];
  }
  if (length <= 16) {
    const [start, end] = [input.read64(0), input.read64(-8)];
    const product = (start ^ end ^ secretPair(32)) * prime1;
    const keyed = end ^ secretPair(48);
    const high = wrap((product >> 64n) + keyed + (keyed & 0xffffffffn) * (prime32[1] - 1n));
    const low = wrap((product & mask) + (size - 1n << 54n)) ^ swap(high);
    const last = low * prime2;
    return [avalanche3(last & mask), avalanche3(wrap((last >> 64n) + high * prime2))];
  }
  let pair: Pair = [wrap(size * prime1), 0n];
  if (length <= 128) {
    for (const step of outsideIn(length)) pair = mixPair(pair, input, step * 16, -16 * (step + 1), step * 32);
  } else {
    for (let start = 0; start < 128; start += 32) pair = mixPair(pair, input, start, start + 16, start);
    pair = [avalanche3(pair[0]), avalanche3(pair[1])];
    for (let start = 128; start + 32 <= length; start += 32) pair = mixPair(pair, input, start, start + 16, start - 128 + 3);
    pair = mixPair(pair, input, -16, -32, 103);
  }
  const [low, high] = pair;
  return [avalanche3(wrap(low + high)), wrap(-avalanche3(wrap(low * prime1 + high * prime4 + size * prime2)))];
}

/** Gives the kernels whole blocks of a stream. The last block, whole or not, is kept, because the end is treated differently. */
abstract class XxHash {
  private readonly state: Uint8Array;
  /** What the kernels did not see yet, and before that a little of what they did see. */
  private readonly kept: Uint8Array;
  private keptBytes = 0;
  private seenBytes = 0;
  protected total = 0;

  constructor(initial: readonly bigint[], private readonly blockBytes: number, private readonly historyBytes: number) {
    this.state = new Uint8Array(initial.length * 8);
    const view = new DataView(this.state.buffer);
    for (const [index, value] of initial.entries()) view.setBigUint64(index * 8, value, true);
    this.kept = new Uint8Array(historyBytes + blockBytes);
  }

  protected abstract blocks(start: number, end: number): void;
  protected abstract end(start: number, end: number): readonly bigint[];

  /** The accumulators. They are in the memory only while the kernels work. */
  protected accumulator(index: number): bigint { return new DataView(memory.buffer).getBigUint64(accumulators + index * 8, true); }

  private restore(): void {
    memory.set(this.state, accumulators);
    memory.set(this.kept.subarray(0, this.keptBytes), inputStart);
  }

  update(bytes: Uint8Array): void {
    this.total += bytes.byteLength;
    for (let offset = 0; offset < bytes.byteLength; offset += windowBytes) {
      const piece = bytes.subarray(offset, offset + windowBytes);
      this.restore();
      memory.set(piece, inputStart + this.keptBytes);
      const start = inputStart + this.seenBytes;
      const end = inputStart + this.keptBytes + piece.byteLength;
      const next = start + (Math.ceil((end - start) / this.blockBytes) - 1) * this.blockBytes;
      if (next > start) {
        this.blocks(start, next);
        this.state.set(memory.subarray(accumulators, accumulators + this.state.byteLength));
      }
      this.seenBytes = Math.min(this.historyBytes, next - inputStart);
      this.keptBytes = end - next + this.seenBytes;
      this.kept.set(memory.subarray(next - this.seenBytes, end));
    }
  }

  /** Big endian, as in the canonical form of XXHash. */
  digest(): Buffer {
    this.restore();
    const words = this.end(inputStart + this.seenBytes, inputStart + this.keptBytes);
    const result = Buffer.allocUnsafe(words.length * 8);
    for (const [index, word] of words.entries()) result.writeBigUInt64BE(word, index * 8);
    return result;
  }
}

class XxHash64 extends XxHash {
  constructor() { super([wrap(prime1 + prime2), prime2, 0n, wrap(-prime1)], 32, 0); }

  protected blocks(start: number, end: number): void { kernels.xxh64(start, end); }

  protected end(start: number, end: number): readonly bigint[] {
    const round = (sum: bigint, value: bigint) => wrap(rotate(wrap(sum + value * prime2), 31n) * prime1);
    const view = new DataView(memory.buffer);
    let position = start;
    if (end - start === 32) { kernels.xxh64(start, end); position = end; }
    let hash: bigint = prime5;
    if (this.total >= 32) {
      const sums = [0, 1, 2, 3].map((index) => this.accumulator(index));
      hash = wrap([1n, 7n, 12n, 18n].reduce((sum, bits, index) => sum + rotate(sums[index]!, bits), 0n));
      for (const sum of sums) hash = wrap((hash ^ round(0n, sum)) * prime1 + prime4);
    }
    hash = wrap(hash + BigInt(this.total));
    for (; end - position >= 8; position += 8) hash = wrap(rotate(hash ^ round(0n, view.getBigUint64(position, true)), 27n) * prime1 + prime4);
    if (end - position >= 4) {
      hash = wrap(rotate(hash ^ wrap(BigInt(view.getUint32(position, true)) * prime1), 23n) * prime2 + prime3);
      position += 4;
    }
    for (; position < end; position++) hash = wrap(rotate(hash ^ wrap(BigInt(memory[position]!) * prime5), 11n) * prime1);
    return [avalanche64(hash)];
  }
}

const stripeBytes = 64;
/** Up to this size, XXH3 has formulas of its own. */
const shortBytes = 240;

class XxHash3 extends XxHash {
  constructor(private readonly wide: boolean) {
    super([prime32[2], prime1, prime2, prime3, prime4, prime32[1], prime5, prime32[0]], 1024, stripeBytes);
  }

  protected blocks(start: number, end: number): void { kernels.xxh3Blocks(start, end); }

  protected end(start: number, end: number): readonly bigint[] {
    if (this.total <= shortBytes) {
      const input = new Input(Buffer.from(memory.subarray(start, end)));
      return this.wide ? [...shortHash128(input)].reverse() : [shortHash64(input)];
    }
    const last = start + (Math.ceil((end - start) / stripeBytes) - 1) * stripeBytes;
    kernels.xxh3Stripes(start, last, 0);
    // The last stripe is always the last 64 bytes, even if parts of them were seen before.
    kernels.xxh3Stripes(end - stripeBytes, end, secret.length - stripeBytes - 7);
    const merge = (secretOffset: number, initial: bigint) => avalanche3(wrap([0, 1, 2, 3].reduce((sum, index) => sum +
      fold(this.accumulator(2 * index) ^ secret64(secretOffset + 16 * index), this.accumulator(2 * index + 1) ^ secret64(secretOffset + 16 * index + 8)), initial)));
    const size = BigInt(this.total);
    const low = merge(11, wrap(size * prime1));
    return this.wide ? [merge(secret.length - stripeBytes - 11, wrap(~(size * prime2))), low] : [low];
  }
}

/** Computes XXH64, or XXH3 with 64 or 128 bits, without a seed. */
export function createXxHash(algorithm: 'xxhash64' | 'xxhash3' | 'xxhash128'): { update(bytes: Uint8Array): void; digest(): Buffer } {
  return algorithm === 'xxhash64' ? new XxHash64() : new XxHash3(algorithm === 'xxhash128');
}
