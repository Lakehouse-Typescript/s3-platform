import { md5Module } from './md5-wasm.js';
import { loadModule } from './web-assembly.js';

interface Md5Kernels {
  readonly memory: { readonly buffer: ArrayBuffer };
  /** Continues one digest with whole blocks. */
  md5(state: number, start: number, end: number): void;
  /** Continues four digests with the same number of whole blocks. Their states are interleaved, word by word. */
  md5x4(states: number, start0: number, start1: number, start2: number, start3: number, end0: number): void;
}

const kernels = loadModule<Md5Kernels>(md5Module);
const memory = new Uint8Array(kernels?.memory.buffer ?? new ArrayBuffer(0));

const blockBytes = 64;
const wordBytes = 4;
/** The size of a piece of data, without what is left from the piece before, and without the padding at the end. */
export const maximumPieceBytes = 256 * 1024;
const slotBytes = maximumPieceBytes + 3 * blockBytes;
const slotStart = (slot: number) => 65_536 + slot * slotBytes;

/** How many digests can be continued together. Zero if the processor cannot do it. */
export const md5Lanes = kernels ? 4 : 0;

/** An MD5 digest that is computed together with others. */
export class Md5 {
  /** The four words of the digest, in the order in which they are given out. */
  readonly state = new Uint8Array(Buffer.from('0123456789abcdeffedcba9876543210', 'hex'));
  /** What did not fill a block yet. */
  private readonly rest = new Uint8Array(blockBytes);
  private resting = 0;
  private length = 0;

  /** Puts the next piece into the memory, and returns where its whole blocks are. */
  place(slot: number, bytes: Uint8Array, last: boolean): { position: number; readonly end: number } {
    const position = slotStart(slot);
    memory.set(this.rest.subarray(0, this.resting), position);
    memory.set(bytes, position + this.resting);
    let end = position + this.resting + bytes.byteLength;
    this.length += bytes.byteLength;
    if (last) {
      const paddedEnd = position + Math.ceil((end + 9 - position) / blockBytes) * blockBytes;
      memory.fill(0, end, paddedEnd);
      memory[end] = 0x80;
      new DataView(memory.buffer).setBigUint64(paddedEnd - 8, BigInt(this.length) * 8n, true);
      end = paddedEnd;
    }
    this.resting = (end - position) % blockBytes;
    end -= this.resting;
    this.rest.set(memory.subarray(end, end + this.resting));
    return { position, end };
  }
}

/** The next piece of the data of a digest. After the last one, the digest is its state. */
export interface Md5Piece {
  readonly md5: Md5;
  readonly bytes: Uint8Array;
  readonly last: boolean;
}

/** Continues up to four different digests. Two or more at once take little longer than one. */
export function updateTogether(pieces: readonly Md5Piece[]): void {
  let open = pieces.map(({ md5, bytes, last }, slot) => ({ state: md5.state, blocks: md5.place(slot, bytes, last) }))
    .filter(({ blocks }) => blocks.position < blocks.end);
  while (open.length > 1) {
    const length = Math.min(...open.map(({ blocks }) => blocks.end - blocks.position));
    const interleave = (visit: (state: Uint8Array, index: number, address: number) => void) => {
      for (const [lane, { state }] of open.entries()) {
        for (let index = 0; index < state.length; index++) {
          visit(state, index, (Math.floor(index / wordBytes) * md5Lanes + lane) * wordBytes + index % wordBytes);
        }
      }
    };
    // Lanes without a digest repeat the first one.
    const start = (lane: number) => (open[lane] ?? open[0]!).blocks.position;
    interleave((state, index, address) => { memory[address] = state[index]!; });
    kernels!.md5x4(0, start(0), start(1), start(2), start(3), start(0) + length);
    interleave((state, index, address) => { state[index] = memory[address]!; });
    for (const { blocks } of open) blocks.position += length;
    open = open.filter(({ blocks }) => blocks.position < blocks.end);
  }
  for (const { state, blocks } of open) {
    memory.set(state);
    kernels!.md5(0, blocks.position, blocks.end);
    state.set(memory.subarray(0, state.length));
  }
}
