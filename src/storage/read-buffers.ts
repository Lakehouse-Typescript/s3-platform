/** Room for what encryption adds to a piece whose size is a power of two. */
const extraBytes = 256;
const smallest = 128 * 1024;
const spareBytes = 32 * 1024 ** 2;

/**
 * Buffers for file reads. Giving one back once its data has been used up saves the
 * system from finding and clearing new memory for every piece of a large object.
 */
class ReadBuffers {
  private readonly lent = new WeakSet<ArrayBufferLike>();
  private readonly free = new Map<number, Buffer[]>();
  private spare = 0;

  take(length: number): Buffer {
    if (length <= smallest / 2) return Buffer.allocUnsafeSlow(length);
    let capacity = smallest;
    while (capacity + extraBytes < length) capacity *= 2;
    capacity += extraBytes;
    const known = this.free.get(capacity)?.pop();
    if (known) this.spare -= capacity;
    // Threads that compute CRCs can read shared memory without a copy.
    const buffer = known ?? Buffer.from(new SharedArrayBuffer(capacity));
    this.lent.add(buffer.buffer);
    return buffer.subarray(0, length);
  }

  give({ buffer }: Uint8Array): void {
    // Pieces of other origin do not count, nor do those that came back before.
    if (!this.lent.delete(buffer) || this.spare + buffer.byteLength > spareBytes) return;
    const same = this.free.get(buffer.byteLength);
    if (same) same.push(Buffer.from(buffer)); else this.free.set(buffer.byteLength, [Buffer.from(buffer)]);
    this.spare += buffer.byteLength;
  }
}

export const readBuffers = new ReadBuffers();
