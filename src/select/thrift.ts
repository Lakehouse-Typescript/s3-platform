/** A value of the Thrift compact protocol. A structure maps the numbers of its fields to their values. */
export type ThriftValue = boolean | number | bigint | Buffer | readonly ThriftValue[] | ThriftFields;
export type ThriftFields = ReadonlyMap<number, ThriftValue>;

const maximumDepth = 64;
/** Every value takes far more memory than its bytes in the file. */
const maximumValues = 4_000_000;
const noFields: ThriftFields = new Map();

/** Reads the metadata of Parquet files. Throws a RangeError if it is damaged. */
export class ThriftReader {
  position = 0;
  private left = maximumValues;
  constructor(private readonly bytes: Buffer) {}

  private byte(): number {
    const value = this.bytes[this.position++];
    if (value === undefined) throw new RangeError('The metadata ends too early');
    return value;
  }

  private count(values: number): void {
    this.left -= values;
    if (this.left < 0) throw new RangeError('The metadata has too many values');
  }

  private varint(): bigint {
    let value = 0n;
    for (let shift = 0n; shift < 70n; shift += 7n) {
      const byte = this.byte();
      value |= BigInt(byte & 127) << shift;
      if (byte < 128) return value;
    }
    throw new RangeError('A number in the metadata is too long');
  }

  private integer(): bigint { const value = this.varint(); return value >> 1n ^ -(value & 1n); }

  private value(type: number, depth: number): ThriftValue {
    switch (type) {
      case 1: return true;
      case 2: return false;
      case 3: return this.byte() << 24 >> 24;
      case 4: case 5: return Number(this.integer());
      case 6: return this.integer();
      case 7: this.position += 8; return this.bytes.readDoubleLE(this.position - 8);
      case 8: {
        const length = Number(this.varint());
        if (length > this.bytes.length - this.position) throw new RangeError('A text in the metadata is too long');
        return this.bytes.subarray(this.position, this.position += length);
      }
      case 9: case 10: {
        const head = this.byte();
        const size = head >> 4 === 15 ? Number(this.varint()) : head >> 4;
        // Every element takes at least one byte.
        if (size > this.bytes.length - this.position) throw new RangeError('A list in the metadata is too long');
        this.count(size);
        const itemType = head & 15;
        return Array.from({ length: size }, () => itemType <= 2 ? this.byte() === 1 : this.value(itemType, depth + 1));
      }
      case 12: return this.structure(depth + 1);
      default: throw new RangeError(`The metadata has an unknown type ${type}`);
    }
  }

  structure(depth = 0): ThriftFields {
    if (depth > maximumDepth) throw new RangeError('The metadata is nested too deeply');
    let fields: Map<number, ThriftValue> | undefined;
    for (let id = 0; ;) {
      const head = this.byte();
      if (head === 0) return fields ?? noFields;
      this.count(1);
      id = head >> 4 ? id + (head >> 4) : Number(this.integer());
      (fields ??= new Map()).set(id, this.value(head & 15, depth));
    }
  }
}
