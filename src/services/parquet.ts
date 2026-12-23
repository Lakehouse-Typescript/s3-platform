import { promisify } from 'node:util';
import { gzip } from 'node:zlib';

const compress = promisify(gzip);

/** A column of a Parquet file. Times are milliseconds since the epoch. */
export interface ParquetColumn {
  readonly name: string;
  readonly type: 'string' | 'integer' | 'time' | 'boolean';
  readonly required?: boolean;
}

export type ParquetValue = string | number | boolean | undefined;

// See https://github.com/apache/parquet-format. Files consist of row groups, each with one page of plain values per column.

const physicalTypes = { boolean: 0, integer: 2, time: 2, string: 6 } as const;
const convertedTypes: Partial<Record<ParquetColumn['type'], number>> = { string: 0, time: 9 };
const encodings = { plain: 0, runs: 3 } as const;
const gzipCodec = 2;
const magic = Buffer.from('PAR1');
/** Ends a row group, so that a page never comes near the limit of its size. */
const maximumGroupBytes = 32 * 1024 ** 2;

type Field = readonly [id: number, value: Thrift];
/** The parts of the Thrift compact protocol that the metadata of Parquet needs. */
type Thrift = { readonly i32: number } | { readonly i64: number } | { readonly text: string } | { readonly list: readonly Thrift[] } | { readonly fields: readonly Field[] };

function varint(value: number): number[] {
  const bytes: number[] = [];
  let rest = value;
  for (; rest > 127; rest = Math.floor(rest / 128)) bytes.push(rest % 128 + 128);
  return [...bytes, rest];
}

const typeOf = (value: Thrift) => 'i32' in value ? 5 : 'i64' in value ? 6 : 'text' in value ? 8 : 'list' in value ? 9 : 12;

/** No number in the metadata is negative, so the zigzag form is just twice the value. */
function thrift(value: Thrift): Buffer {
  if ('i32' in value) return Buffer.from(varint(value.i32 * 2));
  if ('i64' in value) return Buffer.from(varint(value.i64 * 2));
  if ('text' in value) { const bytes = Buffer.from(value.text); return Buffer.concat([Buffer.from(varint(bytes.length)), bytes]); }
  if ('list' in value) {
    const { list } = value;
    const type = typeOf(list[0] ?? { i32: 0 });
    return Buffer.concat([Buffer.from(list.length < 15 ? [list.length * 16 + type] : [240 + type, ...varint(list.length)]), ...list.map(thrift)]);
  }
  let last = 0;
  const parts = value.fields.map(([id, item]) => {
    const head = Buffer.from([(id - last) * 16 + typeOf(item)]);
    last = id;
    return Buffer.concat([head, thrift(item)]);
  });
  return Buffer.concat([...parts, Buffer.from([0])]);
}

function bits(values: readonly boolean[]): Buffer {
  const bytes = Buffer.alloc(Math.ceil(values.length / 8));
  values.forEach((value, index) => { if (value) bytes[index >> 3]! |= 1 << (index & 7); });
  return bytes;
}

/** Says for each row whether it has a value. */
function presence(present: readonly boolean[]): Buffer {
  const run = Buffer.concat([Buffer.from(varint(Math.ceil(present.length / 8) * 2 + 1)), bits(present)]);
  const length = Buffer.alloc(4);
  length.writeUInt32LE(run.length);
  return Buffer.concat([length, run]);
}

/** The values of a column in one row group. */
class ColumnWriter {
  bytes = 0;
  private present: boolean[] = [];
  private flags: boolean[] = [];
  private chunks: Buffer[] = [];

  constructor(private readonly column: ParquetColumn) {}

  add(value: ParquetValue): void {
    this.present.push(value !== undefined);
    if (value === undefined) {
      if (this.column.required) throw new TypeError(`The column ${this.column.name} needs a value`);
      return;
    }
    if (typeof value === 'boolean') { this.flags.push(value); return; }
    let chunk: Buffer;
    if (typeof value === 'number') { chunk = Buffer.alloc(8); chunk.writeBigInt64LE(BigInt(value)); }
    else {
      const size = Buffer.byteLength(value);
      chunk = Buffer.alloc(4 + size);
      chunk.writeUInt32LE(size);
      chunk.write(value, 4);
    }
    this.chunks.push(chunk);
    this.bytes += chunk.length;
  }

  /** The page of the column, and its entry in the metadata of the file. */
  async finish(offset: number): Promise<{ readonly page: Buffer; readonly size: number; readonly entry: Thrift }> {
    const { name, type, required } = this.column;
    const values = type === 'boolean' ? [bits(this.flags)] : this.chunks;
    const data = Buffer.concat(required ? values : [presence(this.present), ...values]);
    const compressed = await compress(data);
    const count = this.present.length;
    const header = thrift({ fields: [
      [1, { i32: 0 }], [2, { i32: data.length }], [3, { i32: compressed.length }],
      [5, { fields: [[1, { i32: count }], [2, { i32: encodings.plain }], [3, { i32: encodings.runs }], [4, { i32: encodings.runs }]] }],
    ] });
    const page = Buffer.concat([header, compressed]);
    this.bytes = 0;
    this.present = [];
    this.flags = [];
    this.chunks = [];
    const size = header.length + data.length;
    return { page, size, entry: { fields: [[2, { i64: offset }], [3, { fields: [
      [1, { i32: physicalTypes[type] }], [2, { list: [{ i32: encodings.plain }, { i32: encodings.runs }] }], [3, { list: [{ text: name }] }], [4, { i32: gzipCodec }],
      [5, { i64: count }], [6, { i64: size }], [7, { i64: page.length }], [9, { i64: offset }],
    ] }]] } };
  }
}

/** Writes rows as a Parquet file. */
export async function* parquetFile(root: string, columns: readonly ParquetColumn[], batches: AsyncIterable<readonly (readonly ParquetValue[])[]>, groupRows = 20_000): AsyncGenerator<Buffer> {
  const writers = columns.map((column) => new ColumnWriter(column));
  const groups: Thrift[] = [];
  let [offset, rows, total] = [magic.length, 0, 0];
  const finishGroup = async function* () {
    const entries: Thrift[] = [];
    let size = 0;
    for (const writer of writers) {
      const { page, size: uncompressed, entry } = await writer.finish(offset);
      entries.push(entry);
      offset += page.length;
      size += uncompressed;
      yield page;
    }
    groups.push({ fields: [[1, { list: entries }], [2, { i64: size }], [3, { i64: rows }]] });
    total += rows;
    rows = 0;
  };
  yield magic;
  for await (const batch of batches) {
    for (const row of batch) {
      writers.forEach((writer, index) => { writer.add(row[index]); });
      rows += 1;
    }
    if (rows >= groupRows || writers.reduce((sum, { bytes }) => sum + bytes, 0) >= maximumGroupBytes) yield* finishGroup();
  }
  if (rows) yield* finishGroup();
  const footer = thrift({ fields: [
    [1, { i32: 1 }],
    [2, { list: [{ fields: [[4, { text: root }], [5, { i32: columns.length }]] }, ...columns.map(({ name, type, required }): Thrift => {
      const converted = convertedTypes[type];
      return { fields: [[1, { i32: physicalTypes[type] }], [3, { i32: required ? 0 : 1 }], [4, { text: name }], ...(converted === undefined ? [] : [[6, { i32: converted }] as const])] };
    })] }],
    [3, { i64: total }], [4, { list: groups }], [6, { text: 's3-platform' }],
  ] });
  const length = Buffer.alloc(4);
  length.writeUInt32LE(footer.length);
  yield Buffer.concat([footer, length, magic]);
}

const schemaTypes: Readonly<Record<ParquetColumn['type'], readonly [type: string, annotation: string]>> = {
  string: ['binary', ' (UTF8)'], integer: ['int64', ''], time: ['int64', ' (TIMESTAMP_MILLIS)'], boolean: ['boolean', ''],
};

/** Describes the columns in the usual text form. */
export function parquetSchema(root: string, columns: readonly ParquetColumn[]): string {
  return `message ${root} { ${columns.map(({ name, type, required }) => `${required ? 'required' : 'optional'} ${schemaTypes[type][0]} ${name}${schemaTypes[type][1]};`).join(' ')} }`;
}
