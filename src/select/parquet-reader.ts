import { brotliDecompressSync, gunzipSync, zstdDecompressSync } from 'node:zlib';
import { Decimal } from './decimal.js';
import { unlz4, unlz4Hadoop } from './lz4.js';
import { HeldMemory } from './memory.js';
import { joinStreams, PageBytes, readDeltaLengths, readDeltas, readDeltaTexts, readRuns } from './parquet-encodings.js';
import { unsnappy } from './snappy.js';
import { ThriftReader, type ThriftFields, type ThriftValue } from './thrift.js';
import { Timestamp } from './timestamp.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';

// See https://github.com/apache/parquet-format.

const fail = (code: S3ErrorCode, message: string): never => { throw new S3Error(code, message); };
const damaged = (message: string): never => fail('ParquetParsingError', `The object is no valid Parquet file: ${message}.`);

/** S3 has the same limit for the data of a row group. */
const maximumGroupBytes = 512 * 1024 ** 2;
/** A few bytes can say that a value comes a billion times. */
const maximumPageValues = 1 << 24;
/** What a value of a page takes, with its levels. */
const valueBytes = 24;
/** What an element of a list takes, and a group of columns. */
const elementBytes = 32;
const groupBytes = 256;
/** A page has a head. */
const minimumPageBytes = 8;
const maximumFooterBytes = 64 * 1024 ** 2;
const maximumSchemaDepth = 64;

/** Reads a part of the object. */
export type ReadRange = (start: number, end: number) => Promise<Buffer>;
type Convert = (value: unknown) => unknown;

interface SchemaNode {
  readonly name: string;
  readonly repetition: 'required' | 'optional' | 'repeated';
  readonly children: readonly SchemaNode[];
  readonly kind: 'group' | 'list' | 'map' | 'leaf';
  /** What the levels of a value have to be for the node to exist. */
  readonly definition: number;
  readonly repeats: number;
  readonly physical: number;
  readonly width: number;
  /** Fails when the column is used if its type is not supported. */
  readonly convert: () => Convert;
}

const integerOf = (value: ThriftValue | undefined, fallback = 0) => typeof value === 'number' || typeof value === 'bigint' ? Number(value) : fallback;
const textOf = (value: ThriftValue | undefined) => Buffer.isBuffer(value) ? value.toString() : '';
const fieldsOf = (value: ThriftValue | undefined): ThriftFields | undefined => value instanceof Map ? value as ThriftFields : undefined;
const listOf = (value: ThriftValue | undefined): readonly ThriftValue[] => Array.isArray(value) ? value as readonly ThriftValue[] : [];

function utf8(value: unknown): string {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(value as Buffer); }
  catch { return fail('InvalidTextEncoding', 'A column has bytes that are no UTF-8 text.'); }
}

const signedInteger = (bytes: Buffer): bigint => bytes.length ? BigInt.asIntN(bytes.length * 8, BigInt('0x' + bytes.toString('hex'))) : 0n;
const big = (value: unknown): bigint => typeof value === 'bigint' ? value : BigInt(value as number);
const timestamp = (digits: number): Convert => (value) => Timestamp.fromUnits(big(value), digits) ?? null;
/** The Julian day of 1970-01-01. */
const unixJulianDay = 2_440_588n;
/** Impala and Spark write times in 12 bytes: the nanoseconds of the day, and then the Julian day. */
const int96: Convert = (value) => {
  const bytes = value as Buffer;
  return Timestamp.fromUnits((BigInt(bytes.readInt32LE(8)) - unixJulianDay) * 86_400_000_000_000n + bytes.readBigInt64LE(0), 9) ?? null;
};

/** The shortest number that is the same in 32 bits. */
function shortFloat(value: number): number {
  for (let digits = 6; digits < 9; digits += 1) { const short = Number(value.toPrecision(digits)); if (Math.fround(short) === value) return short; }
  return value;
}

/** How to turn stored values into those of SQL. */
function converter(element: ThriftFields, physical: number): Convert {
  const converted = element.has(6) ? integerOf(element.get(6)) : undefined;
  const logical = fieldsOf(element.get(10));
  const type = logical?.keys().next().value;
  const details = type === undefined ? undefined : fieldsOf(logical!.get(type));
  const unsupported = (name: string) => fail('UnsupportedParquetType', `The type ${name} of a column is not supported.`);
  if (physical === 3) return int96;
  if (physical === 0) return (value) => value;
  if (type === 5 || converted === 5) {
    const scale = integerOf(element.get(7), integerOf(details?.get(1)));
    return (value) => Decimal.of(Buffer.isBuffer(value) ? signedInteger(value) : big(value), scale);
  }
  if (type === 6 || converted === 6) return (value) => Timestamp.of(Number(value) * 86_400, '', 0, 'day') ?? null;
  if (type === 8) return timestamp({ 1: 3, 2: 6, 3: 9 }[fieldsOf(details?.get(2))?.keys().next().value ?? 1] ?? 3);
  if (converted === 9 || converted === 10) return timestamp(converted === 9 ? 3 : 6);
  if (type === 7 || converted === 7 || converted === 8) return unsupported('TIME');
  if (converted === 21) return unsupported('INTERVAL');
  if (physical === 1 || physical === 2) {
    const unsigned = type === 10 ? details?.get(2) === false : converted !== undefined && converted >= 11 && converted <= 14;
    const size = physical === 1 ? 32 : 64;
    if (!unsigned) return big;
    return (value) => { const number = BigInt.asUintN(size, big(value)); return number < 2n ** 63n ? number : Decimal.of(number); };
  }
  if (physical === 4) return (value) => shortFloat(value as number);
  if (physical === 5) return (value) => value;
  if (type === 14) return (value) => (value as Buffer).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/u, '$1-$2-$3-$4-');
  if (type === 15) return unsupported('FLOAT16');
  if (type === 13 || converted === 20) return unsupported('BSON');
  return utf8;
}

function readSchema(elements: readonly ThriftValue[]): readonly SchemaNode[] {
  let next = 0;
  const node = (depth: number, definition: number, repeats: number): SchemaNode => {
    const element = fieldsOf(elements[next++]) ?? damaged('its schema ends too early');
    if (depth > maximumSchemaDepth) return damaged('its schema is nested too deeply');
    const childCount = integerOf(element.get(5));
    const repetition = (['required', 'optional', 'repeated'] as const)[depth ? integerOf(element.get(3)) : 0] ?? damaged('a column has an unknown repetition');
    const levels = [definition + (repetition === 'required' ? 0 : 1), repeats + (repetition === 'repeated' ? 1 : 0)] as const;
    const type = fieldsOf(element.get(10))?.keys().next().value;
    const converted = element.has(6) ? integerOf(element.get(6)) : undefined;
    const physical = integerOf(element.get(1), -1);
    if (childCount < 0 || childCount > elements.length || physical > 7) return damaged('its schema is wrong');
    const children = Array.from({ length: childCount }, () => node(depth + 1, ...levels));
    const kind = !childCount ? 'leaf' : type === 3 || converted === 3 ? 'list' : type === 2 || converted === 1 || converted === 2 ? 'map' : 'group';
    return {
      name: textOf(element.get(4)), repetition, children, kind, definition: levels[0], repeats: levels[1], physical, width: integerOf(element.get(2)),
      convert: () => converter(element, physical),
    };
  };
  return node(0, 0, 0).children;
}

/** A column of simple values, and the way to it. */
interface Leaf { readonly path: readonly SchemaNode[]; readonly node: SchemaNode; readonly index: number }

function leavesOf(schema: readonly SchemaNode[]): Leaf[] {
  const leaves: Leaf[] = [];
  const visit = (node: SchemaNode, path: readonly SchemaNode[]) => {
    const own = [...path, node];
    if (node.kind === 'leaf') leaves.push({ path: own, node, index: leaves.length });
    else for (const child of node.children) visit(child, own);
  };
  for (const node of schema) visit(node, []);
  return leaves;
}

function decompress(bytes: Buffer, codec: number, size: number): Buffer {
  if (size < 0 || size > maximumGroupBytes) return damaged('a page is too large');
  const options = { maxOutputLength: Math.max(size, 1) };
  let result: Buffer | undefined;
  if (codec !== 0 && size === 0) return Buffer.alloc(0);
  switch (codec) {
    case 0: result = bytes; break;
    case 1: result = unsnappy(bytes, size); break;
    case 5: result = unlz4Hadoop(bytes, size); break;
    case 7: result = unlz4(bytes, size); break;
    case 2: case 4: case 6:
      try { result = codec === 2 ? gunzipSync(bytes, options) : codec === 4 ? brotliDecompressSync(bytes, options) : zstdDecompressSync(bytes, options); }
      catch { return damaged('a page cannot be decompressed'); }
      break;
    default: return fail('ParquetUnsupportedCompressionCodec', 'Columns can be compressed with Snappy, GZIP, Brotli, ZSTD or LZ4.');
  }
  return result?.length === size ? result : damaged('a page does not have the size that it should');
}

function plainValues(page: PageBytes, { physical, width }: SchemaNode, count: number): unknown[] {
  const fixed = (size: number, read: (bytes: Buffer, offset: number) => unknown) => {
    const bytes = page.take(size * count);
    return Array.from({ length: count }, (_, index) => read(bytes, index * size));
  };
  switch (physical) {
    case 0: { const bytes = page.take(Math.ceil(count / 8)); return Array.from({ length: count }, (_, index) => (bytes[index >> 3]! >> (index & 7) & 1) === 1); }
    case 1: return fixed(4, (bytes, offset) => bytes.readInt32LE(offset));
    case 2: return fixed(8, (bytes, offset) => bytes.readBigInt64LE(offset));
    case 3: return fixed(12, (bytes, offset) => bytes.subarray(offset, offset + 12));
    case 4: return fixed(4, (bytes, offset) => bytes.readFloatLE(offset));
    case 5: return fixed(8, (bytes, offset) => bytes.readDoubleLE(offset));
    case 6: return Array.from({ length: count }, () => page.take(page.integer()));
    default: return width > 0 ? fixed(width, (bytes, offset) => bytes.subarray(offset, offset + width)) : damaged('a column has no width');
  }
}

/** The values of a column in one row group, record by record. Pages are only unpacked when their turn comes. */
class ColumnCursor {
  private position = 0;
  private dictionary: unknown[] | undefined;
  private repetitions: Uint32Array | undefined;
  private definitions: Uint32Array | undefined;
  private values: readonly unknown[] = [];
  private index = 0;
  private count = 0;
  private valueIndex = 0;
  private remaining: number;
  private readonly convert: Convert;
  /** The memory of the current page. */
  private pageBytes = 0;

  constructor(readonly leaf: Leaf, private readonly bytes: Buffer, private readonly codec: number, total: number, private readonly memory: HeldMemory) {
    this.remaining = total;
    this.convert = leaf.node.convert();
  }

  /** Takes memory for as long as the current page is needed. */
  private hold(bytes: number): void {
    this.pageBytes += bytes;
    this.memory.take(bytes);
  }

  private unpacked(bytes: Buffer, size: number): Buffer {
    // While it is unpacked, there are two of it.
    const extra = this.codec ? Math.max(0, size) : 0;
    this.memory.take(extra);
    try { return decompress(bytes, this.codec, size); } finally { this.memory.give(extra); }
  }

  private decode(page: PageBytes, encoding: number, count: number): unknown[] {
    const { node } = this.leaf;
    const { convert } = this;
    if (encoding === 2 || encoding === 8) {
      const dictionary = this.dictionary ?? damaged('a dictionary is missing');
      if (!count) return [];
      const references = readRuns(page, page.take(1)[0]!, count);
      return Array.from(references, (reference) => reference < dictionary.length ? dictionary[reference] : damaged('a dictionary is too small'));
    }
    let values: unknown[];
    if (encoding === 0) values = plainValues(page, node, count);
    else if (encoding === 3 && node.physical === 0) { page.take(4); values = Array.from(readRuns(page, 1, count), (value) => value === 1); }
    else if (encoding === 5 && (node.physical === 1 || node.physical === 2)) {
      values = readDeltas(page, count);
      if (node.physical === 1) values = values.map((value) => BigInt.asIntN(32, value as bigint));
    }
    else if (encoding === 6 && node.physical === 6) values = readDeltaLengths(page, count);
    else if (encoding === 7 && node.physical >= 6) values = readDeltaTexts(page, count, (bytes) => { this.hold(bytes); });
    else if (encoding === 9) {
      const width = { 1: 4, 2: 8, 4: 4, 5: 8, 7: node.width }[node.physical] ?? damaged('a column has an encoding that does not belong to its type');
      values = plainValues(new PageBytes(joinStreams(page.take(width * count), width)), node, count);
    } else return damaged(`the encoding ${encoding} is not known`);
    if (values.length !== count) return damaged('a page has too few values');
    return values.map(convert);
  }

  private nextPage(): void {
    const reader = new ThriftReader(this.bytes.subarray(this.position));
    const header = reader.structure();
    const start = this.position + reader.position;
    const size = integerOf(header.get(3), -1);
    if (size < 0 || start + size > this.bytes.length) return damaged('a page ends too early');
    const body = this.bytes.subarray(start, start + size);
    this.position = start + size;
    const fullSize = integerOf(header.get(2));
    const type = integerOf(header.get(1), -1);
    if (type === 2) {
      const details = fieldsOf(header.get(7)) ?? damaged('a dictionary has no head');
      const count = integerOf(details.get(1));
      if (count < 0 || count > maximumPageValues || this.dictionary) return damaged('a dictionary is too large, or there is more than one');
      this.memory.take(Math.max(0, fullSize) + count * valueBytes);
      this.dictionary = plainValues(new PageBytes(this.unpacked(body, fullSize)), this.leaf.node, count).map(this.convert);
      return;
    }
    if (type !== 0 && type !== 3) return;
    const details = fieldsOf(header.get(type === 0 ? 5 : 8)) ?? damaged('a page has no head');
    const count = integerOf(details.get(1));
    if (count < 0 || count > this.remaining || count > maximumPageValues) return damaged('a page has too many values');
    // The page before is not needed any more.
    this.values = [];
    this.memory.give(this.pageBytes);
    this.pageBytes = 0;
    this.hold(Math.max(0, fullSize) + count * valueBytes);
    const { definition, repeats } = this.leaf.node;
    const widthOf = (level: number) => 32 - Math.clz32(level);
    let page: PageBytes;
    if (type === 0) {
      page = new PageBytes(this.unpacked(body, fullSize));
      const levels = (highest: number, encoding: number) => {
        if (!highest) return;
        if (encoding !== 3) return damaged('levels have an encoding that is not known');
        return readRuns(new PageBytes(page.take(page.integer())), widthOf(highest), count);
      };
      this.repetitions = levels(repeats, integerOf(details.get(4)));
      this.definitions = levels(definition, integerOf(details.get(3)));
    } else {
      const [definitionBytes, repetitionBytes] = [integerOf(details.get(5)), integerOf(details.get(6))];
      if (definitionBytes < 0 || repetitionBytes < 0) return damaged('levels have a length below zero');
      const levels = new PageBytes(body);
      this.repetitions = repeats ? readRuns(new PageBytes(levels.take(repetitionBytes)), widthOf(repeats), count) : undefined;
      this.definitions = definition ? readRuns(new PageBytes(levels.take(definitionBytes)), widthOf(definition), count) : undefined;
      const rest = body.subarray(levels.position);
      page = new PageBytes(details.get(7) === false ? rest : this.unpacked(rest, fullSize - definitionBytes - repetitionBytes));
    }
    const present = this.definitions ? this.definitions.reduce((sum, level) => level === definition ? sum + 1 : sum, 0) : count;
    this.values = this.decode(page, integerOf(details.get(type === 0 ? 2 : 4)), present);
    this.index = this.valueIndex = 0;
    this.count = count;
    this.remaining -= count;
  }

  /** Goes to the next entry. False at the end of the column. */
  private available(): boolean {
    while (this.index >= this.count) {
      if (this.remaining <= 0) return false;
      this.nextPage();
    }
    return true;
  }

  /** Hands out what belongs to the next record. */
  record(add: (repetition: number, definition: number, value: unknown) => void): void {
    const highest = this.leaf.node.definition;
    let first = true;
    while (this.available()) {
      const repetition = this.repetitions?.[this.index] ?? 0;
      if (repetition === 0 && !first) return;
      if (repetition !== 0 && first) return damaged('a column begins in the middle of a record');
      const definition = this.definitions?.[this.index] ?? 0;
      this.index += 1;
      add(repetition, definition, definition === highest ? this.values[this.valueIndex++] : null);
      first = false;
      if (!this.repetitions) return;
    }
    if (first) damaged('a column has too few values');
  }
}

type Item = Record<string, unknown>;
const emptyItem = (): Item => Object.create(null) as Item;

/** Puts the values of a nested column into the record that they belong to. */
function placeNested(record: Item, { path, node }: Leaf, cursor: ColumnCursor, hold: (bytes: number) => void): void {
  const group = () => { hold(groupBytes); return emptyItem(); };
  const places = new Array<number>(node.repeats).fill(0);
  cursor.record((repetition, definition, value) => {
    if (repetition > 0) places[repetition - 1]! += 1;
    places.fill(0, repetition);
    let parent = record;
    for (const step of path) {
      const { name, repetition: kind } = step;
      const leaf = step === node;
      if (kind === 'repeated') {
        const list = (parent[name] ??= []) as unknown[];
        if (definition < step.definition) return;
        const place = places[step.repeats - 1]!;
        if (place >= list.length) hold(elementBytes);
        if (leaf) { list[place] = value; return; }
        parent = (list[place] ??= group()) as Item;
      } else if (definition < step.definition) { parent[name] ??= null; return; }
      else if (leaf) { parent[name] = value; return; }
      else parent = (parent[name] ??= group()) as Item;
    }
  });
}

/** Lists and maps are stored as groups within groups. This takes away what is only there for the format. */
function simplified(value: unknown, node: SchemaNode): unknown {
  if (value === null || value === undefined || node.kind === 'leaf') return value ?? null;
  if (Array.isArray(value) && node.repetition === 'repeated') return value.map((item) => simplified(item, { ...node, repetition: 'required' }));
  const item = value as Item;
  const [child] = node.children;
  if ((node.kind === 'list' || node.kind === 'map') && child?.repetition === 'repeated') {
    const entries = item[child.name] as unknown[] | undefined ?? [];
    // Old writers left out the group around each element.
    const wrapped = node.kind === 'list' && child.kind !== 'leaf' && child.children.length === 1 && child.name !== 'array' && child.name !== node.name + '_tuple';
    if (wrapped) return entries.map((entry) => simplified((entry as Item)[child.children[0]!.name], child.children[0]!));
    return entries.map((entry) => simplified(entry, { ...child, repetition: 'required', kind: child.kind === 'leaf' ? 'leaf' : 'group' }));
  }
  const result = emptyItem();
  for (const field of node.children) result[field.name] = simplified(item[field.name], field);
  return result;
}

export interface ParquetSource { readonly size: number; readonly read: ReadRange }

/** Reads the rows of a Parquet file, and only the columns that are asked for. */
export class ParquetReader {
  private constructor(private readonly source: ParquetSource, private readonly schema: readonly SchemaNode[], private readonly groups: readonly ThriftFields[]) {}

  /** The names of the columns, in their order. */
  get columns(): string[] { return this.schema.map(({ name }) => name); }

  static async open(source: ParquetSource): Promise<ParquetReader> {
    const { size, read } = source;
    if (size < 12) return damaged('it is too short');
    const tail = await read(size - 8, size);
    const length = tail.readUInt32LE();
    if (tail.toString('latin1', 4) !== 'PAR1') return damaged(tail.toString('latin1', 4) === 'PARE' ? 'it is encrypted' : 'it does not end like one');
    if (length > size - 12 || length > maximumFooterBytes) return damaged('its metadata is too long');
    const metadata = await ParquetReader.guarded(async () => new ThriftReader(await read(size - 8 - length, size - 8)).structure());
    const elements = listOf(metadata.get(2));
    return new ParquetReader(source, readSchema(elements), listOf(metadata.get(4)).flatMap((group) => fieldsOf(group) ?? []));
  }

  /** Damaged files lead to reads outside of their bytes. */
  private static async guarded<T>(run: () => Promise<T> | T): Promise<T> {
    try { return await run(); }
    catch (error) {
      if (error instanceof RangeError || error instanceof TypeError || error instanceof SyntaxError) return damaged(error.message);
      throw error;
    }
  }

  /** The rows of the groups that begin within a range, in batches. */
  async* rows(names: readonly string[], range: { readonly start: number; readonly end: number }): AsyncGenerator<Item[]> {
    const wanted = this.schema.filter(({ name }) => names.includes(name));
    const nested = wanted.filter(({ kind, repetition }) => kind !== 'leaf' || repetition === 'repeated');
    const leaves = leavesOf(this.schema).filter(({ path }) => wanted.includes(path[0]!));
    for (const group of this.groups) {
      const count = integerOf(group.get(3));
      if (count <= 0) continue;
      const chunks = listOf(group.get(1)).map((chunk) => fieldsOf(fieldsOf(chunk)?.get(3)) ?? damaged('a column has no metadata'));
      const startOf = (chunk: ThriftFields) => {
        const [data, dictionary] = [integerOf(chunk.get(9), -1), integerOf(chunk.get(11))];
        return dictionary > 0 && dictionary < data ? dictionary : data;
      };
      if (chunks[0]) { const start = startOf(chunks[0]); if (start < range.start || start >= range.end) continue; }
      const selected = leaves.map((leaf) => ({ leaf, chunk: chunks[leaf.index] ?? damaged('a column is missing') }));
      if (selected.reduce((sum, { chunk }) => sum + integerOf(chunk.get(6)), 0) > maximumGroupBytes) return fail('OverMaxParquetBlockSize', 'A row group is larger than 512 MB.');
      // Without this, a count of rows would believe any number.
      const [chunk] = chunks;
      const most = chunk ? Math.min(integerOf(chunk.get(5)), Math.ceil(integerOf(chunk.get(7)) / minimumPageBytes) * maximumPageValues) : maximumPageValues;
      if (count > most) return damaged('a row group has more rows than values');
      const memory = new HeldMemory();
      const cursors: ColumnCursor[] = [];
      for (const { leaf, chunk } of selected) {
        const [start, length] = [startOf(chunk), integerOf(chunk.get(7), -1)];
        if (start < 4 || length < 0 || length > maximumGroupBytes || start + length > this.source.size) return damaged('a column is outside of the file');
        // The sizes above are what the file says about itself. This is what it takes to read it.
        memory.take(length);
        cursors.push(new ColumnCursor(leaf, await this.source.read(start, start + length), integerOf(chunk.get(4)), integerOf(chunk.get(5)), memory));
      }
      for (let done = 0; done < count;) {
        const size = Math.min(1000, count - done);
        let held = 0;
        const hold = (bytes: number) => { held += bytes; memory.take(bytes); };
        yield await ParquetReader.guarded(() => Array.from({ length: size }, () => {
          const record = emptyItem();
          for (const cursor of cursors) {
            const { leaf } = cursor;
            if (leaf.path.length > 1 || leaf.node.repetition === 'repeated') placeNested(record, leaf, cursor, hold);
            else cursor.record((_repetition, _definition, value) => { record[leaf.node.name] = value; });
          }
          for (const node of nested) record[node.name] = simplified(record[node.name], node);
          return record;
        }));
        done += size;
        memory.give(held);
      }
    }
  }
}
