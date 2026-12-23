import { pipeline, Readable } from 'node:stream';
import { createGunzip } from 'node:zlib';
import { bunzip2 } from './bzip2.js';
import { compileQuery, follow, type Columns, type Compiled, type Plan } from './compile.js';
import { CsvReader, type CsvFormat } from './csv-reader.js';
import { expand, JsonDocumentReader, JsonLinesReader } from './json-reader.js';
import { ParquetReader } from './parquet-reader.js';
import { RecordWriter } from './record-writer.js';
import type { InputFormat, SelectRequest } from './request.js';
import { parseQuery, type Name, type PathStep, type Query } from './sql.js';
import { attributeName, Tree, valueOf, type Value } from './values.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';

const fail = (code: S3ErrorCode, message: string): never => { throw new S3Error(code, message); };

/** The object that a query reads. */
export interface QuerySource {
  readonly size: number;
  /** The end is the first byte that is not wanted any more. */
  read(start: number, end: number): AsyncIterable<Uint8Array>;
}

/** Runs a plan over rows that come in batches. */
class Execution<Row> {
  done: boolean;
  private selected = 0;
  private readonly names: readonly string[];

  constructor(private readonly plan: Plan<Row>, private readonly writer: RecordWriter, private readonly whole: (row: Row) => void) {
    this.done = plan.limit === 0;
    this.names = plan.columns?.map(({ name }) => name) ?? [];
  }

  private* values(row: Row): Generator<Value> { for (const { evaluate } of this.plan.columns!) yield evaluate(row); }

  * run(rows: Iterable<Row>): Generator<Buffer> {
    const { writer, plan: { where, aggregate, columns, limit } } = this;
    for (const row of rows) {
      if (where && !where(row)) continue;
      if (aggregate) { aggregate.add(row); continue; }
      if (columns) writer.record(this.names, this.values(row));
      else this.whole(row);
      if (writer.full) yield writer.take()!;
      if (++this.selected >= limit) { this.done = true; return; }
    }
  }

  * finish(): Generator<Buffer> {
    // Nothing in an aggregate query needs a row any more.
    if (this.plan.aggregate && !this.done) this.writer.record(this.names, this.values(undefined as Row));
    const rest = this.writer.take();
    if (rest) yield rest;
  }
}

// Columns

const sameName = (name: Name, other: Name) => name.exact || other.exact ? name.name === other.name : name.name.toLowerCase() === other.name.toLowerCase();
const tableName: Name = { name: 'S3Object', exact: false };

/** The name that rows have in a query. After a path, that is its last part. */
function rowName({ alias, source }: Query): Name | undefined {
  if (alias) return alias;
  const last = source.at(-1);
  return last === undefined ? tableName : typeof last === 'object' && 'name' in last ? last : undefined;
}

/** Separates the name of the table, if there is one, from the name of the column. */
function columnOf(query: Query, root: Name, steps: readonly PathStep[]): readonly [Name, readonly PathStep[]] {
  const [first, ...others] = steps;
  const table = rowName(query);
  if (!first || !table || !sameName(table, root)) return [root, steps];
  return 'name' in first ? [first, others] : fail('InvalidKeyPath', 'A row has columns with names, not a list of values.');
}

const position = ({ name }: Name): number | undefined => /^_\d{1,9}$/u.test(name) ? Number(name.slice(1)) : undefined;

/** Finds one of the names of the columns. */
function namedColumn(names: readonly string[], { name, exact }: Name): number | undefined {
  const { found, ambiguous } = attributeName(names, name, exact);
  if (ambiguous) return fail('AmbiguousFieldName', `More than one column is called ${name}. Double quotation marks make capital letters count.`);
  return found === undefined ? undefined : names.indexOf(found);
}

function csvColumns(query: Query, header: readonly string[] | undefined): Columns<string[]> {
  return { find(root, steps): Compiled<string[]> {
    const [name, others] = columnOf(query, root, steps);
    if (others.length) return fail('InvalidKeyPath', 'The columns of a CSV file have no parts.');
    let index = header && namedColumn(header, name);
    if (index === undefined) {
      const number = position(name);
      if (number === 0) return fail('InvalidColumnIndex', 'The first column is _1.');
      if (number === undefined) {
        // Without a header, no column has such a name, and so other servers take this for a string.
        if (!header && name.exact && !steps.length) return { evaluate: () => name.name };
        return fail('MissingHeaderName', header ? `There is no column ${name.name}.` : `There is no column ${name.name}. Without a header, columns are called _1, _2 and so on.`);
      }
      index = number - 1;
    }
    return { evaluate: (row) => valueOf(row[index], false), untyped: true };
  } };
}

function treeColumns(query: Query): Columns<Value> {
  const table = rowName(query);
  return { find(root, steps): Compiled<Value> {
    if (table && sameName(table, root)) return { evaluate: (row) => follow(row, steps) };
    const path = [root, ...steps];
    if (root.name !== '_1') return { evaluate: (row) => follow(row, path) };
    return { evaluate: (row) => follow(row, row instanceof Tree && Object.hasOwn(row.content, '_1') ? path : steps) };
  } };
}

type Item = Readonly<Record<string, unknown>>;

function parquetColumns(query: Query, names: readonly string[], used: Set<string>): Columns<Item> {
  return { find(root, steps): Compiled<Item> {
    const [name, others] = columnOf(query, root, steps);
    const number = position(name);
    const index = namedColumn(names, name) ?? (number === undefined ? -1 : number - 1);
    const found = names[index] ?? fail('EvaluatorBindingDoesNotExist', `There is no column ${name.name}.`);
    used.add(found);
    return { evaluate: others.length ? (row) => follow(valueOf(row[found], false), others) : (row) => valueOf(row[found], false) };
  } };
}

// Data

/** The bytes from the first record that begins within a range to the end of the last one. */
async function* wholeRecords({ size, read }: QuerySource, { start, end }: { readonly start: number; readonly end: number }, delimiter: string): AsyncGenerator<Uint8Array> {
  const mark = Buffer.from(delimiter);
  let position = Math.max(0, start - mark.length);
  let begun = position === start && start === 0;
  if (start > 0 && start < mark.length) begun = false;
  let kept: Buffer = Buffer.alloc(0);
  for await (const piece of read(position, size)) {
    let bytes = kept.length ? Buffer.concat([kept, piece]) : Buffer.from(piece.buffer, piece.byteOffset, piece.byteLength);
    if (!begun) {
      const found = bytes.indexOf(mark);
      const skipped = found < 0 ? Math.max(0, bytes.length - mark.length + 1) : found + mark.length;
      position += skipped;
      bytes = bytes.subarray(skipped);
      if (found < 0) { if (position >= end) return; kept = Buffer.from(bytes); continue; }
      begun = true;
    }
    if (position >= end) return;
    // The record that has the last byte of the range goes on to its delimiter.
    const last = Math.max(0, end - mark.length - position);
    if (last < bytes.length) {
      const found = bytes.indexOf(mark, last);
      if (found >= 0) { yield bytes.subarray(0, found + mark.length); return; }
    }
    // A delimiter may be split between two pieces.
    const whole = Math.max(0, bytes.length - mark.length + 1);
    yield bytes.subarray(0, whole);
    kept = Buffer.from(bytes.subarray(whole));
    position += whole;
  }
  if (begun && kept.length && position < end) yield kept;
}

function byteRange(range: NonNullable<SelectRequest['range']>, size: number): { readonly start: number; readonly end: number } {
  const { start, end } = range;
  if (start === undefined) return { start: Math.max(0, size - end!), end: size };
  if (start >= size && size > 0) return fail('InvalidScanRange', 'The ScanRange begins after the end of the object.');
  return { start, end: end === undefined ? size : Math.min(size, end + 1) };
}

async function* gunzip(source: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  let failure: unknown;
  const watched = async function* () { try { yield* source; } catch (error) { failure = error; throw error; } };
  try { yield* pipeline(Readable.from(watched()), createGunzip(), () => {}) as AsyncIterable<Uint8Array>; }
  catch (error) {
    if (failure) throw failure;
    if ((error as { code?: string }).code === 'Z_BUF_ERROR') return fail('TruncatedInput', 'The object is not in the GZIP format, or its end is missing.');
    return fail('InvalidCompressionFormat', 'The object is not in the GZIP format, or it is damaged.');
  }
}

/** Decodes text. Each piece comes with whether it is the last one. */
async function* textPieces(source: AsyncIterable<Uint8Array>, count: (bytes: number) => void): AsyncGenerator<readonly [string, boolean]> {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const decode = (bytes?: Uint8Array) => {
    try { return bytes ? decoder.decode(bytes, { stream: true }) : decoder.decode(); }
    catch { return fail('InvalidTextEncoding', 'The object has bytes that are no UTF-8 text.'); }
  };
  for await (const bytes of source) {
    count(bytes.byteLength);
    yield [decode(bytes), false];
  }
  yield [decode(), true];
}

async function readHeader(source: QuerySource, format: CsvFormat): Promise<string[]> {
  const reader = new CsvReader(format);
  for await (const [text, last] of textPieces(source.read(0, source.size), () => {})) for (const record of reader.read(text, last)) return record;
  return [];
}

async function* runCsv(query: Query, input: Extract<InputFormat, { format: 'csv' }>, writer: RecordWriter, pieces: AsyncIterable<readonly [string, boolean]>, known: string[] | undefined, skipHeader: boolean): AsyncGenerator<Buffer> {
  if (query.source.length) return fail('InvalidKeyPath', 'Only JSON has paths after S3Object[*].');
  const reader = new CsvReader(input.csv);
  let waiting = skipHeader;
  const start = (header: string[] | undefined) => {
    const columns = csvColumns(query, header);
    return new Execution(compileQuery(query, columns), writer, (row) => { writer.record(header ?? [], row); });
  };
  // With names from a header, the query can only be checked once that is there.
  let execution = waiting && input.header === 'use' ? undefined : start(input.header === 'use' ? known : undefined);
  const rows = function* (text: string, last: boolean) {
    for (const record of reader.read(text, last)) {
      if (!waiting) { yield record; continue; }
      waiting = false;
      execution ??= start(record);
    }
  };
  for await (const [text, last] of pieces) {
    const all = rows(text, last);
    if (!execution) {
      const first = all.next();
      if (!execution && last) execution = start([]);
      if (!execution) continue;
      if (!first.done && !(execution as Execution<string[]>).done) yield* (execution as Execution<string[]>).run([first.value]);
    }
    const running: Execution<string[]> = execution;
    if (!running.done) yield* running.run(all);
    if (running.done) break;
  }
  yield* execution!.finish();
}

async function* runJson(query: Query, lines: boolean, writer: RecordWriter, pieces: AsyncIterable<readonly [string, boolean]>): AsyncGenerator<Buffer> {
  const reader = lines ? new JsonLinesReader() : new JsonDocumentReader();
  const execution = new Execution(compileQuery(query, treeColumns(query)), writer, (row) => { writer.whole(row); });
  const rows = function* (text: string, last: boolean) { for (const value of reader.read(text, last)) yield* expand(value, query.source); };
  if (!execution.done) for await (const [text, last] of pieces) {
    yield* execution.run(rows(text, last));
    if (execution.done) break;
  }
  yield* execution.finish();
}

async function* runParquet(query: Query, writer: RecordWriter, source: QuerySource, range: { readonly start: number; readonly end: number }): AsyncGenerator<Buffer> {
  const read = async (start: number, end: number) => {
    const pieces: Uint8Array[] = [];
    for await (const piece of source.read(start, end)) pieces.push(piece);
    return Buffer.concat(pieces);
  };
  const reader = await ParquetReader.open({ size: source.size, read });
  const used = new Set<string>();
  if (query.source.length) {
    const execution = new Execution(compileQuery(query, treeColumns(query)), writer, (row) => { writer.whole(row); });
    const rows = function* (batch: readonly Item[]) { for (const item of batch) yield* expand(new Tree(item, false), query.source); };
    if (!execution.done) for await (const batch of reader.rows(reader.columns, range)) { yield* execution.run(rows(batch)); if (execution.done) break; }
    yield* execution.finish();
    return;
  }
  const plan = compileQuery(query, parquetColumns(query, reader.columns, used));
  const execution = new Execution<Item>(plan, writer, (row) => { writer.whole(new Tree(row, false)); });
  if (!execution.done) for await (const batch of reader.rows(plan.columns ? [...used] : reader.columns, range)) { yield* execution.run(batch); if (execution.done) break; }
  yield* execution.finish();
}

/** Runs a query, and gives the result in pieces. It goes on only while somebody takes them. */
export async function* runQuery(request: SelectRequest, source: QuerySource, processed: (bytes: number) => void): AsyncGenerator<Buffer> {
  const { input, compression } = request;
  const query = parseQuery(request.expression);
  const writer = new RecordWriter(request.output);
  const range = request.range && byteRange(request.range, source.size);
  try {
    if (input.format === 'parquet') {
      const counted: QuerySource = { size: source.size, async* read(start, end) { for await (const piece of source.read(start, end)) { processed(piece.byteLength); yield piece; } } };
      yield* runParquet(query, writer, counted, range ?? { start: 0, end: source.size });
      return;
    }
    const plain = range ? wholeRecords(source, range, input.format === 'csv' ? input.csv.record : '\n') : source.read(0, source.size);
    const pieces = textPieces(compression === 'gzip' ? gunzip(plain) : compression === 'bzip2' ? bunzip2(plain) : plain, processed);
    if (input.format === 'json') { yield* runJson(query, input.lines, writer, pieces); return; }
    // A range that begins later does not have the header.
    const later = range !== undefined && range.start > 0 && input.header !== 'none';
    const known = later && input.header === 'use' ? await readHeader(source, input.csv) : undefined;
    yield* runCsv(query, input, writer, pieces, known, input.header !== 'none' && !later);
  } catch (error) {
    // Texts have a greatest length, and so has the stack.
    if (error instanceof RangeError) return fail('OverMaxRecordSize', 'A value is too large, or nested too deeply.');
    throw error;
  }
}
