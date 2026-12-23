import { assertRecordLength } from './csv-reader.js';
import type { SourceStep } from './sql.js';
import { follow } from './compile.js';
import { missing, RawNumber, Tree, valueOf, type Value } from './values.js';
import { S3Error } from '../protocol/errors.js';

/** A single document may be longer than a record of a file with many of them, but it has to fit into the memory. */
const maximumDocumentLength = 16 * 1024 ** 2;

/** Numbers that would not come out as they went in: with many digits, zeros at the end or an exponent. */
const unusualNumbers = /\d{16}|\d\.\d*0(?!\d)|\d[eE]|-0/u;
const keepNumbers = (_name: string, value: unknown, context: { readonly source?: string }) =>
  typeof value === 'number' && context.source !== undefined && String(value) !== context.source ? new RawNumber(context.source) : value;

function parse(text: string): Value {
  try { return valueOf(JSON.parse(text, unusualNumbers.test(text) ? keepNumbers as (name: string, value: unknown) => unknown : undefined), true); }
  catch (error) { throw new S3Error('JSONParsingError', `The object is no valid JSON: ${(error as Error).message.slice(0, 200)}`); }
}

/** Splits text that arrives in pieces into JSON values. */
export interface JsonReader { read(piece: string, last: boolean): Generator<Value> }

/** One value per line. */
export class JsonLinesReader implements JsonReader {
  private rest = '';

  * read(piece: string, last: boolean): Generator<Value> {
    const source = this.rest + piece;
    let position = 0;
    for (;;) {
      const found = source.indexOf('\n', position);
      if (found < 0 && !last) break;
      const end = found < 0 ? source.length : found;
      assertRecordLength(end - position);
      const line = source.slice(position, end);
      if (/\S/u.test(line)) yield parse(line);
      if (found < 0) return;
      position = end + 1;
    }
    this.rest = source.slice(position);
    assertRecordLength(this.rest.length);
  }
}

/** Values of any shape, one after the other. */
export class JsonDocumentReader implements JsonReader {
  /** What there is of an unfinished value. */
  private readonly pieces: string[] = [];
  private length = 0;
  private depth = 0;
  private state: 'between' | 'scalar' | 'container' | 'string' = 'between';
  /** Whether the last piece ended with a backslash. */
  private escaped = false;

  private take(text: string): void {
    this.pieces.push(text);
    this.length += text.length;
    if (this.length > maximumDocumentLength) throw new S3Error('OverMaxRecordSize', 'A JSON document is longer than 16 MB. Use one document per line, and the type LINES.');
  }

  private finish(): Value {
    const text = this.pieces.join('');
    this.pieces.length = 0;
    this.length = 0;
    this.state = 'between';
    return parse(text);
  }

  * read(piece: string, last: boolean): Generator<Value> {
    let start = 0;
    const special = /["\\[\]{}]/gu;
    const quote = /["\\]/gu;
    let position = 0;
    if (this.escaped && piece) { position = 1; this.escaped = false; }
    while (position < piece.length) {
      if (this.state === 'between') {
        const offset = piece.slice(position, position + 64).search(/\S/u);
        if (offset < 0) { position += 64; continue; }
        position += offset;
        start = position;
        const first = piece[position]!;
        if (first === '"') { this.state = 'string'; this.depth = 0; position += 1; }
        else if (first === '{' || first === '[') { this.state = 'container'; this.depth = 1; position += 1; }
        else this.state = 'scalar';
      } else if (this.state === 'scalar') {
        const pattern = /[\s"[{]/gu;
        pattern.lastIndex = position;
        const match = pattern.exec(piece);
        if (!match) break;
        this.take(piece.slice(start, match.index));
        position = start = match.index;
        yield this.finish();
      } else {
        const pattern = this.state === 'string' ? quote : special;
        pattern.lastIndex = position;
        const match = pattern.exec(piece);
        if (!match) break;
        position = match.index + 1;
        if (match[0] === '\\') {
          if (this.state === 'string') { if (position === piece.length) this.escaped = true; position += 1; }
          continue;
        }
        if (match[0] === '"') this.state = this.state === 'string' ? 'container' : 'string';
        else this.depth += match[0] === '{' || match[0] === '[' ? 1 : -1;
        if (this.state !== 'container' || this.depth > 0) continue;
        this.take(piece.slice(start, position));
        start = position;
        yield this.finish();
      }
    }
    if (this.state !== 'between') {
      this.take(piece.slice(start));
      if (last) yield this.finish();
    }
  }
}

/** The rows that a path after FROM leads to. A part that leads nowhere gives one row without a value. */
export function* expand(value: Value, steps: readonly SourceStep[], index = 0): Generator<Value> {
  const step = steps[index];
  if (step === undefined) { yield value; return; }
  if (typeof step !== 'string') { yield* expand(follow(value, [step]), steps, index + 1); return; }
  const items = value instanceof Tree && Array.isArray(value.content) === (step === '[*]') ? Object.values(value.content) : [];
  if (!items.length) { yield missing; return; }
  for (const item of items) yield* expand(valueOf(item, (value as Tree).json), steps, index + 1);
}
