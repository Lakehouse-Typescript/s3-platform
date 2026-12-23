import { S3Error } from '../protocol/errors.js';

/** S3 has the same limit for the records of the input and of the result. */
export const maximumRecordLength = 1024 ** 2;

export function assertRecordLength(length: number): void {
  if (length > maximumRecordLength) throw new S3Error('OverMaxRecordSize', 'A record is longer than 1 MB.');
}

/** How a CSV file is written. An empty text stands for a character that the file does not have. */
export interface CsvFormat {
  readonly field: string;
  readonly record: string;
  readonly quote: string;
  readonly escape: string;
  readonly comment: string;
  /** Whether the text between quotation marks may contain the end of a record. */
  readonly quotedRecords: boolean;
}

/** Splits text that arrives in pieces into records and their fields. */
export class CsvReader {
  private rest = '';

  constructor(private readonly format: CsvFormat) {}

  /** The records that are complete after another piece of text. */
  * read(piece: string, last: boolean): Generator<string[]> {
    const { field, record, quote, comment, quotedRecords } = this.format;
    const source = this.rest + piece;
    let position = 0;
    let nextQuote = -1;
    while (position < source.length) {
      const found = source.indexOf(record, position);
      const end = found < 0 ? source.length : found;
      if (nextQuote < position && nextQuote !== Infinity) {
        const at = quote ? source.indexOf(quote, position) : -1;
        nextQuote = at < 0 ? Infinity : at;
      }
      if (comment && source.startsWith(comment, position)) {
        if (found < 0 && !last) break;
        position = end + record.length;
        continue;
      }
      if (nextQuote >= end || !quotedRecords) {
        if (found < 0 && !last) break;
        assertRecordLength(end - position);
        const line = source.slice(position, record === '\n' && source.charCodeAt(end - 1) === 13 && end > position ? end - 1 : end);
        yield nextQuote >= end ? line.split(field) : this.quoted(line, 0, true)!.fields;
        position = end + record.length;
        continue;
      }
      const result = this.quoted(source, position, last);
      if (!result) break;
      assertRecordLength(result.end - position);
      yield result.fields;
      position = result.end;
    }
    this.rest = source.slice(position);
    assertRecordLength(this.rest.length);
  }

  /** Reads a record with quotation marks. Undefined if its end is not there yet. */
  private quoted(source: string, start: number, last: boolean): { readonly fields: string[]; readonly end: number } | undefined {
    const { field, record, quote, escape } = this.format;
    const fields: string[] = [];
    let position = start;
    for (;;) {
      let value = '';
      if (source.startsWith(quote, position)) {
        position += quote.length;
        for (;;) {
          const close = source.indexOf(quote, position);
          const sign = escape && escape !== quote ? source.indexOf(escape, position) : -1;
          if (close < 0 && !last) return;
          if (close < 0) throw new S3Error('CSVUnescapedQuote', 'A field has a quotation mark at its beginning, but none at its end.');
          if (sign >= 0 && sign < close) {
            const next = source[sign + escape.length] ?? '';
            value += source.slice(position, sign) + (next === quote || next === escape ? next : escape + next);
            position = sign + escape.length + next.length;
            continue;
          }
          value += source.slice(position, close);
          position = close + quote.length;
          // Whether another one follows, and this one is part of the text, is not known yet.
          if (position >= source.length && !last) return;
          if (escape !== quote || !source.startsWith(quote, position)) break;
          value += quote;
          position += quote.length;
        }
      }
      const [nextField, nextRecord] = [source.indexOf(field, position), source.indexOf(record, position)];
      if (nextField >= 0 && (nextRecord < 0 || nextField < nextRecord)) {
        fields.push(value + source.slice(position, nextField));
        position = nextField + field.length;
        continue;
      }
      if (nextRecord < 0 && !last) return;
      const end = nextRecord < 0 ? source.length : nextRecord;
      const rest = source.slice(position, end);
      fields.push(value + (record === '\n' && rest.endsWith('\r') ? rest.slice(0, -1) : rest));
      return { fields, end: end + record.length };
    }
  }
}
