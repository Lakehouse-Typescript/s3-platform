import { assertRecordLength } from './csv-reader.js';
import type { OutputFormat } from './request.js';
import { jsonOf, missing, textOf, Tree, valueOf, type Value } from './values.js';

const fullLength = 128 * 1024;

/** Writes the records of a result, and hands them out in larger pieces. */
export class RecordWriter {
  private parts: string[] = [];
  private length = 0;

  constructor(private readonly format: OutputFormat) {}

  get full(): boolean { return this.length >= fullLength; }

  take(): Buffer | undefined {
    if (!this.length) return;
    const bytes = Buffer.from(this.parts.join(''));
    this.parts = [];
    this.length = 0;
    return bytes;
  }

  private add(text: string): void {
    this.parts.push(text, this.format.record);
    this.length += text.length + this.format.record.length;
  }

  private field(value: Value): string {
    const { format } = this;
    if (format.format !== 'csv') return '';
    const text = value === null || value === missing ? '' : value instanceof Tree ? jsonOf(value)! : textOf(value);
    const { quote, escape, field, record } = format;
    if (!quote || !format.always && !(text.includes(field) || text.includes(quote) || text.includes(record) || text.includes('\n') || text.includes('\r'))) return text;
    const safe = escape === quote || !escape ? text : text.replaceAll(escape, () => escape + escape);
    return quote + safe.replaceAll(quote, () => (escape || quote) + quote) + quote;
  }

  /** Writes a record with a value for each name. The values come one by one, so that a record that is too long never exists. */
  record(names: readonly string[], values: Iterable<Value>): void {
    const parts: string[] = [];
    let length = 0;
    let index = 0;
    const json = this.format.format === 'json';
    for (const value of values) {
      const name = names[index] ?? `_${index + 1}`;
      index += 1;
      const text = json ? jsonOf(value) : this.field(value);
      if (text === undefined) continue;
      const part = json ? `${JSON.stringify(name)}:${text}` : text;
      parts.push(part);
      length += part.length + 1;
      assertRecordLength(length);
    }
    this.add(json ? `{${parts.join(',')}}` : parts.join(this.format.format === 'csv' ? this.format.field : ''));
  }

  /** Writes a row as it is. */
  whole(row: Value): void {
    if (!(row instanceof Tree) || Array.isArray(row.content) && this.format.format === 'json') { this.record([], [row]); return; }
    if (this.format.format === 'csv') { this.record([], Object.values(row.content).map((item) => valueOf(item, row.json))); return; }
    const text = jsonOf(row)!;
    assertRecordLength(text.length);
    this.add(text);
  }
}
