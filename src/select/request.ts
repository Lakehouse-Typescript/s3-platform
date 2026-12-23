import type { CsvFormat } from './csv-reader.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';
import { childElement, childText, type XmlNode } from '../protocol/xml-input.js';

export type InputFormat =
  | { readonly format: 'csv'; readonly header: 'none' | 'ignore' | 'use'; readonly csv: CsvFormat }
  | { readonly format: 'json'; readonly lines: boolean }
  | { readonly format: 'parquet' };

export type OutputFormat =
  | { readonly format: 'csv'; readonly always: boolean; readonly field: string; readonly record: string; readonly quote: string; readonly escape: string }
  | { readonly format: 'json'; readonly record: string };

/** What a client asks S3 Select for. */
export interface SelectRequest {
  readonly expression: string;
  readonly input: InputFormat;
  readonly compression: 'none' | 'gzip' | 'bzip2';
  readonly output: OutputFormat;
  /** Whether to report the progress from time to time. */
  readonly progress: boolean;
  /** The first byte and the last one. Without the first one, it is the number of bytes at the end. */
  readonly range?: { readonly start?: number; readonly end?: number };
}

const fail = (code: S3ErrorCode, message: string): never => { throw new S3Error(code, message); };

const required = (name: string) => fail('MissingRequiredParameter', `The request needs ${name}.`);
const conflict = (name: string) => fail('ObjectSerializationConflict', `${name} has to have exactly one format.`);

function choice<T extends string>(parent: XmlNode, name: string, choices: Readonly<Record<string, T>>, fallback: T, code: S3ErrorCode): T {
  const text = childText(parent, name)?.trim().toUpperCase();
  if (text === undefined || text === '') return fallback;
  return Object.hasOwn(choices, text) ? choices[text]! : fail(code, `${name} has to be ${Object.keys(choices).join(' or ')}.`);
}

/** A delimiter or a sign. */
function sign(parent: XmlNode, name: string, fallback: string, maximum = 1, mayBeEmpty = false): string {
  const text = childText(parent, name) ?? fallback;
  const length = [...text].length;
  return length > maximum || !length && !mayBeEmpty ? fail('InvalidRequestParameter', `${name} has to be ${maximum === 1 ? 'a single character' : `at most ${maximum} characters`}.`) : text;
}

function flag(parent: XmlNode, name: string): boolean {
  const text = childText(parent, name)?.trim().toLowerCase() ?? 'false';
  return text === 'true' ? true : text === 'false' ? false : fail('InvalidRequestParameter', `${name} has to be TRUE or FALSE.`);
}

function readInput(input: XmlNode): InputFormat {
  const formats = input.children.filter(({ name }) => name !== 'CompressionType');
  const [node] = formats;
  if (!node || formats.length > 1) return conflict('InputSerialization');
  if (node.name === 'Parquet') return { format: 'parquet' };
  if (node.name === 'JSON') {
    const type = childText(node, 'Type') === undefined ? required('the Type of the JSON') : choice(node, 'Type', { DOCUMENT: 'document', LINES: 'lines' }, 'document', 'InvalidJsonType');
    return { format: 'json', lines: type === 'lines' };
  }
  const quote = sign(node, 'QuoteCharacter', '"', 1, true);
  return {
    format: 'csv', header: choice(node, 'FileHeaderInfo', { NONE: 'none', IGNORE: 'ignore', USE: 'use' }, 'none', 'InvalidFileHeaderInfo'),
    csv: {
      field: sign(node, 'FieldDelimiter', ','), record: sign(node, 'RecordDelimiter', '\n', 2), quote,
      escape: sign(node, 'QuoteEscapeCharacter', quote, 1, true), comment: sign(node, 'Comments', '#', 1, true), quotedRecords: flag(node, 'AllowQuotedRecordDelimiter'),
    },
  };
}

function readOutput(output: XmlNode): OutputFormat {
  const [node] = output.children;
  if (!node || output.children.length > 1) return conflict('OutputSerialization');
  const record = childText(node, 'RecordDelimiter') ?? '\n';
  if (record.length > 16) return fail('InvalidRequestParameter', 'The RecordDelimiter of the output is too long.');
  if (node.name === 'JSON') return { format: 'json', record };
  const quote = sign(node, 'QuoteCharacter', '"', 1, true);
  return {
    format: 'csv', always: choice(node, 'QuoteFields', { ALWAYS: 'always', ASNEEDED: 'asneeded' }, 'asneeded', 'InvalidQuoteFields') === 'always', record,
    field: sign(node, 'FieldDelimiter', ','), quote, escape: sign(node, 'QuoteEscapeCharacter', quote, 1, true),
  };
}

function readRange(node: XmlNode): NonNullable<SelectRequest['range']> {
  const number = (name: string) => {
    const text = childText(node, name)?.trim();
    if (text === undefined) return;
    return /^\d{1,15}$/u.test(text) ? Number(text) : fail('InvalidScanRange', `The ${name} of a ScanRange has to be a number of bytes.`);
  };
  const [start, end] = [number('Start'), number('End')];
  if (start === undefined && end === undefined || start !== undefined && end !== undefined && start > end) return fail('InvalidScanRange', 'A ScanRange needs a Start or an End, in this order.');
  return { ...(start === undefined ? {} : { start }), ...(end === undefined ? {} : { end }) };
}

export function readSelectRequest(root: XmlNode): SelectRequest {
  const expression = childText(root, 'Expression') || required('an Expression');
  const type = childText(root, 'ExpressionType') ?? required('an ExpressionType');
  if (type.trim().toUpperCase() !== 'SQL') return fail('InvalidExpressionType', 'The ExpressionType has to be SQL.');
  const [inputNode, outputNode] = [childElement(root, 'InputSerialization') ?? required('an InputSerialization'), childElement(root, 'OutputSerialization') ?? required('an OutputSerialization')];
  const input = readInput(inputNode);
  const compression = choice(inputNode, 'CompressionType', { NONE: 'none', GZIP: 'gzip', BZIP2: 'bzip2' }, 'none', 'InvalidCompressionFormat');
  if (input.format === 'parquet' && compression !== 'none') return fail('InvalidRequestParameter', 'A Parquet file cannot be compressed as a whole.');
  const [progressNode, rangeNode] = [childElement(root, 'RequestProgress'), childElement(root, 'ScanRange')];
  if (rangeNode && (compression !== 'none' || input.format === 'json' && !input.lines || input.format === 'csv' && input.csv.quotedRecords)) {
    return fail('UnsupportedScanRangeInput', 'A ScanRange needs data without compression, in which every record ends with a delimiter that is nowhere else.');
  }
  return { expression, input, compression, output: readOutput(outputNode), progress: progressNode ? flag(progressNode, 'Enabled') : false, ...(rangeNode ? { range: readRange(rangeNode) } : {}) };
}
