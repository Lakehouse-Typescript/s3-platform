import { Decimal, parseNumber } from './decimal.js';
import { Timestamp } from './timestamp.js';

/** What a path finds where there is nothing. */
export const missing = undefined;

/** A number in a JSON tree that JavaScript would round, or write in another way. */
export class RawNumber { constructor(readonly text: string) {} }

/** A list or an object, together with how its numbers are to be understood. */
export class Tree {
  constructor(
    readonly content: object,
    /** Plain numbers of JSON stand for integers and decimals. Those of Parquet are floating-point numbers. */
    readonly json: boolean,
  ) {}
}

/** A value of SQL: an integer is a bigint, and a number is a floating-point number. */
export type Value = undefined | null | boolean | bigint | number | Decimal | string | Timestamp | Tree;

export function valueOf(content: unknown, json: boolean): Value {
  switch (typeof content) {
    case 'undefined': return missing;
    case 'number': return !json ? content : Number.isSafeInteger(content) ? BigInt(content) : parseNumber(String(content)) ?? content;
    case 'object':
      if (content === null || content instanceof Decimal || content instanceof Timestamp || content instanceof Tree) return content;
      return content instanceof RawNumber ? parseNumber(content.text) ?? Number(content.text) : new Tree(content, json);
    default: return content as string | boolean | bigint;
  }
}

/** Finds an attribute. Two names that only differ in their capital letters are ambiguous, unless the name is an exact one. */
export function attributeName(names: Iterable<string>, name: string, exact: boolean): { readonly found?: string; readonly ambiguous: boolean } {
  let found: string | undefined;
  const small = name.toLowerCase();
  for (const candidate of names) {
    if (exact ? candidate !== name : candidate.length !== name.length || candidate !== name && candidate.toLowerCase() !== small) continue;
    if (found !== undefined) return { found, ambiguous: true };
    found = candidate;
  }
  return { ...(found === undefined ? {} : { found }), ambiguous: false };
}

/** The text of a value, except for lists and objects. */
export function textOf(value: Exclude<Value, Tree | null | undefined>): string { return String(value); }

/** Writes a value as JSON. Undefined if there is nothing to write. */
export function jsonOf(value: Value): string | undefined {
  if (value === undefined) return;
  if (value instanceof Tree) return treeJson(value.content, value.json);
  if (value === null || typeof value === 'number' && !Number.isFinite(value)) return 'null';
  return typeof value === 'string' || value instanceof Timestamp ? JSON.stringify(String(value)) : String(value);
}

function treeJson(content: object, json: boolean): string {
  const item = (child: unknown) => child !== null && typeof child === 'object' && !(child instanceof Decimal || child instanceof Timestamp || child instanceof RawNumber || child instanceof Tree)
    ? treeJson(child, json) : child instanceof RawNumber ? child.text : typeof child === 'number' && json ? JSON.stringify(child) : jsonOf(valueOf(child, json));
  if (Array.isArray(content)) return `[${content.map((child) => item(child) ?? 'null').join(',')}]`;
  const members: string[] = [];
  for (const [name, child] of Object.entries(content)) {
    const text = item(child);
    if (text !== undefined) members.push(`${JSON.stringify(name)}:${text}`);
  }
  return `{${members.join(',')}}`;
}

type Numeric = bigint | number | Decimal;
export const isNumeric = (value: Value): value is Numeric => typeof value === 'bigint' || typeof value === 'number' || value instanceof Decimal;
export const toDecimal = (value: bigint | Decimal): Decimal => typeof value === 'bigint' ? Decimal.of(value) : value;
export const toFloat = (value: Numeric): number => typeof value === 'number' ? value : typeof value === 'bigint' ? Number(value) : value.toNumber();

/** Orders two values. Undefined if they are of different kinds, and so neither equal nor in any order. */
export function compareValues(left: Value, right: Value): number | undefined {
  if (typeof left === 'string' && typeof right === 'string') return left === right ? 0 : left < right ? -1 : 1;
  if (isNumeric(left) && isNumeric(right)) {
    if (typeof left === 'bigint' && typeof right === 'bigint') return left === right ? 0 : left < right ? -1 : 1;
    if (typeof left !== 'number' && typeof right !== 'number') return toDecimal(left).compare(toDecimal(right));
    const [a, b] = [toFloat(left), toFloat(right)];
    return a === b ? 0 : a < b ? -1 : a > b ? 1 : undefined;
  }
  if (left instanceof Timestamp && right instanceof Timestamp) return left.compare(right);
  if (typeof left === 'boolean' && typeof right === 'boolean') return Number(left) - Number(right);
  if (left instanceof Tree && right instanceof Tree) return jsonOf(left) === jsonOf(right) ? 0 : undefined;
  return undefined;
}
