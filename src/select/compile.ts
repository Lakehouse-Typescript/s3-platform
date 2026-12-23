import { Decimal, isInteger64, parseNumber } from './decimal.js';
import { likeMatcher } from './like.js';
import type { AggregateName, ArithmeticOperator, CastType, ComparisonOperator, Expression, FunctionName, Name, PathStep, Query } from './sql.js';
import { Timestamp } from './timestamp.js';
import { attributeName, compareValues, isNumeric, missing, textOf, toDecimal, toFloat, Tree, valueOf, type Value } from './values.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';

const fail = (code: S3ErrorCode, message: string): never => { throw new S3Error(code, message); };

const maximumTextLength = 16 * 1024 ** 2;

type Evaluate<Row> = (row: Row) => Value;

/** A compiled expression. */
export interface Compiled<Row> {
  readonly evaluate: Evaluate<Row>;
  /** Set for a column of a CSV file: a text that stands for a number, if something else asks for one. */
  readonly untyped?: boolean;
}

/** Tells an expression where its columns are. */
export interface Columns<Row> { find(root: Name, steps: readonly PathStep[]): Compiled<Row> }

const isNothing = (value: Value): value is null | undefined => value === null || value === missing;
const quoted = (value: Value) => isNothing(value) ? 'NULL' : value instanceof Tree ? 'a list or an object' : `'${textOf(value).slice(0, 100)}'`;

/** Follows a path into a list or an object. */
export function follow(value: Value, steps: readonly PathStep[]): Value {
  let current = value;
  for (const step of steps) {
    if (!(current instanceof Tree)) return missing;
    const { content, json } = current;
    if ('index' in step) current = Array.isArray(content) ? valueOf(content[step.index], json) : missing;
    else if (Array.isArray(content)) return missing;
    else {
      const { found, ambiguous } = attributeName(Object.keys(content), step.name, step.exact);
      if (ambiguous) return fail('AmbiguousFieldName', `More than one attribute is called ${step.name}. Double quotation marks make capital letters count.`);
      current = found === undefined ? missing : valueOf((content as Readonly<Record<string, unknown>>)[found], json);
    }
  }
  return current;
}

/** Gives a text from a CSV file the type of what it is compared with. */
function adapted(value: Value, other: Value): Value {
  if (typeof value !== 'string') return value;
  if (isNumeric(other)) return parseNumber(value.trim()) ?? value;
  if (typeof other === 'boolean') return { true: true, false: false }[value.trim().toLowerCase()] ?? value;
  return other instanceof Timestamp ? Timestamp.parse(value.trim()) ?? value : value;
}

/** The number in an operand of a calculation. An empty field of a CSV file is no number, and no mistake either. */
function numeric(value: Value, untyped: boolean | undefined): bigint | number | Decimal | null {
  if (isNothing(value)) return null;
  if (isNumeric(value)) return value;
  if (!untyped || typeof value !== 'string') return fail('InvalidDataType', `Only numbers can be calculated with, not ${quoted(value)}.`);
  const text = value.trim();
  return text === '' ? null : parseNumber(text) ?? fail('CastFailed', `${quoted(value)} is no number.`);
}

function integer(value: bigint): bigint { return isInteger64(value) ? value : fail('IntegerOverflow', 'The result is no 64-bit integer.'); }

function calculate(operator: ArithmeticOperator, left: bigint | number | Decimal, right: bigint | number | Decimal): Value {
  const divides = operator === '/' || operator === '%';
  if (divides && toFloat(right) === 0) return fail('EvaluatorInvalidArguments', 'Nothing can be divided by zero.');
  if (typeof left === 'bigint' && typeof right === 'bigint') {
    return integer(operator === '+' ? left + right : operator === '-' ? left - right : operator === '*' ? left * right : operator === '/' ? left / right : left % right);
  }
  if (typeof left === 'number' || typeof right === 'number') {
    const [a, b] = [toFloat(left), toFloat(right)];
    return operator === '+' ? a + b : operator === '-' ? a - b : operator === '*' ? a * b : operator === '/' ? a / b : a % b;
  }
  const [a, b] = [toDecimal(left), toDecimal(right)];
  return operator === '+' ? a.plus(b) : operator === '-' ? a.minus(b) : operator === '*' ? a.times(b) : operator === '/' ? a.dividedBy(b) : a.remainder(b);
}

function cast(value: Value, type: CastType): Value {
  if (isNothing(value)) return value;
  const failed = () => fail('CastFailed', `${quoted(value)} cannot be converted to ${type.toUpperCase()}.`);
  if (value instanceof Tree) return failed();
  const text = typeof value === 'string' ? value.trim() : undefined;
  const number = text === undefined ? value : parseNumber(text);
  switch (type) {
    case 'string': return textOf(value);
    case 'boolean':
      if (typeof value === 'boolean') return value;
      return text === undefined ? isNumeric(value) ? toFloat(value) !== 0 : failed() : { true: true, false: false }[text.toLowerCase()] ?? failed();
    case 'timestamp': return value instanceof Timestamp ? value : (text === undefined ? undefined : Timestamp.parse(text)) ?? failed();
    case 'integer':
      if (typeof value === 'boolean') return value ? 1n : 0n;
      // A text has to be an integer already. Cutting something off could hide a mistake.
      if (typeof number === 'bigint') return number;
      if (text !== undefined) return failed();
      return number instanceof Decimal ? integer(number.truncated()) : typeof number === 'number' && Number.isFinite(number) ? integer(BigInt(Math.trunc(number))) : failed();
    case 'float': {
      if (typeof value === 'boolean') return Number(value);
      if (text !== undefined && /^[+-]?(?:nan|inf(?:inity)?)$/iu.test(text)) return /nan/iu.test(text) ? Number.NaN : text.startsWith('-') ? -Infinity : Infinity;
      return number !== undefined && isNumeric(number) ? toFloat(number) : failed();
    }
    case 'decimal':
      if (typeof value === 'boolean') return Decimal.of(value ? 1n : 0n);
      if (typeof number === 'bigint' || number instanceof Decimal) return toDecimal(number);
      { const decimal = typeof number === 'number' ? parseNumber(String(number)) : undefined; return decimal === undefined ? failed() : toDecimal(decimal as bigint | Decimal); }
  }
}

function truth(value: Value): boolean | null {
  if (typeof value === 'boolean') return value;
  return isNothing(value) ? null : fail('InvalidDataType', `A condition has to be true or false, not ${quoted(value)}.`);
}

const orders: Readonly<Record<ComparisonOperator, (order: number) => boolean>> = {
  '=': (order) => order === 0, '<>': (order) => order !== 0, '<': (order) => order < 0, '<=': (order) => order <= 0, '>': (order) => order > 0, '>=': (order) => order >= 0,
};

/** Compares two expressions. NULL if either has no value, or if things of different kinds should be put in order. */
function comparison<Row>(left: Compiled<Row>, right: Compiled<Row>, operator: ComparisonOperator): Evaluate<Row> {
  const test = orders[operator];
  const [leftUntyped, rightUntyped] = [left.untyped && !right.untyped, right.untyped && !left.untyped];
  return (row) => {
    let [a, b] = [left.evaluate(row), right.evaluate(row)];
    if (isNothing(a) || isNothing(b)) return null;
    if (leftUntyped) a = adapted(a, b);
    else if (rightUntyped) b = adapted(b, a);
    const order = compareValues(a, b);
    return order === undefined ? operator === '=' ? false : operator === '<>' ? true : null : test(order);
  };
}

function text(value: Value, name: string): string {
  return typeof value === 'string' ? value : fail('IncorrectSqlFunctionArgumentType', `${name} needs a string, not ${quoted(value)}.`);
}

function whole(value: Value, name: string): number {
  const number = typeof value === 'string' ? parseNumber(value) : value;
  return typeof number === 'bigint' ? Number(number) : fail('IncorrectSqlFunctionArgumentType', `${name} needs an integer, not ${quoted(value)}.`);
}

function time(value: Value, name: string): Timestamp {
  const parsed = typeof value === 'string' ? Timestamp.parse(value) : value;
  return parsed instanceof Timestamp ? parsed : fail('IncorrectSqlFunctionArgumentType', `${name} needs a timestamp, not ${quoted(value)}.`);
}

/** Characters outside the first plane of Unicode take two places in a string. */
const characters = (value: string): string | readonly string[] => /[\ud800-\udbff]/.test(value) ? [...value] : value;

function substring(value: string, start: number, length: number | undefined): string {
  if (length !== undefined && length < 0) return fail('EvaluatorInvalidArguments', 'The length of a SUBSTRING cannot be negative.');
  const from = Math.max(start, 1);
  const to = length === undefined ? undefined : Math.max(from, start + length) - 1;
  const part = characters(value).slice(from - 1, to);
  return typeof part === 'string' ? part : part.join('');
}

function trimmed(value: string, side: 'leading' | 'trailing' | 'both', removed: string): string {
  const set = new Set(removed);
  const all = characters(value);
  let [start, end] = [0, all.length];
  if (side !== 'trailing') while (start < end && set.has(all[start]!)) start += 1;
  if (side !== 'leading') while (end > start && set.has(all[end - 1]!)) end -= 1;
  const part = all.slice(start, end);
  return typeof part === 'string' ? part : part.join('');
}

const functions: Readonly<Record<Exclude<FunctionName, 'coalesce' | 'nullif' | 'utcnow'>, (...values: Value[]) => Value>> = {
  char_length: (value) => BigInt(characters(text(value!, 'CHAR_LENGTH')).length),
  lower: (value) => text(value!, 'LOWER').toLowerCase(),
  upper: (value) => text(value!, 'UPPER').toUpperCase(),
  substring: (value, start, length) => substring(text(value!, 'SUBSTRING'), whole(start!, 'SUBSTRING'), length === undefined ? undefined : whole(length, 'SUBSTRING')),
  to_string: (value, pattern) => time(value!, 'TO_STRING').format(text(pattern!, 'TO_STRING')) ??
    fail('EvaluatorInvalidTimestampFormatPattern', `The pattern ${quoted(pattern!)} has something that no part of a time belongs to.`),
  to_timestamp: (value) => Timestamp.parse(text(value!, 'TO_TIMESTAMP')) ?? fail('CastFailed', `${quoted(value!)} is no timestamp.`),
};

/** Collects the values of an aggregate function. */
class Accumulator<Row> {
  private count = 0n;
  private value: bigint | number | Decimal | null = null;
  private extreme: Value = null;

  constructor(private readonly name: AggregateName, private readonly operand: Compiled<Row> | undefined) {}

  add(row: Row): void {
    if (!this.operand) { this.count += 1n; return; }
    const value = this.operand.evaluate(row);
    if (isNothing(value)) return;
    if (this.name === 'count') { this.count += 1n; return; }
    if (this.name === 'sum' || this.name === 'avg') {
      const number = numeric(value, this.operand.untyped);
      if (number === null) return;
      this.count += 1n;
      this.value = this.value === null ? number : calculate('+', this.value, number) as bigint | number | Decimal;
      return;
    }
    const candidate = this.operand.untyped ? numeric(value, true) : value;
    if (candidate === null) return;
    if (this.extreme === null) { this.extreme = candidate; return; }
    const order = compareValues(candidate, this.extreme) ?? fail('InvalidDataType', `${this.name.toUpperCase()} cannot compare ${quoted(candidate)} with ${quoted(this.extreme)}.`);
    if (this.name === 'min' ? order < 0 : order > 0) this.extreme = candidate;
  }

  result(): Value {
    if (this.name === 'count') return this.count;
    if (this.name === 'min' || this.name === 'max') return this.extreme;
    if (this.name === 'sum' || this.value === null) return this.value;
    return typeof this.value === 'number' ? this.value / Number(this.count) : toDecimal(this.value).dividedBy(Decimal.of(this.count));
  }
}

class Compiler<Row> {
  readonly accumulators: Accumulator<Row>[] = [];
  private readonly now = Timestamp.now();

  constructor(private readonly columns: Columns<Row>, private readonly aggregated: boolean) {}

  compile(expression: Expression, withinAggregate = false): Compiled<Row> {
    const inner = (operand: Expression) => this.compile(operand, withinAggregate);
    const values = (list: readonly Expression[]) => list.map((item) => inner(item).evaluate);
    switch (expression.kind) {
      case 'literal': { const { value } = expression; return { evaluate: () => value }; }
      case 'missing': return { evaluate: () => missing };
      case 'list': { const items = values(expression.items); return { evaluate: (row) => new Tree(items.map((item) => item(row)), false) }; }
      case 'path':
        if (this.aggregated && !withinAggregate) return fail('UnsupportedSqlStructure', 'Next to an aggregate function, columns can only be selected within one.');
        return this.columns.find(expression.root, expression.steps);
      case 'and': case 'or': return { evaluate: this.logic(expression.kind === 'or', values(expression.operands)) };
      case 'not': {
        const { evaluate } = inner(expression.operand);
        return { evaluate: (row) => { const value = truth(evaluate(row)); return value === null ? null : !value; } };
      }
      case 'negate': {
        const { evaluate, untyped } = inner(expression.operand);
        return { evaluate: (row) => { const value = numeric(evaluate(row), untyped); return value === null ? null : calculate('-', 0n, value); } };
      }
      case 'arithmetic': {
        const [left, right] = [inner(expression.left), inner(expression.right)];
        const { operator } = expression;
        return { evaluate: (row) => {
          const [a, b] = [numeric(left.evaluate(row), left.untyped), numeric(right.evaluate(row), right.untyped)];
          return a === null || b === null ? null : calculate(operator, a, b);
        } };
      }
      case 'concatenate': {
        const [left, right] = values([expression.left, expression.right]);
        return { evaluate: (row) => {
          const [a, b] = [left!(row), right!(row)];
          if (isNothing(a) || isNothing(b)) return null;
          const [first, second] = [text(a, '||'), text(b, '||')];
          // A short expression can add a long text to itself many times.
          if (first.length + second.length > maximumTextLength) return fail('OverMaxRecordSize', 'A text in the query is longer than 16 MB.');
          return first + second;
        } };
      }
      case 'compare': return { evaluate: comparison(inner(expression.left), inner(expression.right), expression.operator) };
      case 'is': {
        const { evaluate } = inner(expression.operand);
        return { evaluate: expression.what === 'missing' ? (row) => evaluate(row) === missing : (row) => isNothing(evaluate(row)) };
      }
      case 'in': return { evaluate: this.membership(inner(expression.operand), expression.options, inner) };
      case 'like': return { evaluate: this.like(expression, inner) };
      case 'case': return { evaluate: this.conditional(expression, inner) };
      case 'cast': {
        const { evaluate } = inner(expression.operand);
        const { type } = expression;
        return { evaluate: (row) => cast(evaluate(row), type) };
      }
      case 'call': return { evaluate: this.call(expression.name, expression.arguments, inner) };
      case 'trim': {
        const [operand, removed] = values([expression.operand, expression.characters ?? { kind: 'literal', value: ' ' }]);
        const { side } = expression;
        return { evaluate: (row) => {
          const [value, set] = [operand!(row), removed!(row)];
          return isNothing(value) || isNothing(set) ? null : trimmed(text(value, 'TRIM'), side, text(set, 'TRIM'));
        } };
      }
      case 'date': {
        const [first, second] = values(expression.arguments);
        const { name, part } = expression;
        return { evaluate: (row) => {
          const [a, b] = [first!(row), second!(row)];
          if (isNothing(a) || isNothing(b)) return null;
          if (name === 'date_diff') return BigInt(time(a, 'DATE_DIFF').until(time(b, 'DATE_DIFF'), part));
          return time(b, 'DATE_ADD').plus(part, whole(a, 'DATE_ADD')) ?? fail('EvaluatorInvalidArguments', 'The result of DATE_ADD is not between the years 0 and 9999.');
        } };
      }
      case 'extract': {
        const { evaluate } = inner(expression.operand);
        const { part } = expression;
        return { evaluate: (row) => { const value = evaluate(row); return isNothing(value) ? null : BigInt(time(value, 'EXTRACT').part(part)); } };
      }
      case 'aggregate': {
        const accumulator = new Accumulator(expression.name, expression.operand && this.compile(expression.operand, true));
        this.accumulators.push(accumulator);
        return { evaluate: () => accumulator.result() };
      }
    }
  }

  /** The three-valued logic of SQL: what is not known only matters if the rest does not decide. */
  private logic(decisive: boolean, operands: readonly Evaluate<Row>[]): Evaluate<Row> {
    return (row) => {
      let unknown = false;
      for (const operand of operands) {
        const value = truth(operand(row));
        if (value === decisive) return decisive;
        unknown ||= value === null;
      }
      return unknown ? null : !decisive;
    };
  }

  private membership(operand: Compiled<Row>, options: readonly Expression[] | Expression, inner: (expression: Expression) => Compiled<Row>): Evaluate<Row> {
    if ('kind' in options) {
      const list = inner(options).evaluate;
      return (row) => {
        const [value, all] = [operand.evaluate(row), list(row)];
        if (isNothing(value) || isNothing(all)) return null;
        if (!(all instanceof Tree && Array.isArray(all.content))) return fail('InvalidDataType', `IN needs a list, not ${quoted(all)}.`);
        return all.content.some((item) => { const other = valueOf(item, all.json); return compareValues(operand.untyped ? adapted(value, other) : value, other) === 0; });
      };
    }
    const tests = options.map((option) => comparison(operand, inner(option), '='));
    return this.logic(true, tests);
  }

  private like({ operand, pattern, escape }: Extract<Expression, { kind: 'like' }>, inner: (expression: Expression) => Compiled<Row>): Evaluate<Row> {
    const [value, form, sign] = [inner(operand).evaluate, inner(pattern).evaluate, escape && inner(escape).evaluate];
    let known: { readonly pattern: string; readonly sign: string | undefined; readonly matches: (text: string) => boolean } | undefined;
    const string = (item: Value) => typeof item === 'string' ? item : fail('LikeInvalidInputs', `LIKE needs strings, not ${quoted(item)}.`);
    return (row) => {
      const [item, wanted, mark] = [value(row), form(row), sign?.(row)];
      if (isNothing(item) || isNothing(wanted) || sign && isNothing(mark)) return null;
      const [source, character] = [string(wanted), sign ? string(mark) : undefined];
      // The pattern is nearly always the same for every row.
      if (known?.pattern !== source || known.sign !== character) known = { pattern: source, sign: character, matches: likeMatcher(source, character) };
      return known.matches(string(item));
    };
  }

  private conditional({ operand, branches, otherwise }: Extract<Expression, { kind: 'case' }>, inner: (expression: Expression) => Compiled<Row>): Evaluate<Row> {
    const subject = operand && inner(operand);
    const cases = branches.map(([when, then]) => [subject ? comparison(subject, inner(when), '=') : inner(when).evaluate, inner(then).evaluate] as const);
    const last = otherwise && inner(otherwise).evaluate;
    return (row) => {
      for (const [when, then] of cases) if (truth(when(row))) return then(row);
      return last ? last(row) : null;
    };
  }

  private call(name: FunctionName, list: readonly Expression[], inner: (expression: Expression) => Compiled<Row>): Evaluate<Row> {
    const operands = list.map((item) => inner(item).evaluate);
    if (name === 'utcnow') return () => this.now;
    if (name === 'coalesce') return (row) => {
      for (const operand of operands) { const value = operand(row); if (!isNothing(value)) return value; }
      return null;
    };
    if (name === 'nullif') return (row) => {
      const [value, other] = [operands[0]!(row), operands[1]!(row)];
      return isNothing(value) || !isNothing(other) && compareValues(value, other) === 0 ? null : value;
    };
    const apply = functions[name];
    return (row) => {
      const values = operands.map((operand) => operand(row));
      return values.some(isNothing) ? null : apply(...values);
    };
  }
}

function hasAggregate(expression: unknown): boolean {
  if (Array.isArray(expression)) return expression.some(hasAggregate);
  if (expression === null || typeof expression !== 'object' || expression instanceof Decimal || expression instanceof Timestamp) return false;
  return (expression as { kind?: string }).kind === 'aggregate' || Object.values(expression).some(hasAggregate);
}

/** The name of a column in the result: its alias, or the last name in its path, or else its position. */
function outputName(expression: Expression, alias: string | undefined, index: number): string {
  if (alias !== undefined) return alias;
  if (expression.kind === 'path') {
    const last = expression.steps.at(-1) ?? expression.root;
    if ('name' in last) return last.name;
  }
  return `_${index + 1}`;
}

/** A query that is ready to run over rows. */
export interface Plan<Row> {
  readonly where?: (row: Row) => boolean;
  /** Undefined if the query wants whole rows. */
  readonly columns?: readonly { readonly name: string; readonly evaluate: Evaluate<Row> }[];
  /** Set if the query has a single result, which is there after the last row. */
  readonly aggregate?: { add(row: Row): void };
  readonly limit: number;
}

export function compileQuery<Row>(query: Query, columns: Columns<Row>): Plan<Row> {
  const aggregated = hasAggregate(query.columns);
  const compiler = new Compiler(columns, aggregated);
  const selected = query.columns?.map(({ expression, alias }, index) => ({ name: outputName(expression, alias, index), evaluate: compiler.compile(expression).evaluate }));
  const condition = query.where && new Compiler(columns, false).compile(query.where).evaluate;
  const { accumulators } = compiler;
  return {
    ...(condition ? { where: (row) => truth(condition(row)) === true } : {}), ...(selected ? { columns: selected } : {}),
    ...(aggregated ? { aggregate: { add(row) { for (const accumulator of accumulators) accumulator.add(row); } } } : {}),
    limit: query.limit ?? Infinity,
  };
}
