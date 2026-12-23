import { parseNumber, type Decimal } from './decimal.js';
import { dateParts, Timestamp, type DatePart, type ExtractPart } from './timestamp.js';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';

// The SQL of S3 Select: one SELECT over one table, with conditions, functions and aggregates, but no joins, groups or orders.

export type CastType = 'integer' | 'float' | 'decimal' | 'string' | 'boolean' | 'timestamp';
export type AggregateName = 'avg' | 'count' | 'max' | 'min' | 'sum';
export type FunctionName = 'char_length' | 'coalesce' | 'lower' | 'nullif' | 'substring' | 'to_string' | 'to_timestamp' | 'upper' | 'utcnow';
export type ComparisonOperator = '=' | '<>' | '<' | '<=' | '>' | '>=';
export type ArithmeticOperator = '+' | '-' | '*' | '/' | '%';

/** The name of a column or attribute. In double quotation marks, capital letters matter. */
export interface Name { readonly name: string; readonly exact: boolean }
export type PathStep = Name | { readonly index: number };

export type Expression =
  | { readonly kind: 'literal'; readonly value: string | bigint | Decimal | boolean | Timestamp | null }
  | { readonly kind: 'missing' }
  | { readonly kind: 'list'; readonly items: readonly Expression[] }
  | { readonly kind: 'path'; readonly root: Name; readonly steps: readonly PathStep[] }
  | { readonly kind: 'and' | 'or'; readonly operands: readonly Expression[] }
  | { readonly kind: 'not' | 'negate'; readonly operand: Expression }
  | { readonly kind: 'arithmetic'; readonly operator: ArithmeticOperator; readonly left: Expression; readonly right: Expression }
  | { readonly kind: 'concatenate'; readonly left: Expression; readonly right: Expression }
  | { readonly kind: 'compare'; readonly operator: ComparisonOperator; readonly left: Expression; readonly right: Expression }
  | { readonly kind: 'is'; readonly what: 'null' | 'missing'; readonly operand: Expression }
  | { readonly kind: 'in'; readonly operand: Expression; readonly options: readonly Expression[] | Expression }
  | { readonly kind: 'like'; readonly operand: Expression; readonly pattern: Expression; readonly escape?: Expression }
  | { readonly kind: 'case'; readonly operand?: Expression; readonly branches: readonly (readonly [when: Expression, then: Expression])[]; readonly otherwise?: Expression }
  | { readonly kind: 'cast'; readonly operand: Expression; readonly type: CastType }
  | { readonly kind: 'call'; readonly name: FunctionName; readonly arguments: readonly Expression[] }
  | { readonly kind: 'trim'; readonly side: 'leading' | 'trailing' | 'both'; readonly characters?: Expression; readonly operand: Expression }
  | { readonly kind: 'date'; readonly name: 'date_add' | 'date_diff'; readonly part: DatePart; readonly arguments: readonly [Expression, Expression] }
  | { readonly kind: 'extract'; readonly part: ExtractPart; readonly operand: Expression }
  | { readonly kind: 'aggregate'; readonly name: AggregateName; readonly operand?: Expression };

export type SourceStep = PathStep | '[*]' | '.*';

export interface Query {
  /** Undefined for every column. */
  readonly columns?: readonly { readonly expression: Expression; readonly alias?: string }[];
  /** What follows S3Object[*]. */
  readonly source: readonly SourceStep[];
  readonly alias?: Name;
  readonly where?: Expression;
  readonly limit?: number;
}

/** Words that name a column only in double quotation marks. */
const reserved = new Set(('absolute action add all allocate alter and any are as asc assertion at authorization avg bag begin between bit bit_length blob bool ' +
  'boolean both by cascade cascaded case cast catalog char char_length character character_length check clob close coalesce collate collation column commit connect ' +
  'connection constraint constraints continue convert corresponding count create cross current current_date current_time current_timestamp current_user cursor date day ' +
  'deallocate dec decimal declare default deferrable deferred delete desc describe descriptor diagnostics disconnect distinct domain double drop else end end-exec escape ' +
  'except exception exec execute exists external extract false fetch first float for foreign found from full get global go goto grant group having hour identity immediate ' +
  'in indicator initially inner input insensitive insert int integer intersect interval into is isolation join key language last leading left level like limit list local ' +
  'lower match max min minute missing module month names national natural nchar next no not null nullif numeric octet_length of on only open option or order outer output ' +
  'overlaps pad partial pivot position precision prepare preserve primary prior privileges procedure public read real references relative restrict revoke right rollback ' +
  'rows schema scroll second section select session session_user set sexp size smallint some space sql sqlcode sqlerror sqlstate string struct substring sum symbol ' +
  'system_user table temporary then time timestamp timezone_hour timezone_minute to trailing transaction translate translation trim true tuple union unique unknown ' +
  'unpivot update upper usage user using value values varchar varying view when whenever where with work write year zone').split(' '));

const castTypes: Readonly<Record<string, CastType>> = {
  int: 'integer', integer: 'integer', smallint: 'integer', bigint: 'integer', float: 'float', real: 'float', double: 'float', decimal: 'decimal', dec: 'decimal', numeric: 'decimal',
  string: 'string', char: 'string', character: 'string', varchar: 'string', bool: 'boolean', boolean: 'boolean', timestamp: 'timestamp',
};
const aggregates: ReadonlySet<string> = new Set<AggregateName>(['avg', 'count', 'max', 'min', 'sum']);
/** Functions with ordinary arguments, and how many of them there are at least and at most. */
const functions: Readonly<Record<string, readonly [FunctionName, number, number]>> = {
  char_length: ['char_length', 1, 1], character_length: ['char_length', 1, 1], coalesce: ['coalesce', 1, 1000], lower: ['lower', 1, 1], nullif: ['nullif', 2, 2],
  to_string: ['to_string', 2, 2], to_timestamp: ['to_timestamp', 1, 1], upper: ['upper', 1, 1], utcnow: ['utcnow', 0, 0],
};

interface Token {
  readonly type: 'word' | 'quoted' | 'string' | 'number' | 'timestamp' | 'operator' | 'end';
  /** In small letters for words. */
  readonly text: string;
  readonly source: string;
  readonly position: number;
}

const maximumExpressionLength = 256 * 1024;
/** Deeper nesting could exhaust the stack. */
const maximumDepth = 200;

const fail = (code: S3ErrorCode, message: string): never => { throw new S3Error(code, message); };

const tokenPattern = /\s+|--[^\n]*|([A-Za-z_$][\w$]*)|"((?:[^"]|"")*)"|'((?:[^']|'')*)'|(\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)|`([^`]*)`|(<=|>=|<>|!=|\|\||[-+*/%=<>()[\],.;])/uy;

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  tokenPattern.lastIndex = 0;
  while (tokenPattern.lastIndex < source.length) {
    const position = tokenPattern.lastIndex;
    const match = tokenPattern.exec(source);
    if (!match) return fail('LexerInvalidChar', `The SQL expression has something at position ${position + 1} that cannot be read.`);
    const [text, word, quoted, string, number, timestamp, operator] = match;
    const add = (type: Token['type'], value: string) => { tokens.push({ type, text: value, source: text, position }); };
    if (word !== undefined) add('word', word.toLowerCase());
    else if (quoted !== undefined) add('quoted', quoted.replaceAll('""', '"'));
    else if (string !== undefined) add('string', string.replaceAll("''", "'"));
    else if (number !== undefined) add('number', number);
    else if (timestamp !== undefined) add('timestamp', timestamp);
    else if (operator !== undefined) add('operator', operator === '!=' ? '<>' : operator);
  }
  tokens.push({ type: 'end', text: '', source: 'the end', position: source.length });
  return tokens;
}

class Parser {
  private position = 0;
  private depth = 0;
  private inAggregate = false;
  private aggregatesAllowed = false;

  constructor(private readonly tokens: readonly Token[]) {}

  private get token(): Token { return this.tokens[this.position]!; }

  private unexpected(expected: string): never {
    const { type, text, source, position } = this.token;
    if (type === 'word' && reserved.has(text)) return fail('ParseUnexpectedKeyword', `The SQL expression has the reserved word ${source} at position ${position + 1}, where ${expected} is expected.`);
    return fail('ParseUnexpectedToken', `The SQL expression has ${source.slice(0, 100)} at position ${position + 1}, where ${expected} is expected.`);
  }

  private accept(...texts: readonly string[]): boolean {
    const matches = texts.every((text, index) => {
      const token = this.tokens[this.position + index];
      return token !== undefined && (token.type === 'word' || token.type === 'operator') && token.text === text;
    });
    if (matches) this.position += texts.length;
    return matches;
  }

  private expect(text: string): void { if (!this.accept(text)) this.unexpected(/^[a-z]/u.test(text) ? text.toUpperCase() : text); }

  private peeks(text: string, ahead = 0): boolean {
    const token = this.tokens[this.position + ahead];
    return token !== undefined && (token.type === 'word' || token.type === 'operator') && token.text === text;
  }

  private name(): Name {
    const { type, text, source } = this.token;
    if (type === 'quoted' ? text === '' : type !== 'word' || reserved.has(text)) return this.unexpected('a name');
    this.position += 1;
    return { name: type === 'word' ? source : text, exact: type === 'quoted' };
  }

  private integer(what: string): number {
    const { type, text } = this.token;
    if (type !== 'number' || !/^\d{1,15}$/u.test(text)) return this.unexpected(what);
    this.position += 1;
    return Number(text);
  }

  query(): Query {
    if (!this.accept('select')) return fail('UnsupportedSqlOperation', 'Only SELECT is supported.');
    if (this.peeks('from')) return fail('ParseEmptySelect', 'The SELECT list is empty.');
    this.aggregatesAllowed = true;
    const columns = this.accept('*') ? undefined : this.columns();
    if (!columns && this.peeks(',')) return fail('ParseAsteriskIsNotAloneInSelectList', 'Nothing else can be selected besides *.');
    this.aggregatesAllowed = false;
    if (!this.accept('from')) return this.token.type === 'end' ? fail('ParseSelectMissingFrom', 'The SQL expression has no FROM.') : this.unexpected('FROM');
    const source = this.source();
    const alias = this.accept('as') || this.token.type === 'quoted' || this.token.type === 'word' && !reserved.has(this.token.text) ? this.name() : undefined;
    const where = this.accept('where') ? this.expression() : undefined;
    for (const [word, text] of [['group', 'GROUP BY'], ['order', 'ORDER BY'], ['having', 'HAVING'], ['join', 'JOIN'], ['union', 'UNION']] as const) {
      if (this.peeks(word)) return fail('UnsupportedSqlStructure', `${text} is not supported.`);
    }
    if (this.peeks(',')) return fail('MultipleDataSourcesUnsupported', 'Only one table can be read.');
    const limit = this.accept('limit') ? this.integer('a number of records') : undefined;
    this.accept(';');
    if (this.token.type !== 'end') this.unexpected('the end');
    return { ...(columns ? { columns } : {}), source, ...(alias ? { alias } : {}), ...(where ? { where } : {}), ...(limit === undefined ? {} : { limit }) };
  }

  private columns(): NonNullable<Query['columns']> {
    const columns: { expression: Expression; alias?: string }[] = [];
    do {
      const expression = this.expression();
      const named = this.accept('as') || this.token.type === 'quoted' || this.token.type === 'word' && !reserved.has(this.token.text);
      columns.push({ expression, ...(named ? { alias: this.name().name } : {}) });
    } while (this.accept(','));
    return columns;
  }

  private source(): SourceStep[] {
    const { type, text } = this.token;
    if (type !== 'word' && type !== 'quoted' || text.toLowerCase() !== 's3object') return fail('InvalidDataSource', 'The table has to be S3Object.');
    this.position += 1;
    if (!this.accept('[', '*', ']')) {
      if (this.peeks('.') || this.peeks('[')) return fail('InvalidKeyPath', 'A path has to begin with S3Object[*].');
      return [];
    }
    const steps: SourceStep[] = [];
    for (;;) {
      if (this.accept('[', '*', ']')) steps.push('[*]');
      else if (this.accept('.', '*')) steps.push('.*');
      else {
        const step = this.step();
        if (!step) return steps;
        steps.push(step);
      }
      if (steps.length > maximumDepth) return fail('InvalidKeyPath', 'The path is too long.');
    }
  }

  /** A part of a path: .name, ['name'] or [0]. */
  private step(): PathStep | undefined {
    if (this.accept('.')) {
      if (this.peeks('*')) return fail('ParseInvalidContextForWildcardInSelectList', 'An asterisk can only be in the path after FROM, or be the whole SELECT list.');
      return this.name();
    }
    if (!this.accept('[')) return;
    let step: PathStep;
    if (this.token.type === 'string') { step = { name: this.token.text, exact: true }; this.position += 1; }
    else step = { index: this.integer('an index or a name') };
    this.expect(']');
    return step;
  }

  /** Runs a parser one level deeper. */
  private nested<T>(parse: () => T): T {
    if (++this.depth > maximumDepth) return fail('UnsupportedSyntax', 'The SQL expression is nested too deeply.');
    const result = parse();
    this.depth -= 1;
    return result;
  }

  private expression(): Expression { return this.nested(() => this.chain('or', () => this.chain('and', () => this.negation()))); }

  private chain(kind: 'and' | 'or', next: () => Expression): Expression {
    const operands = [next()];
    while (this.accept(kind)) operands.push(next());
    return operands.length === 1 ? operands[0]! : { kind, operands };
  }

  private negation(): Expression {
    return this.accept('not') ? this.nested(() => ({ kind: 'not', operand: this.negation() })) : this.comparison();
  }

  /** Repeats an operator that groups to the left. A long row of them is as deep as one in parentheses. */
  private leftToRight(operand: () => Expression, step: (left: Expression) => Expression | undefined): Expression {
    let left = operand();
    for (let length = 0; ; length += 1) {
      const next = step(left);
      if (!next) return left;
      if (length > maximumDepth) return fail('UnsupportedSyntax', 'The SQL expression has too many operators in a row.');
      left = next;
    }
  }

  private comparison(): Expression {
    return this.leftToRight(() => this.concatenation(), (left) => {
      for (const operator of ['=', '<>', '<=', '>=', '<', '>'] as const) {
        if (this.accept(operator)) return { kind: 'compare', operator, left, right: this.concatenation() };
      }
      if (this.accept('is')) {
        const negated = this.accept('not');
        const what = this.accept('null') ? 'null' : this.accept('missing') ? 'missing' : this.unexpected('NULL or MISSING');
        const result: Expression = { kind: 'is', what, operand: left };
        return negated ? { kind: 'not', operand: result } : result;
      }
      const negated = this.accept('not');
      const result = this.membership(left);
      if (!result) return negated ? this.unexpected('IN, LIKE or BETWEEN') : undefined;
      return negated ? { kind: 'not', operand: result } : result;
    });
  }

  private membership(operand: Expression): Expression | undefined {
    if (this.accept('in')) {
      if (!this.accept('(')) return { kind: 'in', operand, options: this.concatenation() };
      const options = this.list();
      if (!options.length) return this.unexpected('a value');
      return { kind: 'in', operand, options };
    }
    if (this.accept('like')) {
      const pattern = this.concatenation();
      return { kind: 'like', operand, pattern, ...(this.accept('escape') ? { escape: this.concatenation() } : {}) };
    }
    if (!this.accept('between')) return;
    const low = this.concatenation();
    this.expect('and');
    return { kind: 'and', operands: [{ kind: 'compare', operator: '>=', left: operand, right: low }, { kind: 'compare', operator: '<=', left: operand, right: this.concatenation() }] };
  }

  private concatenation(): Expression {
    return this.leftToRight(() => this.sum(), (left) => this.accept('||') ? { kind: 'concatenate', left, right: this.sum() } : undefined);
  }

  private operators(operators: readonly ArithmeticOperator[], operand: () => Expression): Expression {
    return this.leftToRight(operand, (left) => {
      const operator = operators.find((text) => this.accept(text));
      return operator && { kind: 'arithmetic', operator, left, right: operand() };
    });
  }

  private sum(): Expression { return this.operators(['+', '-'], () => this.operators(['*', '/', '%'], () => this.unary())); }

  private unary(): Expression {
    if (this.accept('+')) return this.nested(() => this.unary());
    if (!this.accept('-')) return this.primary();
    return this.nested(() => {
      // Together with its sign, the smallest integer fits.
      if (this.token.type === 'number') {
        const value = parseNumber('-' + this.token.text);
        if (value !== undefined) { this.position += 1; return { kind: 'literal', value }; }
      }
      return { kind: 'negate', operand: this.unary() };
    });
  }

  /** What is left of a list after its opening bracket. */
  private list(end = ')'): Expression[] {
    const items: Expression[] = [];
    if (this.accept(end)) return items;
    do items.push(this.expression()); while (this.accept(','));
    this.expect(end);
    return items;
  }

  private primary(): Expression {
    const token = this.token;
    switch (token.type) {
      case 'string': this.position += 1; return { kind: 'literal', value: token.text };
      case 'number': {
        const value = parseNumber(token.text);
        if (value === undefined) return fail('LexerInvalidLiteral', `The number ${token.text.slice(0, 100)} is too long.`);
        this.position += 1;
        return { kind: 'literal', value };
      }
      case 'timestamp': {
        const value = Timestamp.parse(token.text);
        if (!value) return fail('LexerInvalidIONLiteral', `\`${token.text.slice(0, 100)}\` is no timestamp.`);
        this.position += 1;
        return { kind: 'literal', value };
      }
      case 'operator':
        if (this.accept('[')) return { kind: 'list', items: this.list(']') };
        if (!this.accept('(')) return this.unexpected('an expression');
        { const inner = this.expression(); this.expect(')'); return inner; }
      case 'end': return this.unexpected('an expression');
      default: return this.word(token);
    }
  }

  private word({ type, text }: Token): Expression {
    if (type === 'word') {
      if (this.accept('true')) return { kind: 'literal', value: true };
      if (this.accept('false')) return { kind: 'literal', value: false };
      if (this.accept('null')) return { kind: 'literal', value: null };
      if (this.accept('missing')) return { kind: 'missing' };
      if (this.accept('case')) return this.nested(() => this.conditional());
      if (this.peeks('(', 1)) { this.position += 2; return this.nested(() => this.call(text)); }
    }
    const root = this.name();
    const steps: PathStep[] = [];
    for (let step = this.step(); step; step = this.step()) {
      steps.push(step);
      if (steps.length > maximumDepth) return fail('InvalidKeyPath', 'The path is too long.');
    }
    return { kind: 'path', root, steps };
  }

  private conditional(): Expression {
    const operand = this.peeks('when') ? undefined : this.expression();
    const branches: [Expression, Expression][] = [];
    while (this.accept('when')) {
      const when = this.expression();
      this.expect('then');
      branches.push([when, this.expression()]);
    }
    if (!branches.length) return fail('ParseExpectedWhenClause', 'CASE needs a WHEN.');
    const otherwise = this.accept('else') ? this.expression() : undefined;
    this.expect('end');
    return { kind: 'case', ...(operand ? { operand } : {}), branches, ...(otherwise ? { otherwise } : {}) };
  }

  private type(): CastType {
    const { type, text } = this.token;
    const found = type === 'word' && Object.hasOwn(castTypes, text) ? castTypes[text]! : undefined;
    if (!found) return fail('ParseExpectedTypeName', `${this.token.source.slice(0, 100)} is no type that CAST knows.`);
    this.position += 1;
    if (text === 'double') this.accept('precision');
    if (text === 'character') this.accept('varying');
    // The precision and scale of a number make no difference, as in S3.
    if (this.accept('(')) { do this.integer('a number'); while (this.accept(',')); this.expect(')'); }
    return found;
  }

  private datePart<T extends string>(parts: readonly T[]): T {
    const part = this.token.type === 'word' ? parts.find((name) => name === this.token.text) : undefined;
    if (!part) return fail('ParseExpectedDatePart', `${this.token.source.slice(0, 100)} is no part of a date.`);
    this.position += 1;
    return part;
  }

  private aggregate(name: AggregateName): Expression {
    if (!this.aggregatesAllowed || this.inAggregate) return fail('UnsupportedSqlStructure', 'Aggregate functions can only be in the SELECT list, and not within each other.');
    if (this.accept('*')) {
      if (name !== 'count') return fail('ParseUnsupportedCallWithStar', 'Only COUNT can have an asterisk.');
      this.expect(')');
      return { kind: 'aggregate', name };
    }
    this.inAggregate = true;
    const operands = this.list();
    this.inAggregate = false;
    if (operands.length !== 1) return fail('ParseNonUnaryAgregateFunctionCall', `${name.toUpperCase()} takes one argument.`);
    return { kind: 'aggregate', name, operand: operands[0]! };
  }

  /** What follows the name of a function and its opening parenthesis. */
  private call(name: string): Expression {
    if (aggregates.has(name)) return this.aggregate(name as AggregateName);
    if (name === 'cast') {
      const operand = this.expression();
      this.expect('as');
      const type = this.type();
      this.expect(')');
      return { kind: 'cast', operand, type };
    }
    if (name === 'extract') {
      const part = this.datePart<ExtractPart>([...dateParts, 'timezone_hour', 'timezone_minute']);
      this.expect('from');
      const operand = this.expression();
      this.expect(')');
      return { kind: 'extract', part, operand };
    }
    if (name === 'date_add' || name === 'date_diff') {
      const part = this.datePart(dateParts);
      this.expect(',');
      const [first, second, ...others] = this.list();
      if (!first || !second || others.length) return fail('EvaluatorInvalidArguments', `${name.toUpperCase()} takes three arguments.`);
      return { kind: 'date', name, part, arguments: [first, second] };
    }
    if (name === 'trim') return this.trim();
    if (name === 'substring') return this.substring();
    if (Object.hasOwn(functions, name)) {
      const [canonical, minimum, maximum] = functions[name]!;
      const list = this.list();
      if (list.length < minimum || list.length > maximum) return fail('EvaluatorInvalidArguments', `${name.toUpperCase()} takes ${minimum === maximum ? minimum : `at least ${minimum}`} arguments, not ${list.length}.`);
      return { kind: 'call', name: canonical, arguments: list };
    }
    // Not in S3, but in other servers: INT(x) is short for CAST(x AS INT).
    if (Object.hasOwn(castTypes, name)) {
      const operand = this.expression();
      this.expect(')');
      return { kind: 'cast', operand, type: castTypes[name]! };
    }
    return fail('UnsupportedFunction', `There is no function ${name.slice(0, 100)}.`);
  }

  private trim(): Expression {
    const side = this.accept('leading') ? 'leading' : this.accept('trailing') ? 'trailing' : this.accept('both') ? 'both' : undefined;
    let first = this.peeks('from') ? undefined : this.expression();
    let characters: Expression | undefined;
    if (this.accept('from')) { characters = first; first = this.expression(); }
    else if (side) return this.unexpected('FROM');
    this.expect(')');
    return { kind: 'trim', side: side ?? 'both', operand: first!, ...(characters ? { characters } : {}) };
  }

  private substring(): Expression {
    const list = [this.expression()];
    if (this.accept('from')) {
      list.push(this.expression());
      if (this.accept('for')) list.push(this.expression());
    } else while (this.accept(',')) list.push(this.expression());
    this.expect(')');
    if (list.length < 2 || list.length > 3) return fail('EvaluatorInvalidArguments', 'SUBSTRING takes two or three arguments.');
    return { kind: 'call', name: 'substring', arguments: list };
  }
}

/** Reads a query. Everything wrong with it that does not depend on the data comes out here. */
export function parseQuery(source: string): Query {
  if (Buffer.byteLength(source) > maximumExpressionLength) return fail('ExpressionTooLong', 'The SQL expression is longer than 256 KB.');
  return new Parser(tokenize(source)).query();
}
