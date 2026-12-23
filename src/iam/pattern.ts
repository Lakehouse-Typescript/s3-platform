import { S3Error } from '../protocol/errors.js';

/** Wildcard patterns of IAM policies: * for any run of characters, ? for one, and ${variables}. */

const any = Symbol('*');
const one = Symbol('?');
interface Variable { readonly name: string; readonly fallback?: string }
type Token = string | typeof any | typeof one | Variable;

export type VariableResolver = (name: string) => string | undefined;

/**
 * How much more work one request may cause here. Whoever writes a policy and a request that go badly together
 * could otherwise keep the server busy for seconds.
 */
export class MatchingBudget {
  private left = 2_000_000;

  /** For a request about many objects. */
  extend(steps: number): void { this.left += steps; }

  spend(steps: number): void {
    this.left -= steps;
    if (this.left < 0) throw new S3Error('AccessDenied', 'The policies are too complex for this request');
  }
}

export interface Pattern {
  readonly source: string;
  readonly tokens: readonly Token[];
  readonly hasVariables: boolean;
}

const variable = /^\$\{([^{}]*)\}/u;

/** Text from a variable is always literal, so a tag value of "*" does not become a wildcard. */
export function compilePattern(source: string, options: { readonly variables?: boolean; readonly wildcards?: boolean } = {}): Pattern {
  const { variables = false, wildcards = true } = options;
  const tokens: Token[] = [];
  let hasVariables = false;
  for (let index = 0; index < source.length;) {
    const match = variables && source[index] === '$' ? variable.exec(source.slice(index)) : null;
    if (match) {
      index += match[0].length;
      const text = match[1]!;
      if (text === '*' || text === '?' || text === '$') { tokens.push(text); continue; }
      const comma = text.indexOf(',');
      const fallback = comma < 0 ? undefined : /^'([^']*)'$/u.exec(text.slice(comma + 1).trim())?.[1];
      hasVariables = true;
      tokens.push({ name: (fallback === undefined ? text : text.slice(0, comma)).trim(), ...(fallback === undefined ? {} : { fallback }) });
      continue;
    }
    const character = source[index++]!;
    if (wildcards && character === '*') { if (tokens.at(-1) !== any) tokens.push(any); }
    else tokens.push(wildcards && character === '?' ? one : character);
  }
  return { source, tokens, hasVariables };
}

/** Fills in the variables. A pattern that has no value for one of them, or more text than fits, matches nothing. */
function resolved(pattern: Pattern, resolve: VariableResolver | undefined, longest: number, budget: MatchingBudget): readonly Token[] | undefined {
  if (!pattern.hasVariables) return pattern.tokens;
  const result: Token[] = [];
  let length = 0;
  for (const token of pattern.tokens) {
    if (typeof token !== 'object') {
      result.push(token);
      if (token !== any) length += 1;
    } else {
      const value = resolve?.(token.name) ?? token.fallback;
      if (value === undefined || length + value.length > longest) return;
      for (let index = 0; index < value.length; index++) result.push(value[index]!);
      length += value.length;
    }
    if (length > longest) return;
  }
  budget.spend(result.length);
  return result;
}

/** Matches in linear time for ordinary patterns and never backtracks further than the latest wildcard. */
export function matchesPattern(pattern: Pattern, value: string, resolve?: VariableResolver, budget = new MatchingBudget()): boolean {
  const tokens = resolved(pattern, resolve, value.length, budget);
  if (!tokens) return false;
  let token = 0;
  let index = 0;
  let star = -1;
  let restart = 0;
  let steps = 1;
  while (index < value.length) {
    if (++steps === 1024) { budget.spend(steps); steps = 0; }
    const current = tokens[token];
    if (current === any) { star = token++; restart = index; }
    else if (current === one || current === value[index]) { token++; index++; }
    else if (star >= 0) { token = star + 1; index = ++restart; }
    else break;
  }
  budget.spend(steps);
  if (index < value.length) return false;
  while (tokens[token] === any) token++;
  return token === tokens.length;
}

/** The six parts of an ARN, or undefined if it has fewer. Colons in variables, such as ${aws:username}, separate nothing. */
function arnParts(source: string, variables: boolean): string[] | undefined {
  const parts: string[] = [];
  const separator = variables ? /:|\$\{[^{}]*\}/gu : /:/gu;
  let start = 0;
  for (const { 0: text, index } of source.matchAll(separator)) {
    if (text !== ':') continue;
    parts.push(source.slice(start, index));
    start = index + 1;
    if (parts.length === 5) return [...parts, source.slice(start)];
  }
  return;
}

/** Prepares a pattern for ARNs. A wildcard in one of the six parts does not reach into the next one. */
export function compileArn(source: string, variables: boolean): readonly Pattern[] {
  return (arnParts(source, variables) ?? [source]).map((part) => compilePattern(part, { variables }));
}

export function matchesArn(patterns: readonly Pattern[], value: string, resolve: VariableResolver | undefined, budget: MatchingBudget): boolean {
  // A pattern with fewer parts, such as "*", stands for the whole ARN.
  const parts = patterns.length === 1 ? [value] : arnParts(value, false);
  return parts !== undefined && patterns.every((pattern, index) => matchesPattern(pattern, parts[index]!, resolve, budget));
}

/** The pattern as plain text, or undefined when a variable has no value or the text gets too long. Wildcards stay as they are written. */
export function expandPattern(pattern: Pattern, resolve: VariableResolver, longest: number, budget: MatchingBudget): string | undefined {
  if (!pattern.hasVariables && !pattern.source.includes('${')) return pattern.source;
  return resolved(pattern, resolve, longest, budget)?.map((token) => token === any ? '*' : token === one ? '?' : token as string).join('');
}

/** Whether some string could match both patterns, used to find actions that no resource in a statement supports. */
export function overlaps(left: string, right: string): boolean {
  const seen = new Set<number>();
  const visit = (a: number, b: number): boolean => {
    const id = a * (right.length + 1) + b;
    if (seen.has(id)) return false;
    seen.add(id);
    if (a === left.length && b === right.length) return true;
    if (left[a] === '*') return visit(a + 1, b) || b < right.length && visit(a, b + 1);
    if (right[b] === '*') return visit(a, b + 1) || a < left.length && visit(a + 1, b);
    return a < left.length && b < right.length && (left[a] === right[b] || left[a] === '?' || right[b] === '?') && visit(a + 1, b + 1);
  };
  return visit(0, 0);
}
