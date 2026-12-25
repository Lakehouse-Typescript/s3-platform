import { BlockList, isIP } from 'node:net';
import { S3Error, type S3ErrorCode } from '../protocol/errors.js';
import { s3Actions } from './actions.js';
import { compileArn, compilePattern, expandPattern, MatchingBudget, matchesArn, matchesPattern, overlaps, type Pattern, type VariableResolver } from './pattern.js';
import type { Principal } from './principal.js';

/** Where a policy is attached, which decides what it must and must not contain. */
export type PolicyKind = 'identity' | 'bucket' | 'trust';

/** The facts about a request that policies look at. */
export interface PolicyRequest {
  readonly principal: Principal;
  readonly action: string;
  readonly resource: string;
  /** Values of a condition key, or undefined when the request does not have that key. Names come from conditionKey(). */
  readonly condition: (key: string) => readonly string[] | undefined;
  /** Shared by all decisions about the same request. */
  readonly budget?: MatchingBudget;
}

type PrincipalMatcher =
  | { readonly type: 'everyone' }
  | { readonly type: 'account' | 'arn' | 'canonical' | 'service' | 'federated'; readonly value: string };

interface Condition {
  readonly key: string;
  readonly quantifier: 'all' | 'any' | undefined;
  readonly ifExists: boolean;
  readonly negated: boolean;
  /** Set for the Null operator: whether the key must be missing. */
  readonly missing?: boolean;
  readonly values: readonly Pattern[];
  readonly operator: string;
  matches(value: string, resolve: VariableResolver, budget: MatchingBudget): boolean;
}

interface Statement {
  readonly sid?: string;
  readonly effect: 'Allow' | 'Deny';
  readonly principals?: { readonly except: boolean; readonly matchers: readonly PrincipalMatcher[] };
  readonly actions: { readonly except: boolean; readonly patterns: readonly Pattern[] };
  readonly resources: { readonly except: boolean; readonly patterns: readonly Pattern[] } | undefined;
  readonly conditions: readonly Condition[];
}

/** A policy that has been checked and prepared for evaluation. */
export interface Policy {
  readonly document: unknown;
  readonly statements: readonly Statement[];
}

/**
 * "limited" is an allowance for the role or user behind a session, whose session policies and permissions boundary still apply. "delegate" is one for
 * a whole account, whose own policies then decide about its users.
 */
export type PolicyDecision = 'allow' | 'limited' | 'delegate' | 'deny' | 'none';
/** The allowances from the weakest to the strongest. */
const allowances: readonly PolicyDecision[] = ['none', 'delegate', 'limited', 'allow'];

const conditionKeys = new Set([
  'aws:currenttime', 'aws:epochtime', 'aws:multifactorauthpresent', 'aws:principalaccount', 'aws:principalarn', 'aws:principaltype',
  'aws:principalisawsservice', 'aws:principalorgid', 'aws:principalorgpaths', 'aws:referer', 'aws:requestedregion', 'aws:resourceaccount',
  'aws:securetransport', 'aws:sourceaccount', 'aws:sourcearn', 'aws:sourceidentity', 'aws:sourceip', 'aws:sourceorgid', 'aws:sourcevpc', 'aws:sourcevpce',
  'aws:tokenissuetime', 'aws:useragent', 'aws:userid', 'aws:username', 'aws:vpcsourceip', 'aws:viaawsservice', 'aws:tagkeys',
  's3:authtype', 's3:delimiter', 's3:if-match', 's3:if-none-match', 's3:locationconstraint', 's3:max-keys',
  's3:object-lock-legal-hold', 's3:object-lock-mode', 's3:object-lock-remaining-retention-days', 's3:object-lock-retain-until-date',
  's3:objectcreationoperation', 's3:prefix', 's3:requestobjecttagkeys', 's3:resourceaccount', 's3:signatureage', 's3:signatureversion',
  's3:tlsversion', 's3:versionid', 's3:x-amz-acl', 's3:x-amz-content-sha256', 's3:x-amz-copy-source', 's3:x-amz-grant-full-control',
  's3:x-amz-grant-read', 's3:x-amz-grant-read-acp', 's3:x-amz-grant-write', 's3:x-amz-grant-write-acp', 's3:x-amz-metadata-directive',
  's3:x-amz-object-ownership', 's3:x-amz-server-side-encryption', 's3:x-amz-server-side-encryption-aws-kms-key-id',
  's3:x-amz-server-side-encryption-customer-algorithm', 's3:x-amz-storage-class', 's3:x-amz-website-redirect-location',
]);
const taggedKeys = ['aws:principaltag/', 'aws:requesttag/', 'aws:resourcetag/', 's3:buckettag/', 's3:existingobjecttag/', 's3:requestobjecttag/'];

const numeric = (test: (left: number, right: number) => boolean) => (left: string, right: string) => {
  const [a, b] = [Number(left), Number(right)];
  return left !== '' && right !== '' && !Number.isNaN(a) && !Number.isNaN(b) && test(a, b);
};
const time = (value: string) => /^\d+(?:\.\d+)?$/u.test(value) ? Number(value) * 1000 : Date.parse(value);
const dated = (test: (left: number, right: number) => boolean) => (left: string, right: string) => {
  const [a, b] = [time(left), time(right)];
  return !Number.isNaN(a) && !Number.isNaN(b) && test(a, b);
};

/** Comparisons on plain text. The first value comes from the request, the second from the policy. */
const comparisons: Readonly<Record<string, (value: string, expected: string) => boolean>> = {
  stringequals: (a, b) => a === b,
  stringequalsignorecase: (a, b) => a.toLowerCase() === b.toLowerCase(),
  numericequals: numeric((a, b) => a === b),
  numericlessthan: numeric((a, b) => a < b),
  numericlessthanequals: numeric((a, b) => a <= b),
  numericgreaterthan: numeric((a, b) => a > b),
  numericgreaterthanequals: numeric((a, b) => a >= b),
  dateequals: dated((a, b) => a === b),
  datelessthan: dated((a, b) => a < b),
  datelessthanequals: dated((a, b) => a <= b),
  dategreaterthan: dated((a, b) => a > b),
  dategreaterthanequals: dated((a, b) => a >= b),
  bool: (a, b) => a.toLowerCase() === b.toLowerCase(),
  binaryequals: (a, b) => a === b,
};
const negatedOperators: Readonly<Record<string, string>> = {
  stringnotequals: 'stringequals', stringnotequalsignorecase: 'stringequalsignorecase', stringnotlike: 'stringlike',
  numericnotequals: 'numericequals', datenotequals: 'dateequals', notipaddress: 'ipaddress', arnnotequals: 'arnlike', arnnotlike: 'arnlike',
};

/**
 * Writes a condition key as requests are asked for it. Capital letters make no difference to these names. They stay
 * behind a slash, for the case that two tags of a resource differ in nothing else.
 */
export function conditionKey(name: string): string {
  const slash = name.indexOf('/');
  return slash < 0 ? name.toLowerCase() : name.slice(0, slash).toLowerCase() + name.slice(slash);
}

/** Writes an IPv4 address that arrived over IPv6 in its usual form. */
export function normalizeAddress(address: string): string {
  return address.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/iu, '');
}

function addressMatcher(expected: string): ((value: string) => boolean) | undefined {
  const [address = '', bits, ...rest] = expected.split('/');
  const family = isIP(address);
  if (!family || rest.length || bits !== undefined && (!/^\d{1,3}$/u.test(bits) || Number(bits) > (family === 4 ? 32 : 128))) return;
  const list = new BlockList();
  const type = family === 4 ? 'ipv4' : 'ipv6';
  list.addSubnet(address, bits === undefined ? family === 4 ? 32 : 128 : Number(bits), type);
  return (value) => {
    const normalized = normalizeAddress(value);
    return isIP(normalized) === family && list.check(normalized, type);
  };
}

function strings(value: unknown): string[] | undefined {
  const values = Array.isArray(value) ? value as unknown[] : [value];
  return values.every((item) => typeof item === 'string') ? values as string[] : undefined;
}

interface ParseOptions {
  readonly kind: PolicyKind;
  /** The bucket a bucket policy is attached to. */
  readonly bucket?: string;
  readonly code?: S3ErrorCode;
  /** Set for a policy that was accepted before. It stays usable when the checks for new ones get stricter. */
  readonly stored?: boolean;
}

class PolicyParser {
  private variables = false;

  constructor(private readonly options: ParseOptions) {}

  private fail(message: string): never { throw new S3Error(this.options.code ?? 'MalformedPolicy', message); }

  private record(value: unknown, fields: readonly string[], message: string): Record<string, unknown> {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) this.fail(message);
    for (const name of Object.keys(value)) if (!fields.includes(name)) this.fail(`Unknown field ${name}`);
    return value as Record<string, unknown>;
  }

  parse(source: string | object): Policy {
    let document: unknown = source;
    if (typeof source === 'string') {
      try { document = JSON.parse(source); }
      catch { this.fail("Policies must be valid JSON and the first byte must be '{'"); }
    }
    const root = this.record(document, ['Version', 'Id', 'Statement'], "Policies must be valid JSON and the first byte must be '{'");
    if (root.Version !== undefined && root.Version !== '2012-10-17' && root.Version !== '2008-10-17') {
      this.fail('The policy must contain a valid version string');
    }
    if (root.Id !== undefined && typeof root.Id !== 'string') this.fail('The policy Id must be a string');
    this.variables = root.Version === '2012-10-17';
    if (root.Statement === undefined) this.fail('Missing required field Statement');
    const statements = Array.isArray(root.Statement) ? root.Statement as unknown[] : [root.Statement];
    if (!statements.length) this.fail('Could not parse the policy: Statement is empty!');
    const parsed = statements.map((statement) => this.statement(statement));
    const ids = parsed.flatMap(({ sid }) => sid ? [sid] : []);
    if (new Set(ids).size !== ids.length) this.fail('Statement IDs (SID) in a single policy must be unique.');
    return { document, statements: parsed };
  }

  private exclusive(statement: Record<string, unknown>, name: string, required: boolean): { except: boolean; value: unknown } | undefined {
    const [value, except] = [statement[name], statement['Not' + name]];
    if (value !== undefined && except !== undefined) this.fail(`Policy statement must not contain both ${name} and Not${name}`);
    if (value === undefined && except === undefined) return required ? this.fail(`Missing required field ${name}`) : undefined;
    return { except: value === undefined, value: value ?? except };
  }

  private statement(value: unknown): Statement {
    const { kind } = this.options;
    const fields = ['Sid', 'Effect', 'Action', 'NotAction', 'Condition',
      ...(kind === 'identity' ? [] : ['Principal', 'NotPrincipal']), ...(kind === 'trust' ? [] : ['Resource', 'NotResource'])];
    const statement = this.record(value, fields, 'Could not parse the policy: Statement is not an object');
    const { Sid: sid, Effect: effect } = statement;
    if (sid !== undefined && typeof sid !== 'string') this.fail('The statement ID must be a string');
    if (effect === undefined) this.fail('Missing required field Effect');
    if (effect !== 'Allow' && effect !== 'Deny') this.fail(`Invalid effect: ${String(effect)}`);
    const principal = kind === 'identity' ? undefined : this.exclusive(statement, 'Principal', true);
    // Allowing everyone but a few would open the bucket to anonymous callers, so IAM does not support it.
    if (principal?.except && effect === 'Allow') this.fail('NotPrincipal cannot be used with the effect Allow');
    const action = this.exclusive(statement, 'Action', true)!;
    const resource = kind === 'trust' ? undefined : this.exclusive(statement, 'Resource', true)!;
    const actionNames = strings(action.value);
    if (!actionNames?.length || !actionNames.every((name) => name === '*' || /^[a-z0-9-]+:[A-Za-z0-9*?]+$/iu.test(name))) {
      return this.fail('Policy has invalid action');
    }
    const resourceNames = resource && strings(resource.value);
    if (resource && !resourceNames?.length) this.fail('Policy has invalid resource');
    for (const name of resourceNames ?? []) this.assertResource(name);
    if (kind === 'bucket') this.assertBucketActions(actionNames, action.except, resourceNames!, resource!.except);
    return {
      ...(sid ? { sid } : {}), effect,
      ...(principal ? { principals: { except: principal.except, matchers: this.principals(principal.value) } } : {}),
      actions: { except: action.except, patterns: actionNames.map((name) => compilePattern(name.toLowerCase())) },
      resources: resource && { except: resource.except, patterns: resourceNames!.map((name) => compilePattern(name, { variables: this.variables })) },
      conditions: this.conditions(statement.Condition),
    };
  }

  private assertResource(name: string): void {
    if (this.options.kind !== 'bucket') {
      if (name !== '*' && !/^arn:[^:]*:[^:]*:[^:]*:[^:]*:.+/u.test(name)) this.fail(`Resource ${name} must be in ARN format or "*".`);
      return;
    }
    const match = /^arn:aws[a-z-]*:s3:::([^/]*)(\/.*)?$/u.exec(name);
    // Wildcards may stand for the bucket, but a policy that cannot reach its own bucket is a mistake.
    if (!match || this.options.bucket !== undefined && !overlaps(match[1]!.replace(/\$\{[^}]*\}/gu, '*'), this.options.bucket)) {
      this.fail('Policy has invalid resource');
    }
  }

  private assertBucketActions(names: readonly string[], except: boolean, resources: readonly string[], exceptResources: boolean): void {
    for (const name of names) {
      const pattern = compilePattern(name.toLowerCase());
      const matching = [...s3Actions].filter(([action]) => matchesPattern(pattern, action.toLowerCase()));
      if (!matching.length) this.fail('Policy has invalid action');
      if (except || exceptResources) continue;
      const fits = resources.some((resource) => {
        const path = resource.split(':').slice(5).join(':');
        return matching.some(([, type]) => type === 'object' ? path.includes('/') || path.includes('*') : type === 'bucket' && !path.includes('/'));
      });
      if (!fits) this.fail('Action does not apply to any resource(s) in statement');
    }
  }

  private principals(value: unknown): PrincipalMatcher[] {
    if (value === '*') return [{ type: 'everyone' }];
    if (typeof value !== 'object' || value === null || Array.isArray(value)) this.fail('Invalid policy syntax.');
    const result: PrincipalMatcher[] = [];
    for (const [type, names] of Object.entries(value)) {
      const list = strings(names);
      if (!list?.length) this.fail('Invalid policy syntax.');
      for (const name of list!) result.push(this.principal(type, name));
    }
    if (!result.length) this.fail('Invalid policy syntax.');
    return result;
  }

  private principal(type: string, name: string): PrincipalMatcher {
    if (type === 'AWS') {
      if (name === '*') return { type: 'everyone' };
      if (/^\d{12}$/u.test(name)) return { type: 'account', value: name };
      // A name that no caller can have must not pass, because a denial for it would never apply.
      const match = /^arn:aws[a-z-]*:(?:iam::([\w-]*):(?:(root)|(?:user|role)\/.+)|sts::[\w-]*:(?:assumed-role\/[^/]+|federated-user)\/[^/]+)$/u.exec(name);
      if (!match || name.includes('*')) return this.options.stored ? { type: 'arn', value: name } : this.fail('Invalid principal in policy');
      return match[2] ? { type: 'account', value: match[1]! } : { type: 'arn', value: name };
    }
    if (type === 'CanonicalUser') return { type: 'canonical', value: name };
    if (type === 'Service') {
      if (!/^[a-z0-9.-]+\.amazonaws\.com$/u.test(name)) return this.fail('Invalid principal in policy');
      return { type: 'service', value: name };
    }
    if (type === 'Federated') return { type: 'federated', value: name };
    return this.fail('Invalid principal in policy');
  }

  private conditions(value: unknown): Condition[] {
    if (value === undefined) return [];
    if (typeof value !== 'object' || value === null || Array.isArray(value)) this.fail('Invalid policy syntax.');
    return Object.entries(value).flatMap(([operator, entries]) => {
      if (typeof entries !== 'object' || entries === null || Array.isArray(entries)) this.fail('Invalid policy syntax.');
      return Object.entries(entries as object).map(([key, values]) => this.condition(operator, key, values));
    });
  }

  private condition(operator: string, name: string, value: unknown): Condition {
    const match = /^(?:(ForAllValues|ForAnyValue):)?([A-Za-z]+?)(IfExists)?$/iu.exec(operator);
    const base = match?.[2]?.toLowerCase() ?? '';
    const positive = negatedOperators[base] ?? base;
    const listed = (Array.isArray(value) ? value as unknown[] : [value]).map((item) =>
      typeof item === 'boolean' || typeof item === 'number' ? String(item) : item);
    if (!listed.length || !listed.every((item) => typeof item === 'string')) this.fail('Invalid policy syntax.');
    const values = listed as string[];
    const key = conditionKey(name);
    const known = conditionKeys.has(key) || taggedKeys.some((prefix) => key.startsWith(prefix) && key.length > prefix.length);
    if (!known && !this.options.stored && (/^(?:aws|s3):/u.test(key) || this.options.kind === 'bucket')) this.fail('Policy has an invalid condition key');
    const wildcards = positive === 'stringlike' || positive === 'arnlike' || positive === 'arnequals';
    const common = {
      key, operator: positive, negated: base in negatedOperators, ifExists: match?.[3] !== undefined,
      quantifier: match?.[1] === undefined ? undefined : match[1].toLowerCase() === 'forallvalues' ? 'all' as const : 'any' as const,
      values: values.map((item) => compilePattern(item, { variables: this.variables, wildcards })),
    };
    if (positive === 'null') {
      if (!values.every((item) => /^(?:true|false)$/iu.test(item))) this.fail('Invalid policy syntax.');
      return { ...common, missing: values.some((item) => item.toLowerCase() === 'true'), matches: () => false };
    }
    if (positive === 'arnlike' || positive === 'arnequals') {
      const patterns = values.map((item) => compileArn(item, this.variables));
      return { ...common, matches: (item, resolve, budget) => patterns.some((pattern) => matchesArn(pattern, item, resolve, budget)) };
    }
    if (positive === 'stringlike') {
      return { ...common, matches: (item, resolve, budget) => common.values.some((pattern) => matchesPattern(pattern, item, resolve, budget)) };
    }
    if (positive === 'ipaddress') {
      const matchers = values.map((item) => addressMatcher(item) ?? this.fail('Invalid IP address in policy condition'));
      return { ...common, matches: (item) => matchers.some((matcher) => matcher(item)) };
    }
    const compare = Object.hasOwn(comparisons, positive) ? comparisons[positive] : undefined;
    if (!compare) return this.fail(`Invalid Condition type : ${operator}`);
    return { ...common, matches: (item, resolve, budget) => common.values.some((pattern) => {
      // Comparing long texts is quick, but not free. Two texts that are equal but for capital letters can differ a little in length.
      budget.spend(1 + item.length / 16);
      const expected = expandPattern(pattern, resolve, item.length * 3 + 64, budget);
      return expected !== undefined && compare(item, expected);
    }) };
  }
}

/** Checks a policy document. Throws MalformedPolicy with the reason if it is invalid. */
export function parsePolicy(source: string | object, options: ParseOptions): Policy { return new PolicyParser(options).parse(source); }

function conditionHolds(condition: Condition, request: PolicyRequest, resolve: VariableResolver, budget: MatchingBudget): boolean {
  const values = request.condition(condition.key);
  if (condition.missing !== undefined) return condition.missing === (values === undefined || values.length === 0);
  if (values === undefined || values.length === 0) {
    if (condition.ifExists || condition.quantifier === 'all') return true;
    return condition.negated && condition.quantifier === undefined;
  }
  const holds = (value: string) => condition.matches(value, resolve, budget) !== condition.negated;
  // Without a quantifier, a negated comparison must hold for every value and any other for at least one.
  const every = condition.quantifier === 'all' || condition.quantifier === undefined && condition.negated;
  return every ? values.every(holds) : values.some(holds);
}

/** Whether a policy means the caller itself, and not only the account, role or user behind it. */
function isCaller(matcher: PrincipalMatcher, principal: Principal): boolean {
  switch (matcher.type) {
    case 'everyone': return true;
    case 'account': return principal.type === 'root' && principal.account?.id === matcher.value;
    case 'canonical': return principal.type === 'root' && principal.account?.canonicalId === matcher.value;
    case 'arn': return principal.arn === matcher.value;
    default: return principal.type === matcher.type && principal.arn === matcher.value;
  }
}

type Allowance = Exclude<PolicyDecision, 'deny' | 'none'>;

/** How far an allowance for these principals reaches, or undefined if the caller is none of them. */
function principalMatch(matchers: readonly PrincipalMatcher[], principal: Principal): Allowance | undefined {
  let result: Allowance | undefined;
  // Session policies hold for what is given to somebody as whom the session acts, not for what is given to the session itself.
  // So does the permissions boundary of a role. That of a user does not limit what is given to the user.
  const behind = principal.sessionPolicies || principal.boundary ? 'limited' : 'allow';
  const itself = principal.type === 'session' || !principal.sessionPolicies ? 'allow' : 'limited';
  for (const matcher of matchers) {
    switch (matcher.type) {
      case 'everyone': return 'allow';
      case 'account':
      case 'canonical':
        if (principal.account?.[matcher.type === 'account' ? 'id' : 'canonicalId'] !== matcher.value) break;
        if (principal.type === 'root') result = itself;
        result ??= 'delegate';
        break;
      case 'arn':
        if (principal.arn === matcher.value) result = itself;
        else if (result !== 'allow' && (principal.roleArn === matcher.value || principal.creatorArn === matcher.value)) result = behind;
        break;
      case 'service': case 'federated': if (principal.type === matcher.type && principal.arn === matcher.value) return 'allow';
    }
  }
  return result;
}

function statementMatch(statement: Statement, request: PolicyRequest, resolve: VariableResolver, budget: MatchingBudget): Allowance | undefined {
  const action = request.action.toLowerCase();
  if (statement.actions.patterns.some((pattern) => matchesPattern(pattern, action, undefined, budget)) === statement.actions.except) return;
  if (statement.resources &&
    statement.resources.patterns.some((pattern) => matchesPattern(pattern, request.resource, resolve, budget)) === statement.resources.except) return;
  let match: Allowance = 'allow';
  if (statement.principals) {
    const { except, matchers } = statement.principals;
    // An exception for an account is one for its root. Its users, roles and sessions need one of their own.
    const found = except ? !matchers.some((matcher) => isCaller(matcher, request.principal)) && 'allow' : principalMatch(matchers, request.principal);
    if (!found) return;
    match = found;
  }
  return statement.conditions.every((condition) => conditionHolds(condition, request, resolve, budget)) ? match : undefined;
}

/** Decides on a request. A denial wins over any permission. */
export function evaluatePolicies(policies: Iterable<Policy>, request: PolicyRequest): PolicyDecision {
  const resolve: VariableResolver = (name) => {
    const values = request.condition(conditionKey(name));
    return values?.length === 1 ? values[0] : undefined;
  };
  const budget = request.budget ?? new MatchingBudget();
  let decision: PolicyDecision = 'none';
  for (const policy of policies) {
    for (const statement of policy.statements) {
      if (statement.effect === 'Allow' && decision === 'allow') continue;
      const match = statementMatch(statement, request, resolve, budget);
      if (!match) continue;
      if (statement.effect === 'Deny') return 'deny';
      if (allowances.indexOf(match) > allowances.indexOf(decision)) decision = match;
    }
  }
  return decision;
}

/** Conditions on these keys tie a policy for everyone to known callers, as long as their values are fixed. */
const restrictingKeys = new Set([
  'aws:sourceip', 'aws:sourcearn', 'aws:sourcevpc', 'aws:sourcevpce', 'aws:sourceaccount', 'aws:userid', 'aws:principalorgid',
  'aws:principalorgpaths', 'aws:principalarn', 'aws:principalaccount', 'aws:sourceorgid', 'aws:vpcsourceip',
  's3:x-amz-server-side-encryption-aws-kms-key-id',
]);

/** Operators that a value has to be equal to. With any other one, such as NumericGreaterThan, a fixed value still lets in many. */
const restrictingOperators = new Set(['stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike']);

function restricts(condition: Condition): boolean {
  if (!restrictingKeys.has(condition.key) || condition.negated || condition.ifExists || condition.quantifier === 'all') return false;
  const { operator } = condition;
  if (operator !== 'ipaddress' && !restrictingOperators.has(operator)) return false;
  if (operator === 'ipaddress') {
    // AWS treats very wide ranges as public.
    return condition.values.every(({ source }) => {
      const [address = '', bits] = source.split('/');
      return bits === undefined || Number(bits) >= (address.includes(':') ? 32 : 8);
    });
  }
  return condition.values.every(({ tokens, hasVariables, source }) => !hasVariables && !tokens.some((token) => typeof token !== 'string') && source !== '');
}

/** Whether a bucket policy lets in callers that nobody has named. */
export function isPublicPolicy(policy: Policy): boolean {
  return policy.statements.some((statement) => statement.effect === 'Allow' && statement.principals !== undefined &&
    (statement.principals.except || statement.principals.matchers.some(({ type }) => type === 'everyone')) &&
    !statement.conditions.some(restricts));
}
