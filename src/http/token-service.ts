import { conditionValues, identityDecision, resourceAllows } from './authorization.js';
import type { RequestContext } from './context.js';
import { denied, type Parameters, type QueryCall, type QueryService } from './query-api.js';
import { createTags, type Tags } from '../iam/identities.js';
import { conditionKey, evaluatePolicies, type PolicyRequest } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import type { SessionRequest, TemporaryCredentials } from '../iam/sessions.js';
import { readToken, type TokenClaims } from '../iam/web-identity.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';

const [hour, day] = [3600, 86_400];
/** The longest session of a role that another session assumed, as at AWS. */
const maximumChainedSeconds = hour;
/** A session token holds its policy and tags, and clients send it in a header with every request. */
const maximumPackedBytes = 6144;
const roleArnPattern = /^arn:[\w:/+=,.@-]{16,2044}$/u;
const policyArnPattern = /^arn:aws:iam::(?:aws|[\w-]{1,64}):policy\/[\u0021-\u007e]{1,1024}$/u;
/** How many managed policies a session can have, as at AWS. */
const maximumPolicyArns = 10;
const sessionNamePattern = /^[\w+=,.@-]{2,64}$/u;
/** It cannot begin with "aws:", which AWS keeps for itself, and the colon is no allowed sign anyway. */
const sourceIdentityPattern = /^[\w+=,.@-]{2,64}$/u;
/** The claim of a token that holds the source identity. */
const sourceIdentityClaim = 'https://aws.amazon.com/source_identity';
/** The claim that holds session tags. */
const tagsClaim = 'https://aws.amazon.com/tags';

function invalidArgument(message: string): never { throw new S3Error('InvalidArgument', message); }

/** The session policies that a call names: a policy, managed policies of the account or of AWS, or both. */
function sessionPolicies({ context, parameters }: QueryCall, account: string): { readonly policy?: string; readonly policyArns?: readonly string[] } {
  const policy = parameters.text('Policy', /^[\t\n\r\u0020-\u00ff]{1,2048}$/u);
  const policyArns = parameters.list('PolicyArns', (item) => parameters.text(item + '.arn', policyArnPattern));
  if (policyArns.length > maximumPolicyArns) invalidArgument(`A session can have at most ${maximumPolicyArns} managed policies`);
  for (const arn of policyArns) {
    const owner = arn.split(':')[4];
    if (owner !== 'aws' && owner !== account || !context.settings.sessions?.managedPolicy(arn)) invalidArgument(`Policy ${arn} does not exist or is not attachable`);
  }
  return { ...(policy === undefined ? {} : { policy }), ...(policyArns.length ? { policyArns } : {}) };
}

const duration = (parameters: Parameters, standard: number, maximum: number) => parameters.integer('DurationSeconds', 900, maximum, Math.min(standard, maximum));

function credentialsXml({ accessKeyId, secretAccessKey, sessionToken, expiresAt }: TemporaryCredentials): string {
  return xmlWrap('Credentials', xmlElement('AccessKeyId', accessKeyId) + xmlElement('SecretAccessKey', secretAccessKey) +
    xmlElement('SessionToken', sessionToken) + xmlElement('Expiration', new Date(expiresAt).toISOString()));
}

function roleSessionXml(credentials: TemporaryCredentials): string {
  const { arn, userId, sourceIdentity } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('AssumedRoleUser', xmlElement('AssumedRoleId', userId) + xmlElement('Arn', arn)) +
    (sourceIdentity === undefined ? '' : xmlElement('SourceIdentity', sourceIdentity));
}

function issue({ settings: { sessions } }: RequestContext, issuer: string, session: SessionRequest, seconds: number): TemporaryCredentials {
  if (!sessions) throw new S3Error('NotImplemented', 'This server does not issue temporary credentials');
  const { policy = '', policyArns = [], tags = {} } = session.type === 'user' ? {} : session;
  const source = session.type === 'role' ? session.sourceIdentity ?? '' : '';
  if (Buffer.byteLength(policy + policyArns.join('') + JSON.stringify(tags) + source) > maximumPackedBytes) {
    throw new S3Error('LimitExceeded', 'The policies and the tags of the session are too large together');
  }
  return sessions.issue(issuer, session, seconds);
}

function getCallerIdentity({ context: { principal } }: QueryCall): string {
  return xmlElement('Arn', principal.arn) + xmlElement('UserId', principal.userId) + xmlElement('Account', principal.account!.id);
}

type Conditions = Readonly<Record<string, string | string[] | undefined>>;

/** The tags of a new session, and the keys of those that go on to the next one. */
interface SessionTags {
  readonly tags: Tags;
  readonly transitive: readonly string[];
}

/** Checks the tags for a new session, and adds those that the calling session hands on. */
function sessionTags({ transitiveTags: inherited = {} }: Principal, items: readonly (readonly [string, string])[], transitive: readonly string[]): SessionTags {
  const given = createTags(items);
  const find = (key: string) => Object.keys(given).find((other) => other.toLowerCase() === key.toLowerCase());
  const chosen = transitive.map((key) => find(key) ?? invalidArgument(`The transitive tag key ${key} is not one of the tags`));
  for (const key of Object.keys(inherited)) if (find(key) !== undefined) invalidArgument(`The tag ${key} comes from the calling session and cannot be set`);
  return { tags: { ...inherited, ...given }, transitive: [...Object.keys(inherited), ...new Set(chosen)] };
}

/** What policies can ask about the tags in a request. */
function tagConditions({ tags, transitive }: SessionTags, resourceTags: Readonly<Tags> = {}): Conditions {
  const entries = (prefix: string, from: Readonly<Tags>) => Object.entries(from).map(([key, value]) => [conditionKey(prefix + key), value]);
  const keys = Object.keys(tags);
  return {
    ...Object.fromEntries([...entries('aws:RequestTag/', tags), ...entries('aws:ResourceTag/', resourceTags), ...entries('iam:ResourceTag/', resourceTags)]) as Conditions,
    ...(keys.length ? { 'aws:tagkeys': keys } : {}), ...(transitive.length ? { 'sts:transitivetagkeys': [...transitive] } : {}),
  };
}

/** Tags need a permission of their own, and so does a source identity, also one that the calling session hands on. */
const actionsFor = (action: string, { tags }: SessionTags, source?: string) =>
  [action, ...Object.keys(tags).length ? ['sts:TagSession'] : [], ...source === undefined ? [] : ['sts:SetSourceIdentity']];

/**
 * The source identity of a new session. A session that has one hands it on, and it cannot be changed.
 * Trust policies see it in sts:SourceIdentity whether it is new or handed on, so that one which asks for it lets chains of sessions through.
 * Policies see the one of the caller in aws:SourceIdentity.
 */
function sourceIdentity(principal: Principal, given: string | undefined, role: string): string | undefined {
  const { sourceIdentity: inherited } = principal;
  if (inherited !== undefined && given !== undefined && given !== inherited) denied(principal, 'sts:SetSourceIdentity', role);
  return given ?? inherited;
}

/** Whether the caller may assume a role. The role has to trust them, and in another account their own policies have to agree. */
function assertMayAssume(context: RequestContext, action: string, arn: string, tags: SessionTags, conditions: Conditions, source?: string): number {
  const { principal } = context;
  const role = context.settings.sessions?.role(arn);
  const condition = conditionValues(context, { conditions: { ...conditions, ...tagConditions(tags, { ...role?.tags, ...principal.transitiveTags }) } });
  for (const needed of actionsFor(action, tags, source)) {
    const request: PolicyRequest = { principal, action: needed, resource: arn, condition, budget: context.matchingBudget };
    const trust = role ? evaluatePolicies([role.trust], request) : 'none';
    const identity = identityDecision(principal, request);
    const trusted = trust !== 'none' && trust !== 'deny' && (identity === 'allow' ||
      identity === 'none' && role!.account.id === principal.account?.id && resourceAllows(trust, principal, request));
    // The answer does not tell whether the role exists.
    if (!trusted) denied(principal, needed, arn);
  }
  return role!.maximumSeconds;
}

function assumeRole(call: QueryCall): string {
  const { context, parameters, issuer, temporary } = call;
  // As at AWS, a federated user may only ask who it is.
  if (temporary && context.principal.type === 'session' && context.principal.roleArn === undefined) {
    throw new S3Error('AccessDenied', 'Cannot call AssumeRole with the credentials of a federated user');
  }
  const role = parameters.required('RoleArn', roleArnPattern);
  const name = parameters.required('RoleSessionName', sessionNamePattern);
  const externalId = parameters.text('ExternalId', /^[\w+=,.@:/-]{2,1224}$/u);
  const tags = sessionTags(context.principal, parameters.tags(), parameters.tagKeys('TransitiveTagKeys'));
  const given = parameters.text('SourceIdentity', sourceIdentityPattern);
  const source = sourceIdentity(context.principal, given, role);
  const conditions = { 'sts:externalid': externalId, 'sts:rolesessionname': name, 'sts:sourceidentity': source };
  const maximum = assertMayAssume(context, 'sts:AssumeRole', role, tags, conditions, source);
  const seconds = duration(parameters, hour, temporary ? Math.min(maximum, maximumChainedSeconds) : maximum);
  const session: SessionRequest = { type: 'role', role, name, ...sessionPolicies(call, role.split(':')[4]!), ...tags, ...source === undefined ? {} : { sourceIdentity: source } };
  return roleSessionXml(issue(context, issuer, session, seconds));
}

/** Reads the session tags in a token, either from one claim or from a claim for each of them, as AWS does. */
function tokenTags(claims: TokenClaims): { readonly items: [string, string][]; readonly transitive: string[] } {
  const invalid = (): never => { throw new S3Error('InvalidIdentityToken', 'The web identity token has invalid session tags'); };
  const record = (value: unknown = {}) => typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Readonly<Record<string, unknown>> : invalid();
  const { principal_tags: tags, transitive_tag_keys: keys = claims[tagsClaim + '/transitive_tag_keys'] ?? [] } = record(claims[tagsClaim]);
  const prefix = tagsClaim + '/principal_tags/';
  const separate = Object.entries(claims).filter(([name]) => name.startsWith(prefix)).map(([name, value]) => [name.slice(prefix.length), value] as const);
  const items = [...Object.entries(record(tags)), ...separate].map(([key, value]): [string, string] => {
    // A list of one value is usual, but more than one is not allowed.
    const text: unknown = Array.isArray(value) && value.length === 1 ? value[0] : value;
    return typeof text === 'string' ? [key, text] : invalid();
  });
  const transitive = [keys].flat();
  return { items, transitive: transitive.every((key) => typeof key === 'string') ? transitive as string[] : invalid() };
}

/** What a trust policy can ask about a token, such as token.actions.githubusercontent.com:sub. */
function tokenConditions(provider: string, claims: TokenClaims): Conditions {
  // As at AWS, "aud" is the client that the token was made for, if the token names one.
  const facts = { ...claims, aud: claims.azp ?? claims.aud, oaud: claims.aud };
  return Object.fromEntries(Object.entries(facts).flatMap(([name, value]) => {
    // Condition keys ignore capital letters, but a claim "Sub" must not stand in for "sub".
    if (name !== name.toLowerCase() && Object.hasOwn(facts, name.toLowerCase())) return [];
    const values = [value as unknown].flat().filter((item) => typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean').map(String);
    return values.length ? [[conditionKey(`${provider}:${name}`), values]] : [];
  }));
}

async function assumeRoleWithWebIdentity(call: QueryCall): Promise<string> {
  const { context, parameters } = call;
  const { accounts, sessions, tokenVerifier } = context.settings;
  const role = parameters.required('RoleArn', roleArnPattern);
  const name = parameters.required('RoleSessionName', sessionNamePattern);
  // Clients send the contents of a file as they are, and many files end with a line break.
  const token = readToken(parameters.required('WebIdentityToken', /^\S{4,20000}\s{0,2}$/u).trimEnd());
  const { iss, sub } = token.claims;
  const url = iss.replace(/^https:\/\//u, '');
  const accountId = role.split(':')[4] ?? '';
  const arn = `arn:aws:iam::${accountId}:oidc-provider/${url}`;
  const [provider, account] = [sessions?.provider(arn), accounts?.byId(accountId)];
  if (!provider || !account || !tokenVerifier?.accepts(iss)) throw new S3Error('InvalidIdentityToken', `No OpenIDConnect provider found in your account for ${iss}`);
  const claims = await tokenVerifier.verify(token);
  const audience = [claims.azp ?? claims.aud].flat().find((item) => provider.clients.includes(item));
  if (audience === undefined) throw new S3Error('InvalidIdentityToken', 'Incorrect token audience');
  const principal: Principal = { type: 'federated', account, arn, userId: sub, name: sub, policies: [] };
  context.principal = principal;
  const { items, transitive } = tokenTags(claims);
  const tags = sessionTags(principal, items, transitive);
  const source = claims[sourceIdentityClaim];
  if (source !== undefined && (typeof source !== 'string' || !sourceIdentityPattern.test(source))) {
    throw new S3Error('InvalidIdentityToken', 'The web identity token has an invalid source identity');
  }
  const conditions = { ...tokenConditions(url, claims), 'sts:rolesessionname': name, 'sts:sourceidentity': source };
  const maximum = assertMayAssume(context, 'sts:AssumeRoleWithWebIdentity', role, tags, conditions, source);
  const session: SessionRequest = { type: 'role', role, name, ...sessionPolicies(call, accountId), ...tags, ...source === undefined ? {} : { sourceIdentity: source } };
  const credentials = issue(context, arn, session, duration(parameters, hour, maximum));
  return roleSessionXml(credentials) + xmlElement('SubjectFromWebIdentityToken', sub) + xmlElement('Provider', iss) + xmlElement('Audience', audience);
}

function getSessionToken({ context, parameters, issuer, temporary }: QueryCall): string {
  if (temporary) throw new S3Error('AccessDenied', 'Cannot call GetSessionToken with session credentials');
  return credentialsXml(issue(context, issuer, { type: 'user' }, duration(parameters, day / 2, 1.5 * day)));
}

function getFederationToken(call: QueryCall): string {
  const { context, parameters, issuer, temporary } = call;
  const { principal } = context;
  const name = parameters.required('Name', /^[\w+=,.@-]{2,32}$/u);
  if (temporary) throw new S3Error('AccessDenied', 'Cannot call GetFederationToken with session credentials');
  const tags = sessionTags(principal, parameters.tags(), []);
  const resource = `arn:aws:sts::${principal.account!.id}:federated-user/${name}`;
  const condition = conditionValues(context, { conditions: tagConditions(tags) });
  for (const action of actionsFor('sts:GetFederationToken', tags)) {
    if (identityDecision(principal, { principal, action, resource, condition }) !== 'allow') denied(principal, action, resource);
  }
  const credentials = issue(context, issuer, { type: 'federated', name, ...sessionPolicies(call, principal.account!.id), tags: tags.tags }, duration(parameters, day / 2, 1.5 * day));
  const { arn, userId } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('FederatedUser', xmlElement('Arn', arn) + xmlElement('FederatedUserId', userId));
}

/** The part of the AWS Security Token Service that hands out temporary credentials. */
export const tokenService: QueryService = {
  name: 'sts',
  version: '2011-06-15',
  errorCodes: {
    ExpiredToken: ['ExpiredToken', 403],
    InvalidAccessKeyId: ['InvalidClientTokenId', 403],
    InvalidArgument: ['ValidationError', 400],
    InvalidToken: ['InvalidClientTokenId', 403],
    LimitExceeded: ['PackedPolicyTooLarge', 400],
    MalformedPolicy: ['MalformedPolicyDocument', 400],
    NotImplemented: ['InvalidAction', 400],
  },
  actions: {
    AssumeRole: {
      parameters: ['RoleArn', 'RoleSessionName', 'DurationSeconds', 'Policy', 'PolicyArns.member', 'ExternalId', 'SourceIdentity', 'Tags.member', 'TransitiveTagKeys.member'],
      run: assumeRole,
    },
    AssumeRoleWithWebIdentity: {
      parameters: ['RoleArn', 'RoleSessionName', 'WebIdentityToken', 'DurationSeconds', 'Policy', 'PolicyArns.member'], unsigned: true, run: assumeRoleWithWebIdentity,
    },
    GetCallerIdentity: { parameters: [], run: getCallerIdentity },
    GetFederationToken: { parameters: ['Name', 'DurationSeconds', 'Policy', 'PolicyArns.member', 'Tags.member'], run: getFederationToken },
    GetSessionToken: { parameters: ['DurationSeconds'], run: getSessionToken },
  },
};
