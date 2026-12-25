import { createHash, randomBytes } from 'node:crypto';
import type { S3Credential } from '../protocol/sigv4.js';
import { s3Actions, type S3Action } from './actions.js';
import { IdentityDirectory, type IdentityStore } from './directory.js';
import { awsPolicies } from './managed-policies.js';
import { parsePolicy, type Policy } from './policy.js';
import { accountDirectory, rootPrincipal, type Account, type AccountDirectory, type Principal } from './principal.js';
import { SessionIssuer, type Role } from './sessions.js';

/** Permission for some actions on a bucket. A short form of the most common policies. */
export interface AccessGrant {
  /** A bucket name, or * for every bucket. */
  readonly bucket: string;
  /** Limits object actions to keys, and listings to prefixes, that start with this. */
  readonly prefix?: string;
  readonly actions: readonly (S3Action | '*')[];
}

/** An account. The canonical ID identifies it as an owner, and is derived from the ID if it is missing. */
export interface AccountConfiguration {
  readonly id: string;
  readonly canonicalId?: string;
  readonly displayName?: string;
  readonly email?: string;
}

/** An access key. It has full access to its account unless grants, a policy or a user name say otherwise. */
export interface StaticAccessKey extends S3Credential {
  readonly accessKeyId: string;
  /** The ID of the account the key belongs to. Keys without one share the server's default account. */
  readonly account?: string;
  /** Makes the key belong to a named user, who can do only what grants and policies allow. */
  readonly user?: string;
  readonly grants?: readonly AccessGrant[];
  /** An IAM policy document, or several. */
  readonly policy?: object | readonly object[];
}

/** An identity that trusted callers can take on for a limited time, with AssumeRole of the Security Token Service. */
export interface RoleConfiguration {
  /** The ARN of the role is arn:aws:iam::ACCOUNT:role/NAME. */
  readonly name: string;
  /** The ID of the account the role belongs to. Roles without one belong to the server's default account. */
  readonly account?: string;
  readonly grants?: readonly AccessGrant[];
  /** An IAM policy document, or several. */
  readonly policy?: object | readonly object[];
  /** A trust policy that says who may assume the role. Without one, it trusts its own account. */
  readonly trust?: object;
  /** The longest session, between 3600 (the default) and 43200 seconds. */
  readonly maxSessionSeconds?: number;
}

/** Accounts with their access keys and roles, as in the credentials file. */
export interface StaticConfiguration {
  readonly accounts?: readonly AccountConfiguration[];
  readonly roles?: readonly RoleConfiguration[];
  readonly keys: readonly StaticAccessKey[];
}

/** What resolveCredential returns for an access key. */
export interface AccessCredential extends S3Credential {
  /** Who the key belongs to. Without one, it acts as the root of the server's default account. */
  readonly principal?: Principal;
  /** The permanent access key that temporary credentials were issued to. */
  readonly issuer?: string;
}

/** Spread it into the options of a server. */
export interface StaticAuthenticator {
  readonly accounts: AccountDirectory;
  /** The accounts that have access keys or roles. */
  readonly accountsInUse: readonly Account[];
  readonly defaultAccount: Account;
  readonly sessions: SessionIssuer;
  /** What the IAM API creates. Only there if the authenticator was given a store. */
  readonly identities?: IdentityDirectory;
  resolveCredential(accessKeyId: string, sessionToken?: string): AccessCredential | undefined;
}

export interface AuthenticatorOptions {
  /** Where the IAM API keeps what it creates. Without a store, there is no IAM API. */
  readonly store?: IdentityStore;
  /**
   * What the tokens of temporary credentials are signed with, at least 32 characters. Whoever knows it can take on any role.
   * It comes from the store if it is missing, and without a store the tokens end with the process.
   */
  readonly sessionSecret?: string;
}

/** The account of keys that name none. */
export const defaultAccountId = '000000000000';

/** Creates an account, and fills in the canonical ID and display name. */
export function createAccount({ id, canonicalId, displayName, email }: AccountConfiguration): Account {
  return {
    id, canonicalId: canonicalId ?? createHash('sha256').update('s3-platform account ' + id).digest('hex'),
    displayName: displayName ?? (id === defaultAccountId ? 's3-platform' : id), ...(email === undefined ? {} : { email }),
  };
}

const listingActions = new Set<string>(['s3:ListBucket', 's3:ListBucketVersions', 's3:ListBucketMultipartUploads']);
const literal = (value: string) => value.replace(/[*?$]/gu, (character) => '${' + character + '}');

/** Grants are shorthand for the policy statements people write most often. */
export function grantStatements({ bucket, prefix, actions }: AccessGrant): object[] {
  const name = bucket === '*' ? '*' : literal(bucket);
  const all = actions.includes('*');
  const named = (type: string) => actions.filter((action) => s3Actions.get(action) === type) as string[];
  const [service, buckets, objects] = [named('service'), named('bucket'), named('object')];
  const everyAction = (type: string) => [...s3Actions].flatMap(([action, kind]) => kind === type ? [action] : []);
  const bucketNames = all ? everyAction('bucket') : buckets;
  const listings = bucketNames.filter((action) => listingActions.has(action));
  const statement = (Action: string[], Resource: string, Condition?: object) =>
    Action.length ? [{ Effect: 'Allow', Action, Resource, ...(Condition ? { Condition } : {}) }] : [];
  return [
    ...statement(all ? everyAction('object') : objects, `arn:aws:s3:::${name}/${literal(prefix ?? '')}*`),
    ...(prefix ? statement(listings, `arn:aws:s3:::${name}`, { StringLike: { 's3:prefix': literal(prefix) + '*' } })
      : statement(bucketNames, `arn:aws:s3:::${name}`)),
    ...(bucket === '*' && !prefix ? statement(all ? everyAction('service') : service, '*') : []),
  ];
}

function invalid(message: string): never { throw new TypeError(message); }

/**
 * Refuses unknown fields. If one with a typing error was ignored, such as "grant", its key could do everything. The AWS SDK
 * leaves notes in credentials that it is given, such as $source. Those are fine.
 */
export function assertFields<T extends object>(value: T, owner: string, known: readonly (keyof T & string)[]): void {
  const unknown = Object.keys(value).find((name) => !(known as readonly string[]).includes(name) && !name.startsWith('$'));
  if (unknown !== undefined) invalid(`Unknown field ${JSON.stringify(unknown)} in ${owner}`);
}

function validGrant(grant: AccessGrant | undefined): AccessGrant {
  if (!grant || typeof grant.bucket !== 'string' || !grant.bucket || grant.prefix !== undefined && typeof grant.prefix !== 'string' ||
    !Array.isArray(grant.actions) || !grant.actions.length) invalid('Invalid access grant configuration');
  assertFields(grant, `a grant for ${grant.bucket}`, ['bucket', 'prefix', 'actions']);
  for (const action of grant.actions) {
    if (action !== '*' && !s3Actions.has(action)) invalid(`Invalid access grant configuration: unknown action ${String(action)}`);
  }
  return grant;
}

/**
 * Checks a fixed set of access keys and roles, and resolves them for a server. With a store, the accounts can also
 * create users, groups, roles, keys and policies of their own with the IAM API, while the server runs.
 */
export function createStaticAuthenticator(
  configuration: readonly StaticAccessKey[] | StaticConfiguration, { store, sessionSecret }: AuthenticatorOptions = {},
): StaticAuthenticator {
  const { accounts: configured = [], keys, roles: configuredRoles = [] }: StaticConfiguration = Array.isArray(configuration)
    ? { keys: configuration as readonly StaticAccessKey[] } : configuration as StaticConfiguration;
  if (!Array.isArray(keys) || !keys.length) invalid('At least one access key is required');
  if (!Array.isArray(configuration)) assertFields(configuration as StaticConfiguration, 'the configuration', ['accounts', 'roles', 'keys']);
  const accounts = new Map<string, Account>();
  for (const account of configured) {
    if (typeof account?.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/u.test(account.id) || accounts.has(account.id)) {
      invalid('Invalid or duplicate account configuration');
    }
    // Policies of AWS have this in place of an account ID.
    if (account.id.toLowerCase() === 'aws') invalid('The account ID aws belongs to the managed policies of AWS');
    assertFields(account, `account ${account.id}`, ['id', 'canonicalId', 'displayName', 'email']);
    accounts.set(account.id, createAccount(account));
  }
  const defaultAccount = accounts.get(defaultAccountId) ?? createAccount({ id: defaultAccountId });
  accounts.set(defaultAccountId, defaultAccount);
  const entries = new Map<string, AccessCredential>();
  for (const key of keys as readonly StaticAccessKey[]) {
    if (!key || typeof key.accessKeyId !== 'string' || !/^[A-Za-z0-9_-]{3,128}$/u.test(key.accessKeyId) ||
      typeof key.secretAccessKey !== 'string' || key.secretAccessKey.length < 16 || entries.has(key.accessKeyId) ||
      key.sessionToken !== undefined && (typeof key.sessionToken !== 'string' || !key.sessionToken)) {
      invalid('Invalid or duplicate access key configuration');
    }
    assertFields(key, `access key ${key.accessKeyId}`, ['accessKeyId', 'secretAccessKey', 'sessionToken', 'account', 'user', 'grants', 'policy']);
    const account = key.account === undefined ? defaultAccount : accounts.get(key.account);
    if (!account) return invalid(`Access key ${key.accessKeyId} names an unknown account`);
    entries.set(key.accessKeyId, {
      secretAccessKey: key.secretAccessKey, ...(key.sessionToken === undefined ? {} : { sessionToken: key.sessionToken }),
      principal: staticPrincipal(key, account),
    });
  }
  const roles = new Map<string, Role>();
  if (!Array.isArray(configuredRoles)) invalid('Invalid role configuration');
  for (const configured of configuredRoles) {
    const account = configured?.account === undefined ? defaultAccount : accounts.get(configured.account);
    if (!account) return invalid(`Role ${configured.name} names an unknown account`);
    const role = staticRole(configured, account);
    if (roles.has(role.arn)) invalid(`Duplicate role ${role.arn}`);
    roles.set(role.arn, role);
  }
  const directory = accountDirectory(accounts.values());
  const names = [...[...entries.values()].map(({ principal }) => principal!.arn), ...roles.keys()];
  const identities = store && new IdentityDirectory(store, directory, names);
  const credential = (accessKeyId: string) => entries.get(accessKeyId) ?? identities?.credential(accessKeyId);
  const sessions = new SessionIssuer({
    credential, role: (arn) => roles.get(arn) ?? identities?.role(arn), provider: (arn) => identities?.provider(arn), get revision() { return identities?.revision ?? 0; },
    managedPolicy: (arn) => identities ? identities.managedPolicy(arn) : awsPolicy(arn),
  }, sessionSecret ?? store?.sessionSecret() ?? randomBytes(32).toString('base64url'));
  const inUse = [...entries.values(), ...roles.values()].flatMap(({ principal, account }: { principal?: Principal; account?: Account }) => principal?.account ?? account ?? []);
  return {
    accounts: directory, accountsInUse: [...new Set(inUse)], defaultAccount, sessions, ...(identities ? { identities } : {}),
    resolveCredential: (accessKeyId, sessionToken) => credential(accessKeyId) ??
      (sessionToken === undefined ? undefined : sessions.resolve(accessKeyId, sessionToken)),
  };
}

const parsedAwsPolicies = new Map<string, Policy>();
/** A policy of AWS, for servers without the IAM API. */
function awsPolicy(arn: string): Policy | undefined {
  const document = awsPolicies.get(arn)?.document;
  if (document === undefined) return undefined;
  if (!parsedAwsPolicies.has(arn)) parsedAwsPolicies.set(arn, parsePolicy(document, { kind: 'identity', stored: true }));
  return parsedAwsPolicies.get(arn);
}

/** Prepares the policies of a key or role. */
function attachedPolicies(owner: string, grants: readonly AccessGrant[], policy: object | readonly object[] | undefined): Policy[] {
  const documents = policy === undefined ? [] : Array.isArray(policy) ? policy as object[] : [policy];
  const all = grants.length ? [{ Version: '2012-10-17', Statement: grants.flatMap(grantStatements) }, ...documents] : documents;
  try { return all.map((document) => parsePolicy(document, { kind: 'identity' })); }
  catch (error) { return invalid(`Invalid policy for ${owner}: ${(error as Error).message}`); }
}

function validGrants(grants: readonly AccessGrant[] | undefined): AccessGrant[] {
  if (grants !== undefined && (!Array.isArray(grants) || !grants.length)) invalid('Invalid access grant configuration');
  return (grants ?? []).map(validGrant);
}

function staticRole(configuration: RoleConfiguration, account: Account): Role {
  const { name, grants, policy, trust, maxSessionSeconds = 3600 } = configuration ?? {};
  if (typeof name !== 'string' || !/^[\w+=,.@-]{1,64}$/u.test(name)) return invalid('Invalid role name');
  assertFields(configuration, `role ${name}`, ['name', 'account', 'grants', 'policy', 'trust', 'maxSessionSeconds']);
  if (!Number.isInteger(maxSessionSeconds) || maxSessionSeconds < 3600 || maxSessionSeconds > 43_200) {
    invalid(`maxSessionSeconds of role ${name} must be between 3600 and 43200`);
  }
  const arn = `arn:aws:iam::${account.id}:role/${name}`;
  const ownAccount = { Statement: { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${account.id}:root` }, Action: ['sts:AssumeRole', 'sts:TagSession'] } };
  let trustPolicy: Policy;
  try { trustPolicy = parsePolicy(trust ?? ownAccount, { kind: 'trust' }); }
  catch (error) { return invalid(`Invalid trust policy for role ${name}: ${(error as Error).message}`); }
  return {
    arn, account, name, id: 'AROA' + createHash('sha256').update(arn).digest('hex').slice(0, 17).toUpperCase(),
    policies: attachedPolicies(`role ${name}`, validGrants(grants), policy), trust: trustPolicy, maximumSeconds: maxSessionSeconds,
  };
}

function staticPrincipal(key: StaticAccessKey, account: Account): Principal {
  const { user, grants, policy } = key;
  if (user !== undefined && (typeof user !== 'string' || !/^[\w+=,.@-]{1,64}$/u.test(user))) invalid('Invalid user name');
  const checked = validGrants(grants);
  const unlimited = checked.some(({ bucket, prefix, actions }) => bucket === '*' && !prefix && actions.includes('*'));
  if (user === undefined && policy === undefined && (grants === undefined || unlimited)) return rootPrincipal(account);
  const policies = attachedPolicies(`access key ${key.accessKeyId}`, checked, policy);
  const name = user ?? key.accessKeyId;
  return { type: 'user', account, name, arn: `arn:aws:iam::${account.id}:user/${name}`, userId: key.accessKeyId, policies };
}
