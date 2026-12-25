import { randomBytes } from 'node:crypto';
import { awsPolicies } from './managed-policies.js';
import { S3Error } from '../protocol/errors.js';

/** An access key of a user, or of the root of the account. */
export interface AccessKeyRecord {
  readonly id: string;
  readonly secret: string;
  readonly createdAt: number;
  active: boolean;
}

export type RecordKind = 'user' | 'group' | 'role' | 'policy' | 'oidc-provider';

/** Something with a name that is unique in its account, whatever its capital letters. */
interface NamedRecord {
  name: string;
}

interface IdentityRecord extends NamedRecord {
  path: string;
  /** Stays the same when the name changes, and is never used again. */
  readonly id: string;
  readonly createdAt: number;
}

/** What policies can be attached to. */
export interface PolicyHolder extends IdentityRecord {
  /** Policies that belong to it alone. */
  policies: { readonly name: string; document: string }[];
  /** ARNs of managed policies. */
  attached: string[];
}

export type Tags = Record<string, string>;

export interface UserRecord extends PolicyHolder {
  tags: Tags;
  keys: AccessKeyRecord[];
  /** The ARN of the managed policy that limits what the user's own policies give. */
  boundary?: string;
}

export interface GroupRecord extends PolicyHolder {
  /** IDs of the users in it. */
  members: string[];
}

export interface RoleRecord extends PolicyHolder {
  tags: Tags;
  description?: string;
  /** Who may assume the role. */
  trust: string;
  maximumSeconds: number;
  /** The ARN of the managed policy that limits what the role's own policies give. */
  boundary?: string;
}

export interface PolicyRecord extends IdentityRecord {
  readonly description?: string;
  tags: Tags;
  updatedAt: number;
  versions: { readonly id: string; readonly document: string; readonly createdAt: number }[];
  /** ID of the version that counts. */
  current: string;
  /** How many versions there have been. */
  created: number;
}

/** An OpenID Connect provider. Its name is its URL without https://. */
export interface ProviderRecord extends NamedRecord {
  readonly createdAt: number;
  /** Vouches for the sessions of its users. */
  readonly secret: string;
  /** The audiences that its tokens may have. */
  clients: string[];
  /** AWS takes these for certificates that it does not trust otherwise. Here they are only stored. */
  thumbprints: string[];
  tags: Tags;
}

/** What can be stored of each kind in an account. The numbers are those of AWS. */
export const quotas = {
  users: 5000, groups: 300, roles: 1000, policies: 1500, keys: 2, versions: 5, attached: 10, groupsPerUser: 10, tags: 50, providers: 100, clients: 100, thumbprints: 5,
} as const;

/** An ID as AWS makes them. The first letters tell what it belongs to. */
export function randomId(prefix: 'AIDA' | 'AGPA' | 'AROA' | 'ANPA' | 'AKIA' | 'ASIA', length = 17): string {
  return prefix + Array.from(randomBytes(length), (byte) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[byte & 31]).join('');
}

export function assertQuota(count: number, quota: number, what: string): void {
  if (count > quota) throw new S3Error('LimitExceeded', `Cannot exceed quota for ${what}: ${quota}`);
}

const tagKeyPattern = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u;
const tagValuePattern = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{0,256}$/u;

/** Whether capital letters make a difference to the keys of tags. As at AWS, they do not for users, roles and sessions. */
export interface TagOptions { readonly exact?: boolean }

const tagName = (key: string, { exact = false }: TagOptions) => exact ? key : key.toLowerCase();

/** Checks the tags that a caller asks for. */
export function createTags(items: readonly (readonly [string, string])[], options: TagOptions = {}): Tags {
  for (const [key, value] of items) if (!tagKeyPattern.test(key) || !tagValuePattern.test(value)) throw new S3Error('InvalidArgument', 'Invalid value for a tag');
  if (new Set(items.map(([key]) => tagName(key, options))).size !== items.length) throw new S3Error('InvalidArgument', 'Duplicate tag keys found.');
  if (items.some(([key]) => /^aws:/iu.test(key))) throw new S3Error('InvalidArgument', 'Tag keys must not start with aws:');
  assertQuota(items.length, quotas.tags, 'TagsPerResource');
  return Object.fromEntries(items);
}

export function removeTags(present: Readonly<Tags>, keys: readonly string[], options: TagOptions = {}): Tags {
  const removed = new Set(keys.map((key) => tagName(key, options)));
  return Object.fromEntries(Object.entries(present).filter(([key]) => !removed.has(tagName(key, options))));
}

/** Adds tags, or replaces those with the same key. */
export function mergeTags(present: Readonly<Tags>, changes: Readonly<Tags>, options: TagOptions = {}): Tags {
  return { ...removeTags(present, Object.keys(changes), options), ...changes };
}

/** Records of one kind, in the order of their names. */
export class Records<T extends NamedRecord> implements Iterable<T> {
  private readonly records = new Map<string, T>();

  constructor(private readonly kind: RecordKind, private readonly quota: number, records: readonly T[] = []) {
    for (const record of records) this.records.set(record.name.toLowerCase(), record);
  }

  get size(): number { return this.records.size; }
  [Symbol.iterator](): IterableIterator<T> {
    return [...this.records].sort(([a], [b]) => a < b ? -1 : 1).map(([, record]) => record).values();
  }

  find(name: string): T | undefined { return this.records.get(name.toLowerCase()); }

  get(name: string): T {
    return this.find(name) ?? (() => { throw new S3Error('NoSuchEntity', `The ${this.kind} with name ${name} cannot be found.`); })();
  }

  add(record: T): T {
    if (this.find(record.name)) throw new S3Error('EntityAlreadyExists', `A ${this.kind} with name ${record.name} already exists.`);
    assertQuota(this.size + 1, this.quota, `${this.kind} records per account`);
    this.records.set(record.name.toLowerCase(), record);
    return record;
  }

  rename(record: T, name: string): void {
    const other = this.find(name);
    if (other && other !== record) throw new S3Error('EntityAlreadyExists', `A ${this.kind} with name ${name} already exists.`);
    this.records.delete(record.name.toLowerCase());
    record.name = name;
    this.records.set(name.toLowerCase(), record);
  }

  delete(record: T): void { this.records.delete(record.name.toLowerCase()); }
}

interface StoredAccount {
  readonly id: string;
  readonly keys?: AccessKeyRecord[];
  readonly users?: UserRecord[];
  readonly groups?: GroupRecord[];
  readonly roles?: RoleRecord[];
  readonly policies?: PolicyRecord[];
  readonly providers?: ProviderRecord[];
}

/** The users, groups, roles and policies of an account. */
export class AccountIdentities {
  readonly id: string;
  /** Access keys of the root of the account. */
  readonly keys: AccessKeyRecord[];
  readonly users: Records<UserRecord>;
  readonly groups: Records<GroupRecord>;
  readonly roles: Records<RoleRecord>;
  readonly policies: Records<PolicyRecord>;
  readonly providers: Records<ProviderRecord>;

  constructor({ id, keys = [], users, groups, roles, policies, providers }: StoredAccount) {
    this.id = id;
    this.keys = keys;
    this.users = new Records('user', quotas.users, users);
    this.groups = new Records('group', quotas.groups, groups);
    this.roles = new Records('role', quotas.roles, roles);
    this.policies = new Records('policy', quotas.policies, policies);
    this.providers = new Records('oidc-provider', quotas.providers, providers);
  }

  toJSON(): StoredAccount {
    return {
      id: this.id, keys: this.keys, users: [...this.users], groups: [...this.groups], roles: [...this.roles], policies: [...this.policies],
      providers: [...this.providers],
    };
  }

  arn(kind: RecordKind, { path = '/', name }: { readonly path?: string; readonly name: string }): string {
    return `arn:aws:iam::${this.id}:${kind}${path}${name}`;
  }

  /** The tags of the user, role, policy or provider with an ARN. */
  tagsOf(arn: string): Tags {
    const provider = this.findProvider(arn);
    if (provider) return provider.tags;
    const [kind, name] = [/^arn:aws:iam::[^:]*:(user|role|policy)\//u.exec(arn)?.[1] as 'user' | 'role' | 'policy' | undefined, arn.slice(arn.lastIndexOf('/') + 1)];
    const record = kind && { user: this.users, role: this.roles, policy: this.policies }[kind].find(name);
    return record && this.arn(kind, record) === arn ? record.tags : {};
  }

  /** The permissions boundary of the user or role with an ARN. */
  boundaryOf(arn: string): string | undefined {
    const [kind, name] = [/^arn:aws:iam::[^:]*:(user|role)\//u.exec(arn)?.[1] as 'user' | 'role' | undefined, arn.slice(arn.lastIndexOf('/') + 1)];
    const record = kind && (kind === 'user' ? this.users : this.roles).find(name);
    return record && this.arn(kind, record) === arn ? record.boundary : undefined;
  }

  groupsOf(user: UserRecord): GroupRecord[] { return [...this.groups].filter(({ members }) => members.includes(user.id)); }

  /** Everything that policies are attached to. */
  holders(): PolicyHolder[] { return [...this.users, ...this.groups, ...this.roles]; }

  /** A policy of this account by its ARN. */
  findPolicy(arn: string): PolicyRecord | undefined {
    const policy = this.policies.find(arn.slice(arn.lastIndexOf('/') + 1));
    return policy && this.arn('policy', policy) === arn ? policy : undefined;
  }

  findProvider(arn: string): ProviderRecord | undefined {
    const provider = this.providers.find(arn.slice(arn.indexOf('/') + 1));
    return provider && this.arn('oidc-provider', provider) === arn ? provider : undefined;
  }

  /** The text of a managed policy, or undefined if there is none with this ARN. */
  managedDocument(arn: string): string | undefined {
    const policy = this.findPolicy(arn);
    return policy ? policy.versions.find(({ id }) => id === policy.current)!.document : awsPolicies.get(arn)?.document;
  }

  /** The policies that apply to a user or role, those of its groups included. */
  documentsOf(holder: PolicyHolder, groups: readonly GroupRecord[] = []): string[] {
    return [holder, ...groups].flatMap(({ policies, attached }) => [
      ...policies.map(({ document }) => document), ...attached.map((arn) => this.managedDocument(arn)!),
    ]);
  }
}

/** The identities of all accounts. */
export class Identities {
  private readonly accounts: Map<string, AccountIdentities>;

  constructor(stored = '[]') {
    this.accounts = new Map((JSON.parse(stored) as StoredAccount[]).map((account) => [account.id, new AccountIdentities(account)]));
  }

  [Symbol.iterator](): IterableIterator<AccountIdentities> { return this.accounts.values(); }

  account(id: string): AccountIdentities {
    let account = this.accounts.get(id);
    if (!account) this.accounts.set(id, account = new AccountIdentities({ id }));
    return account;
  }

  toJSON(): AccountIdentities[] { return [...this.accounts.values()]; }
}
