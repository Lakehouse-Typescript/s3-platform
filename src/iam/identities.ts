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

/** Something with a name that is unique in its account, whatever its capital letters. */
interface NamedRecord {
  name: string;
  path: string;
  /** Stays the same when the name changes, and is never used again. */
  readonly id: string;
  readonly createdAt: number;
}

/** What policies can be attached to. */
export interface PolicyHolder extends NamedRecord {
  /** Policies that belong to it alone. */
  policies: { readonly name: string; document: string }[];
  /** ARNs of managed policies. */
  attached: string[];
}

export type Tags = Record<string, string>;

export interface UserRecord extends PolicyHolder {
  tags: Tags;
  keys: AccessKeyRecord[];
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
}

export interface PolicyRecord extends NamedRecord {
  readonly description?: string;
  tags: Tags;
  updatedAt: number;
  versions: { readonly id: string; readonly document: string; readonly createdAt: number }[];
  /** ID of the version that counts. */
  current: string;
  /** How many versions there have been. */
  created: number;
}

/** What can be stored of each kind in an account. The numbers are those of AWS. */
export const quotas = { users: 5000, groups: 300, roles: 1000, policies: 1500, keys: 2, versions: 5, attached: 10, groupsPerUser: 10, tags: 50 } as const;

/** An ID as AWS makes them. The first letters tell what it belongs to. */
export function randomId(prefix: 'AIDA' | 'AGPA' | 'AROA' | 'ANPA' | 'AKIA' | 'ASIA', length = 17): string {
  return prefix + Array.from(randomBytes(length), (byte) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[byte & 31]).join('');
}

export function assertQuota(count: number, quota: number, what: string): void {
  if (count > quota) throw new S3Error('LimitExceeded', `Cannot exceed quota for ${what}: ${quota}`);
}

/** Records of one kind, in the order of their names. */
export class Records<T extends NamedRecord> implements Iterable<T> {
  private readonly records = new Map<string, T>();

  constructor(private readonly kind: 'user' | 'group' | 'role' | 'policy', private readonly quota: number, records: readonly T[] = []) {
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

  constructor({ id, keys = [], users, groups, roles, policies }: StoredAccount) {
    this.id = id;
    this.keys = keys;
    this.users = new Records('user', quotas.users, users);
    this.groups = new Records('group', quotas.groups, groups);
    this.roles = new Records('role', quotas.roles, roles);
    this.policies = new Records('policy', quotas.policies, policies);
  }

  toJSON(): StoredAccount {
    return { id: this.id, keys: this.keys, users: [...this.users], groups: [...this.groups], roles: [...this.roles], policies: [...this.policies] };
  }

  arn(kind: 'user' | 'group' | 'role' | 'policy', { path, name }: Pick<NamedRecord, 'path' | 'name'>): string {
    return `arn:aws:iam::${this.id}:${kind}${path}${name}`;
  }

  /** The tags of the user, role or policy with an ARN. */
  tagsOf(arn: string): Tags {
    const [kind, name] = [/^arn:aws:iam::[^:]*:(user|role|policy)\//u.exec(arn)?.[1] as 'user' | 'role' | 'policy' | undefined, arn.slice(arn.lastIndexOf('/') + 1)];
    const record = kind && { user: this.users, role: this.roles, policy: this.policies }[kind].find(name);
    return record && this.arn(kind, record) === arn ? record.tags : {};
  }

  groupsOf(user: UserRecord): GroupRecord[] { return [...this.groups].filter(({ members }) => members.includes(user.id)); }

  /** Everything that policies are attached to. */
  holders(): PolicyHolder[] { return [...this.users, ...this.groups, ...this.roles]; }

  /** A policy of this account by its ARN. */
  findPolicy(arn: string): PolicyRecord | undefined {
    const policy = this.policies.find(arn.slice(arn.lastIndexOf('/') + 1));
    return policy && this.arn('policy', policy) === arn ? policy : undefined;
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
