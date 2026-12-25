import { Identities, type AccountIdentities, type ProviderRecord, type RoleRecord, type UserRecord } from './identities.js';
import { awsPolicies } from './managed-policies.js';
import { parsePolicy, type Policy } from './policy.js';
import { rootPrincipal, type Account, type AccountDirectory, type Principal } from './principal.js';
import type { IdentityProvider, IdentitySource, Role } from './sessions.js';
import type { AccessCredential } from './static.js';
import { S3Error } from '../protocol/errors.js';

/** Where the identities are kept that the IAM API creates. FileObjectStore is one. */
export interface IdentityStore {
  /** The identities as they were last put, or undefined if they never were. */
  identities(): { readonly value: string; readonly revision: number } | undefined;
  /** The revision of the identities, or 0 without any. This is asked for with each request, so it has to be fast. */
  identitiesRevision(): number;
  /** Fails with OperationAborted when the identities are no longer at the given revision. */
  putIdentities(value: string, revision: number): Promise<void>;
  /** A random secret that never changes. Session tokens are signed with it, so nobody but the server may know it. */
  sessionSecret(): string;
}

const maximumAttempts = 50;

/** The identities at one revision, with what was already worked out about them. */
class Snapshot {
  readonly identities: Identities;
  private readonly keys = new Map<string, { readonly account: AccountIdentities; readonly user?: UserRecord; readonly secret: string }>();
  private readonly principals = new Map<string, Principal | undefined>();
  private readonly roles = new Map<string, Role | undefined>();
  private readonly policies = new Map<string, Policy>();

  constructor(readonly revision: number, stored: string | undefined, private readonly accounts: AccountDirectory) {
    this.identities = new Identities(stored);
    for (const account of this.identities) {
      for (const { id, secret, active } of account.keys) if (active) this.keys.set(id, { account, secret });
      for (const user of account.users) for (const { id, secret, active } of user.keys) if (active) this.keys.set(id, { account, user, secret });
    }
  }

  credential(accessKeyId: string): AccessCredential | undefined {
    const key = this.keys.get(accessKeyId);
    if (!key) return;
    const owner = key.user?.id ?? key.account.id;
    if (!this.principals.has(owner)) this.principals.set(owner, this.principal(key.account, key.user));
    const principal = this.principals.get(owner);
    return principal && { secretAccessKey: key.secret, principal };
  }

  role(arn: string): Role | undefined {
    if (!this.roles.has(arn)) this.roles.set(arn, this.findRole(arn));
    return this.roles.get(arn);
  }

  provider(arn: string): ProviderRecord | undefined {
    const account = this.accounts.byId(arn.split(':')[4] ?? '');
    return account && this.identities.account(account.id).findProvider(arn);
  }

  managedPolicy(arn: string): Policy | undefined {
    const id = arn.split(':')[4] ?? '';
    const account = this.accounts.byId(id);
    const document = account ? this.identities.account(account.id).managedDocument(arn) : id === 'aws' ? awsPolicies.get(arn)?.document : undefined;
    return document === undefined ? undefined : this.parse([document])[0];
  }

  private principal(identities: AccountIdentities, user: UserRecord | undefined): Principal | undefined {
    // The account may have been taken out of the configuration since.
    const account = this.accounts.byId(identities.id);
    if (!account || !user) return account && rootPrincipal(account);
    return {
      type: 'user', account, name: user.name, arn: identities.arn('user', user), userId: user.id, tags: user.tags,
      policies: this.parse(identities.documentsOf(user, identities.groupsOf(user))), ...this.boundary(identities, user.boundary),
    };
  }

  private findRole(arn: string): Role | undefined {
    const account = this.accounts.byId(arn.split(':')[4] ?? '');
    const identities = account && this.identities.account(account.id);
    const role = identities?.roles.find(arn.slice(arn.lastIndexOf('/') + 1));
    return role && identities!.arn('role', role) === arn ? this.describeRole(account!, identities!, role, arn) : undefined;
  }

  private describeRole(account: Account, identities: AccountIdentities, role: RoleRecord, arn: string): Role {
    return {
      arn, account, id: role.id, name: role.name, maximumSeconds: role.maximumSeconds, trust: parsePolicy(role.trust, { kind: 'trust', stored: true }), tags: role.tags,
      policies: this.parse(identities.documentsOf(role)), ...this.boundary(identities, role.boundary),
    };
  }

  /** A boundary whose policy is gone allows nothing. */
  private boundary(identities: AccountIdentities, arn: string | undefined): { boundary?: Policy } {
    if (arn === undefined) return {};
    const document = identities.managedDocument(arn);
    return { boundary: document === undefined ? { document: {}, statements: [] } : this.parse([document])[0]! };
  }

  private parse(documents: readonly string[]): Policy[] {
    return documents.map((document) => {
      let policy = this.policies.get(document);
      if (!policy) this.policies.set(document, policy = parsePolicy(document, { kind: 'identity', stored: true }));
      return policy;
    });
  }
}

/**
 * The users, groups, roles, access keys and policies that the IAM API creates. They are part of the store, and
 * every process on it follows a change with its next request. So a key that is deleted stops working at once.
 */
export class IdentityDirectory implements IdentitySource {
  private readonly configured: ReadonlySet<string>;
  private known: Snapshot | undefined;
  private changes: Promise<unknown> = Promise.resolve();

  /** The configured users and roles are not part of the directory, but nothing in it can have their ARNs. */
  constructor(private readonly store: IdentityStore, private readonly accounts: AccountDirectory, configured: Iterable<string> = []) {
    this.configured = new Set([...configured].map((arn) => arn.toLowerCase()));
  }

  isConfigured(accountId: string, kind: 'user' | 'role', name: string): boolean {
    return this.configured.has(`arn:aws:iam::${accountId}:${kind}/${name}`.toLowerCase());
  }

  /** Changes with the identities. */
  get revision(): number { return this.snapshot().revision; }

  credential(accessKeyId: string): AccessCredential | undefined { return this.snapshot().credential(accessKeyId); }
  role(arn: string): Role | undefined { return this.snapshot().role(arn); }
  provider(arn: string): IdentityProvider | undefined { return this.snapshot().provider(arn); }
  managedPolicy(arn: string): Policy | undefined { return this.snapshot().managedPolicy(arn); }

  /** The identities of an account. Use change() to change them. */
  account(id: string): AccountIdentities { return this.snapshot().identities.account(id); }

  /** Changes the identities of an account. The action may run again if another process gets there first. */
  change<T>(accountId: string, action: (account: AccountIdentities) => T): Promise<T> {
    const work = this.changes.then(() => this.apply(accountId, action));
    this.changes = work.catch(() => {});
    return work;
  }

  private async apply<T>(accountId: string, action: (account: AccountIdentities) => T): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      const { value, revision } = this.store.identities() ?? { value: undefined, revision: 0 };
      const identities = new Identities(value);
      const result = action(identities.account(accountId));
      try {
        await this.store.putIdentities(JSON.stringify(identities), revision);
        return result;
      } catch (error) {
        if (!(error instanceof S3Error) || error.code !== 'OperationAborted' || attempt === maximumAttempts) throw error;
      }
    }
  }

  private snapshot(): Snapshot {
    const revision = this.store.identitiesRevision();
    if (this.known?.revision !== revision) {
      const document = this.store.identities();
      this.known = new Snapshot(document?.revision ?? 0, document?.value, this.accounts);
    }
    return this.known!;
  }
}
