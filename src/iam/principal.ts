import type { Policy } from './policy.js';

/** An account, which owns buckets and objects. */
export interface Account {
  /** The account number, usually 12 digits. */
  readonly id: string;
  /** Names the account in access control lists and as the owner of buckets and objects. */
  readonly canonicalId: string;
  readonly displayName: string;
  readonly email?: string;
}

/** Finds accounts by the names that requests and policies use for them. */
export interface AccountDirectory {
  byId(id: string): Account | undefined;
  byCanonicalId(canonicalId: string): Account | undefined;
  byEmail(email: string): Account | undefined;
}

/** Who makes a request, and what policies are attached to them. */
export interface Principal {
  /** "federated" is the owner of an identity provider's token, who can only ask for a session of a role. */
  readonly type: 'anonymous' | 'root' | 'user' | 'session' | 'service' | 'federated';
  /** Missing for anonymous requests and services. */
  readonly account?: Account;
  /** The ARN that policies name, such as arn:aws:iam::123456789012:user/ana. */
  readonly arn: string;
  readonly userId: string;
  readonly name?: string;
  /** For a session of a role: the role itself, which policies may name instead of the session. */
  readonly roleArn?: string;
  /** For the session of a federated user: the user who created it, whom policies may name as well. */
  readonly creatorArn?: string;
  /** What the identity may do. The root of an account needs none. */
  readonly policies: readonly Policy[];
  /** Limits a session to what these policies allow as well. */
  readonly sessionPolicies?: readonly Policy[];
  /** The permissions boundary of the user or role: its own policies give no more than this allows. */
  readonly boundary?: Policy;
  readonly tags?: Readonly<Record<string, string>>;
  /** When the temporary credentials were given out, in milliseconds since the epoch. Missing for permanent ones. */
  readonly issuedAt?: number;
  /** The tags that a session hands on when it assumes another role. */
  readonly transitiveTags?: Readonly<Record<string, string>>;
  /** For a session of a role: whom the caller said it acts for. It stays the same in the sessions that this one starts. */
  readonly sourceIdentity?: string;
}

/** The canonical ID that owns what anonymous requests create. */
export const anonymousCanonicalId = '65a011a29cdf8ec533ec3d1ccaae921c';
/** The principal of requests without a signature. */
export const anonymous: Principal = { type: 'anonymous', arn: '*', userId: 'anonymous', policies: [] };

/** The principal with full access to an account. */
export function rootPrincipal(account: Account): Principal {
  return { type: 'root', account, arn: `arn:aws:iam::${account.id}:root`, userId: account.id, policies: [] };
}

/** Creates a directory from a list of accounts. */
export function accountDirectory(accounts: Iterable<Account>): AccountDirectory {
  const byId = new Map<string, Account>();
  const byCanonicalId = new Map<string, Account>();
  const byEmail = new Map<string, Account>();
  for (const account of accounts) {
    if (byId.has(account.id) || byCanonicalId.has(account.canonicalId)) throw new TypeError(`Duplicate account ${account.id}`);
    byId.set(account.id, account);
    byCanonicalId.set(account.canonicalId, account);
    if (account.email !== undefined) byEmail.set(account.email.toLowerCase(), account);
  }
  return {
    byId: (id) => byId.get(id), byCanonicalId: (id) => byCanonicalId.get(id), byEmail: (email) => byEmail.get(email.toLowerCase()),
  };
}
