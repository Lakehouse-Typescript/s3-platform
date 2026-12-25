import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { mergeTags, randomId } from './identities.js';
import { parsePolicy, type Policy } from './policy.js';
import type { Account, Principal } from './principal.js';
import type { AccessCredential } from './static.js';
import { S3Error } from '../protocol/errors.js';

/** An identity without keys of its own. Whoever it trusts can ask for temporary credentials that act as this role. */
export interface Role {
  readonly arn: string;
  readonly account: Account;
  readonly id: string;
  readonly name: string;
  readonly policies: readonly Policy[];
  /** Limits what the policies give to its sessions. */
  readonly boundary?: Policy;
  /** Who may assume the role. */
  readonly trust: Policy;
  readonly maximumSeconds: number;
  readonly tags?: Readonly<Record<string, string>>;
}

/** An OpenID Connect provider that an account trusts to know its users. */
export interface IdentityProvider {
  /** The audiences that its tokens may have. */
  readonly clients: readonly string[];
  /** Vouches for the sessions of its users. */
  readonly secret: string;
}

/** Where the permanent access keys, the roles and the identity providers come from. */
export interface IdentitySource {
  credential(accessKeyId: string): AccessCredential | undefined;
  /** Finds a role by its ARN. */
  role(arn: string): Role | undefined;
  /** Finds an identity provider by its ARN. */
  provider(arn: string): IdentityProvider | undefined;
  /** Finds a managed policy by its ARN, in the version that counts. Without this, sessions cannot be limited by managed policies. */
  managedPolicy?(arn: string): Policy | undefined;
  /** Changes whenever keys, roles, providers or permissions do. */
  readonly revision: number;
}

/** Credentials that stop working at a point in time. */
export interface TemporaryCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken: string;
  readonly expiresAt: number;
  readonly principal: Principal;
}

/**
 * What a session is allowed to do: what a role may, what the owner of the access key may, or the part
 * of the latter that its policies name. Session policies are optional for the first kind, and only take away.
 * A session policy is the text of one, or the ARN of a managed policy in the version that counts at the time.
 * Tags count for policies like those of the role or user, and win over them.
 */
export type SessionRequest =
  | {
    readonly type: 'role'; readonly role: string; readonly name: string; readonly policy?: string; readonly policyArns?: readonly string[];
    readonly tags?: Readonly<Record<string, string>>;
    /** The keys of the tags that go on to further sessions. */
    readonly transitive?: readonly string[];
    readonly sourceIdentity?: string;
  }
  | { readonly type: 'user' }
  | { readonly type: 'federated'; readonly name: string; readonly policy?: string; readonly policyArns?: readonly string[]; readonly tags?: Readonly<Record<string, string>> };

/** The contents of a session token. */
interface SessionClaims {
  readonly accessKeyId: string;
  /** The permanent access key that vouches for the session, or the ARN of the identity provider. */
  readonly issuer: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly session: SessionRequest;
  /** ID of the role, since another one with the same name may follow it. */
  readonly roleId?: string;
}

/** A session whose token was checked before. */
interface KnownSession extends AccessCredential {
  readonly accessKeyId: string;
  readonly expiresAt: number;
}

const maximumCachedSessions = 1000;
const everything = parsePolicy({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }, { kind: 'identity' });
const invalidToken = () => new S3Error('InvalidToken', 'The provided token is malformed or otherwise invalid.');

/** A secret of 40 letters, digits and signs that need no escaping anywhere. */
export function randomSecret(): string { return randomBytes(30).toString('base64url'); }

/**
 * Issues temporary credentials, and recognizes them again. Nothing is stored. A token holds the claims of its session,
 * signed with a key that comes from two secrets. Only the server knows the first one, or else callers could write tokens of
 * their own. The second one is that of the access key or identity provider it was issued to. So the token ends together
 * with that key or provider, or with its role, and every process with the same secrets accepts it.
 */
export class SessionIssuer {
  private readonly sessions = new Map<string, KnownSession>();

  /** The state of the identities that the known sessions belong to. */
  private revision = 0;

  constructor(private readonly source: IdentitySource, private readonly secret: string) {
    if (typeof secret !== 'string' || secret.length < 32) throw new TypeError('The session secret needs at least 32 characters');
  }

  /** Finds a role by its ARN. */
  role(arn: string): Role | undefined { return this.source.role(arn); }
  provider(arn: string): IdentityProvider | undefined { return this.source.provider(arn); }
  managedPolicy(arn: string): Policy | undefined { return this.source.managedPolicy?.(arn); }

  /** Creates credentials in the name of a permanent access key, or of an identity provider given by its ARN. The caller has checked that its owner may have them. */
  issue(issuer: string, session: SessionRequest, seconds: number): TemporaryCredentials {
    const issuedAt = Date.now();
    const roleId = session.type === 'role' ? this.role(session.role)?.id : undefined;
    const claims: SessionClaims = {
      accessKeyId: randomId('ASIA', 16), issuer, issuedAt, expiresAt: issuedAt + seconds * 1000, session, ...(roleId === undefined ? {} : { roleId }),
    };
    const credential = this.credential(claims);
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const { token, secret } = this.seal(issuer, payload);
    return {
      accessKeyId: claims.accessKeyId, secretAccessKey: secret, sessionToken: `${payload}.${token.toString('base64url')}`,
      expiresAt: claims.expiresAt, principal: credential,
    };
  }

  /** Finds the secret and the identity of temporary credentials. */
  resolve(accessKeyId: string, sessionToken: string): AccessCredential {
    const { revision } = this.source;
    if (revision !== this.revision) {
      this.sessions.clear();
      this.revision = revision;
    }
    let found = this.sessions.get(sessionToken);
    if (!found) {
      const [payload = '', signature = '', ...rest] = sessionToken.split('.');
      const claims = this.claims(payload);
      const { token, secret } = this.seal(claims.issuer, payload);
      const supplied = Buffer.from(signature, 'base64url');
      if (rest.length || supplied.length !== token.length || !timingSafeEqual(supplied, token)) throw invalidToken();
      found = {
        secretAccessKey: secret, sessionToken, accessKeyId: claims.accessKeyId, issuer: claims.issuer, expiresAt: claims.expiresAt,
        principal: this.credential(claims),
      };
      if (this.sessions.size >= maximumCachedSessions) this.sessions.delete(this.sessions.keys().next().value!);
      this.sessions.set(sessionToken, found);
    }
    if (found.accessKeyId !== accessKeyId) throw invalidToken();
    if (Date.now() >= found.expiresAt) {
      this.sessions.delete(sessionToken);
      throw new S3Error('ExpiredToken', 'The provided token has expired.');
    }
    return found;
  }

  /** Reads claims that are not trusted yet. */
  private claims(payload: string): SessionClaims {
    try {
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as SessionClaims;
      if (typeof claims.issuer === 'string') return claims;
    } catch { /* Reported below. */ }
    throw invalidToken();
  }

  private seal(issuer: string, payload: string): { readonly token: Buffer; readonly secret: string } {
    const vouching = this.source.credential(issuer)?.secretAccessKey ?? this.source.provider(issuer)?.secret;
    if (vouching === undefined) throw invalidToken();
    const key = createHmac('sha256', this.secret).update('s3-platform session\n' + vouching).digest();
    const derive = (purpose: string) => createHmac('sha256', key).update(purpose + '\n' + payload).digest();
    return { token: derive('token'), secret: derive('secret').subarray(0, 30).toString('base64') };
  }

  /** Who a session acts as. Follows the current configuration of its role or user. */
  private credential({ issuer, issuedAt, session, roleId }: SessionClaims): Principal {
    const parent = session.type === 'role' ? undefined : this.source.credential(issuer)?.principal;
    if (session.type !== 'role' && !parent?.account) throw invalidToken();
    if (session.type === 'user') return { ...parent!, issuedAt };
    const { name, policy, policyArns, tags = {} } = session;
    // A managed policy that is gone allows nothing any more.
    const sessionPolicies = policy === undefined && policyArns === undefined ? undefined : [
      ...policy === undefined ? [] : [parsePolicy(policy, { kind: 'identity' })], ...(policyArns ?? []).flatMap((arn) => this.managedPolicy(arn) ?? []),
    ];
    if (session.type === 'federated') {
      const account = parent!.account!;
      return {
        type: 'session', account, name, issuedAt, creatorArn: parent!.arn, arn: `arn:aws:sts::${account.id}:federated-user/${name}`, userId: `${account.id}:${name}`, tags: mergeTags(parent!.tags ?? {}, tags),
        // Without a policy, a federated user starts with no permissions.
        policies: parent!.type === 'root' ? [everything] : parent!.policies, sessionPolicies: sessionPolicies ?? [], ...(parent!.boundary ? { boundary: parent!.boundary } : {}),
      };
    }
    const role = this.role(session.role);
    if (!role || role.id !== roleId) throw invalidToken();
    return {
      type: 'session', account: role.account, name, issuedAt, arn: `arn:aws:sts::${role.account.id}:assumed-role/${role.name}/${name}`, roleArn: role.arn,
      userId: `${role.id}:${name}`, policies: role.policies, tags: mergeTags(role.tags ?? {}, tags),
      transitiveTags: Object.fromEntries(Object.entries(tags).filter(([key]) => session.transitive?.includes(key))), ...(sessionPolicies ? { sessionPolicies } : {}),
      ...(role.boundary ? { boundary: role.boundary } : {}), ...(session.sourceIdentity === undefined ? {} : { sourceIdentity: session.sourceIdentity }),
    };
  }
}
