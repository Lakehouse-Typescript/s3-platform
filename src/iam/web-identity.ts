import { createPublicKey, verify, type JsonWebKeyInput, type KeyObject } from 'node:crypto';
import { S3Error } from '../protocol/errors.js';

/** What the token of an identity provider says about its owner. */
export interface TokenClaims {
  /** The URL of the provider. */
  readonly iss: string;
  readonly sub: string;
  readonly aud: string | readonly string[];
  /** The client that the token was made for, if that is not the audience. */
  readonly azp?: string;
  readonly exp: number;
  readonly nbf?: number;
  readonly [claim: string]: unknown;
}

/** A JSON Web Token. Nobody has vouched for its claims until its signature was checked. */
export interface WebToken {
  readonly claims: TokenClaims;
  readonly algorithm: string;
  readonly keyId: string | undefined;
  readonly signed: Buffer;
  readonly signature: Buffer;
}

interface PublicKey {
  readonly id: string | undefined;
  readonly algorithm: string | undefined;
  /** The kind of key, with its curve. */
  readonly type: string;
  readonly key: KeyObject;
}

/** The algorithms that AWS accepts, with the kind of key they need. */
const algorithms: ReadonlyMap<string, { readonly type: string; readonly hash: string }> = new Map([
  ['RS256', { type: 'RSA', hash: 'sha256' }], ['RS384', { type: 'RSA', hash: 'sha384' }], ['RS512', { type: 'RSA', hash: 'sha512' }],
  ['ES256', { type: 'EC P-256', hash: 'sha256' }], ['ES384', { type: 'EC P-384', hash: 'sha384' }], ['ES512', { type: 'EC P-521', hash: 'sha512' }],
]);
const minimumRsaBits = 2048;
/** How far the clocks of a provider and this server may be apart. */
const skewSeconds = 60;
/** After this time, keys are asked for again. */
const freshMs = 60 * 60 * 1000;
/** While a provider does not answer, its last keys still count for this time. */
const usableMs = 24 * 60 * 60 * 1000;
/** Anyone can send a token with an unknown key, so this limits how often the provider is asked. */
const retryMs = 10_000;
const answerTimeoutMs = 5000;
const maximumAnswerBytes = 512 * 1024;

function invalid(message: string): never { throw new S3Error('InvalidIdentityToken', message); }

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value !== '';
const isTime = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);

/** Reads a JSON Web Token without checking its signature. */
export function readToken(text: string): WebToken {
  const parts = text.split('.');
  if (parts.length !== 3 || !parts.every((part) => /^[\w-]+$/u.test(part))) invalid('The web identity token is not a signed JSON Web Token');
  const [head, body, signature] = parts as [string, string, string];
  const parse = (part: string) => {
    let value: unknown;
    try { value = JSON.parse(Buffer.from(part, 'base64url').toString('utf8')); } catch { /* Reported below. */ }
    return isRecord(value) ? value : invalid('The web identity token could not be read');
  };
  const [header, claims] = [parse(head), parse(body)];
  // The author of a critical header wants those who do not know it to refuse the token.
  if (!isText(header.alg) || !algorithms.has(header.alg) || header.crit !== undefined) invalid('The web identity token has an unsupported signature');
  const { iss, sub, aud, azp, exp, nbf } = claims;
  const audiences = Array.isArray(aud) ? aud as unknown[] : [aud];
  if (!isText(iss) || !isText(sub) || !audiences.length || !audiences.every(isText) || !isTime(exp)) {
    invalid('The web identity token needs the claims iss, sub, aud and exp');
  }
  if (azp !== undefined && !isText(azp) || nbf !== undefined && !isTime(nbf)) invalid('The web identity token has invalid claims');
  return {
    claims: claims as TokenClaims, algorithm: header.alg as string, keyId: isText(header.kid) ? header.kid : undefined,
    signed: Buffer.from(`${head}.${body}`), signature: Buffer.from(signature, 'base64url'),
  };
}

/** Providers also publish keys for other uses, and kinds that Node.js does not know. Those are left out. */
function readKey(jwk: unknown): PublicKey[] {
  if (!isRecord(jwk) || jwk.use !== undefined && jwk.use !== 'sig') return [];
  try {
    const key = createPublicKey({ key: jwk, format: 'jwk' } as JsonWebKeyInput);
    if (jwk.kty === 'RSA' && key.asymmetricKeyDetails!.modulusLength! < minimumRsaBits) return [];
    return [{ id: isText(jwk.kid) ? jwk.kid : undefined, algorithm: isText(jwk.alg) ? jwk.alg : undefined, type: jwk.kty === 'EC' ? `EC ${String(jwk.crv)}` : String(jwk.kty), key }];
  } catch { return []; }
}

function isSignedWith({ algorithm, keyId, signed, signature }: WebToken, known: PublicKey): boolean {
  const { type, hash } = algorithms.get(algorithm)!;
  if (known.type !== type || known.algorithm !== undefined && known.algorithm !== algorithm || keyId !== undefined && known.id !== keyId) return false;
  return verify(hash, signed, { key: known.key, dsaEncoding: 'ieee-p1363' }, signature);
}

/** An identity provider with the keys that it signs tokens with. */
class Issuer {
  private keys: readonly PublicKey[] = [];
  private fetchedAt = 0;
  private triedAt = 0;
  private problem: unknown;
  private pending: Promise<void> | undefined;

  constructor(private readonly url: string, private readonly request: typeof fetch) {}

  async hasSigned(token: WebToken): Promise<boolean> {
    if (Date.now() - this.fetchedAt > freshMs) await this.refresh();
    const signed = () => this.keys.some((key) => isSignedWith(token, key));
    if (signed()) return true;
    // The key may be a new one.
    await this.refresh();
    if (!this.keys.length) throw this.problem;
    return signed();
  }

  /** Asks for the keys, unless that was tried a moment ago. Tokens that arrive meanwhile wait for the same answer. */
  private async refresh(): Promise<void> {
    if (!this.pending) {
      if (Date.now() - this.triedAt < retryMs) return;
      this.triedAt = Date.now();
      this.pending = this.load().catch((error: unknown) => {
        this.problem = error;
        if (Date.now() - this.fetchedAt > usableMs) this.keys = [];
      }).finally(() => { this.pending = undefined; });
    }
    await this.pending;
  }

  private async load(): Promise<void> {
    const { issuer, jwks_uri: location } = await this.json(this.url.replace(/\/$/u, '') + '/.well-known/openid-configuration');
    if (issuer !== this.url) this.fail(`it calls itself ${JSON.stringify(issuer)}`);
    if (!isText(location) || !location.startsWith('https://')) return this.fail('it does not say where its keys are');
    const { keys } = await this.json(location);
    const known = Array.isArray(keys) ? keys.flatMap(readKey) : [];
    if (!known.length) this.fail('it has no keys that this server can use');
    this.keys = known;
    this.fetchedAt = Date.now();
  }

  private async json(url: string): Promise<Readonly<Record<string, unknown>>> {
    try {
      const response = await this.request(url, { redirect: 'error', signal: AbortSignal.timeout(answerTimeoutMs), headers: { accept: 'application/json' } });
      if (!response.ok) {
        await response.body?.cancel();
        return this.fail(`${url} answered ${response.status}`);
      }
      const value = JSON.parse(await readText(response)) as unknown;
      return isRecord(value) ? value : this.fail(`${url} did not answer with a JSON object`);
    } catch (error) {
      if (error instanceof S3Error) throw error;
      const { code } = (error as { readonly cause?: { readonly code?: unknown } }).cause ?? {};
      return this.fail(`${url} did not give a usable answer${isText(code) ? ` (${code})` : ''}`, error);
    }
  }

  private fail(reason: string, cause?: unknown): never {
    throw new S3Error('IDPCommunicationError', `Could not get the keys of the identity provider ${this.url}: ${reason}`, cause === undefined ? {} : { cause });
  }
}

async function readText(response: Response): Promise<string> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    if ((size += chunk.length) > maximumAnswerBytes) throw new Error('The answer is too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Checks tokens of OpenID Connect providers, such as Keycloak, Kubernetes or GitHub Actions. It asks the providers for
 * their keys, so whoever runs the server lists the ones that it may contact. Accounts then choose from them with the IAM API.
 */
export class TokenVerifier {
  private readonly issuers: ReadonlyMap<string, Issuer>;

  /** Takes the URLs of the providers, exactly as in the claim iss of their tokens. */
  constructor(issuers: Iterable<string>, { fetch: request = fetch }: { readonly fetch?: typeof fetch } = {}) {
    this.issuers = new Map([...issuers].map((url) => {
      if (!/^https:\/\/[^/?#@\s]+(?:\/[^?#\s]*)?$/u.test(url) || !URL.canParse(url)) throw new TypeError(`${url} is not the https URL of a token issuer`);
      return [url, new Issuer(url, request)];
    }));
  }

  /** Whether tokens of a provider can be checked. */
  accepts(issuer: string): boolean { return this.issuers.has(issuer); }

  /** Gives the claims of a token once it is certain that they are true and still valid. */
  async verify(token: WebToken): Promise<TokenClaims> {
    const { claims } = token;
    const issuer = this.issuers.get(claims.iss) ?? invalid('This server does not accept tokens of this identity provider');
    const now = Date.now() / 1000;
    if (now >= claims.exp + skewSeconds) throw new S3Error('ExpiredTokenException', 'The web identity token has expired');
    if (claims.nbf !== undefined && now < claims.nbf - skewSeconds) invalid('The web identity token is not valid yet');
    if (!await issuer.hasSigned(token)) invalid('The signature of the web identity token does not match a key of its provider');
    return claims;
  }
}
