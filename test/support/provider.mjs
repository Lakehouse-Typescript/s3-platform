// An OpenID Connect provider that signs tokens and publishes its keys.
import { createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';

const kinds = {
  RS256: ['rsa', { modulusLength: 2048 }, 'sha256'], RS512: ['rsa', { modulusLength: 2048 }, 'sha512'],
  ES256: ['ec', { namedCurve: 'P-256' }, 'sha256'], ES384: ['ec', { namedCurve: 'P-384' }, 'sha384'], ES512: ['ec', { namedCurve: 'P-521' }, 'sha512'],
};
const encode = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

export class Provider {
  requests = [];
  keys = [];
  /** Replaces answers, by path. */
  answers = {};

  constructor(url) {
    this.url = url;
    this.addKey('RS256');
  }

  addKey(algorithm, { id = randomUUID(), ...options } = {}) {
    const [type, parameters] = kinds[algorithm];
    const { privateKey, publicKey } = generateKeyPairSync(type, { ...parameters, ...options });
    const key = { id, algorithm, privateKey, publicKey };
    this.keys.push(key);
    return key;
  }

  token(claims = {}, { key = this.keys.at(-1), header = {}, signature } = {}) {
    const now = Math.floor(Date.now() / 1000);
    const text = encode({ alg: key.algorithm, typ: 'JWT', kid: key.id, ...header }) + '.' +
      encode(typeof claims === 'string' ? claims : { iss: this.url, sub: 'user:ana', aud: 'lake', iat: now, exp: now + 600, ...claims });
    return text + '.' + (signature ?? sign(kinds[key.algorithm][2], text, { key: key.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url'));
  }

  /** Signs with the public key as if it were a shared secret. */
  confusedToken(claims) {
    const key = this.keys.at(-1);
    const [head, body] = this.token(claims, { header: { alg: 'HS256' } }).split('.');
    return `${head}.${body}.${createHmac('sha256', key.publicKey.export({ type: 'spki', format: 'pem' })).update(`${head}.${body}`).digest('base64url')}`;
  }

  /** Answers a request for a path under its URL. */
  answer(path) {
    this.requests.push(path);
    if (path in this.answers) return this.answers[path];
    if (path === '/.well-known/openid-configuration') return { issuer: this.url, jwks_uri: this.url.replace(/\/$/u, '') + '/keys' };
    if (path === '/keys') return { keys: this.keys.map(({ id, publicKey }) => ({ ...publicKey.export({ format: 'jwk' }), kid: id, use: 'sig' })) };
    return undefined;
  }

  /** Stands in for fetch(). */
  fetch = async (url, { redirect }) => {
    if (redirect !== 'error') throw new Error('Redirects could lead anywhere');
    const answer = this.answer(url.slice(this.url.replace(/\/$/u, '').length));
    if (answer instanceof Error) throw answer;
    if (answer instanceof Response) return answer;
    return answer === undefined ? new Response('', { status: 404 }) : Response.json(answer);
  };
}
