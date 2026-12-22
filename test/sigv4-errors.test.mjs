import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test } from 'node:test';
import { parseRequestTarget } from '../dist/protocol/request.js';
import { verifySignatureV4 } from '../dist/protocol/sigv4.js';

const date = '20240101T000000Z';
const now = Date.parse('2024-01-01T00:00:00Z');
const secret = 'long-secret-for-signature-tests';
const scope = '20240101/us-east-1/s3/aws4_request';
const credential = 'TESTKEY/' + scope;
const zeros = '0'.repeat(64);
const hash = (value) => createHash('sha256').update(value).digest('hex');
const mac = (key, value) => createHmac('sha256', key).update(value).digest();
const key = mac(mac(mac(mac('AWS4' + secret, '20240101'), 'us-east-1'), 's3'), 'aws4_request');
const baseHeaders = { host: 'example.test', 'x-amz-date': date, 'x-amz-content-sha256': hash('') };
const auth = (signed = 'host;x-amz-content-sha256;x-amz-date', value = zeros, cred = credential) =>
  `AWS4-HMAC-SHA256 Credential=${cred},SignedHeaders=${signed},Signature=${value}`;
const verify = (headers, path = '/', options = {}) => verifySignatureV4('GET', parseRequestTarget(path), headers, {
  region: 'us-east-1', now: () => now, resolveCredential: () => ({ secretAccessKey: secret }), ...options,
});
const reject = async (headers, code, path = '/', options = {}) => assert.rejects(verify(headers, path, options), { code });

test('verifies session credentials and signed chunk and trailer proofs', async () => {
  const headers = { ...baseHeaders, 'x-amz-security-token': 'temporary-token' };
  const names = Object.keys(headers).sort();
  const canonicalHeaders = names.map((name) => `${name}:${headers[name]}\n`).join('');
  const canonical = ['GET', '/', '', canonicalHeaders, names.join(';'), hash('')].join('\n');
  const signature = mac(key, ['AWS4-HMAC-SHA256', date, scope, hash(canonical)].join('\n')).toString('hex');
  headers.authorization = auth(names.join(';'), signature);
  const verified = await verify(headers, '/', { resolveCredential: () => ({ secretAccessKey: secret, sessionToken: 'temporary-token' }) });
  assert.equal(verified.accessKeyId, 'TESTKEY');
  const chunkHash = hash('chunk');
  const chunk = mac(key, ['AWS4-HMAC-SHA256-PAYLOAD', date, scope, signature, hash(''), chunkHash].join('\n')).toString('hex');
  assert.equal(verified.verifyChunk(signature, chunkHash, chunk), true);
  assert.equal(verified.verifyChunk(signature, chunkHash, 'invalid'), false);
  const trailerHash = hash('trailer');
  const trailer = mac(key, ['AWS4-HMAC-SHA256-TRAILER', date, scope, signature, trailerHash].join('\n')).toString('hex');
  assert.equal(verified.verifyTrailer(signature, trailerHash, trailer), true);
});

test('rejects malformed authorization headers and scopes', async () => {
  await reject({}, 'AccessDenied');
  await reject({ authorization: ['one', 'two'] }, 'InvalidRequest');
  await reject({ authorization: 'Bearer token' }, 'AccessDenied');
  await reject({ authorization: 'AWS4-HMAC-SHA256 broken' }, 'AuthorizationHeaderMalformed');
  await reject({ authorization: 'AWS4-HMAC-SHA256 A=1,A=2' }, 'AuthorizationHeaderMalformed');
  await reject({ authorization: 'AWS4-HMAC-SHA256 A=1' }, 'AuthorizationHeaderMalformed');
  await reject({ authorization: auth() }, 'InvalidRequest', '/?X-Amz-Algorithm=AWS4-HMAC-SHA256');
  await reject({ ...baseHeaders, authorization: auth(undefined, 'bad') }, 'AuthorizationHeaderMalformed');
  await reject({ ...baseHeaders, authorization: auth(undefined, zeros, 'bad-scope') }, 'AuthorizationHeaderMalformed');
  await reject({ ...baseHeaders, authorization: auth(undefined, zeros, 'TESTKEY/20240101/other/s3/aws4_request') }, 'AuthorizationHeaderMalformed');
  for (const timestamp of ['20240101X000000Z', '20240230T000000Z']) {
    const cred = `TESTKEY/${timestamp.slice(0, 8)}/us-east-1/s3/aws4_request`;
    await reject({ ...baseHeaders, 'x-amz-date': timestamp, authorization: auth(undefined, zeros, cred) }, 'AuthorizationHeaderMalformed');
  }
  await reject({ ...baseHeaders, authorization: auth() }, 'RequestTimeTooSkewed', '/', { now: () => now + 900001 });
  for (const signed of ['x-amz-date', 'host;host;x-amz-date', 'x-amz-date;host', 'Host;x-amz-date']) {
    await reject({ ...baseHeaders, authorization: auth(signed) }, 'AuthorizationHeaderMalformed');
  }
  await reject({ ...baseHeaders, authorization: auth('host') }, 'AuthorizationHeaderMalformed');
  await reject({ ...baseHeaders, 'x-amz-meta-extra': 'value', authorization: auth() }, 'AuthorizationHeaderMalformed');
  await reject({ ...baseHeaders, authorization: auth('host;missing;x-amz-date') }, 'SignatureDoesNotMatch');
  await reject({ ...baseHeaders, authorization: auth('host;x-amz-date;zzz') }, 'SignatureDoesNotMatch');
  await reject({ ...baseHeaders, authorization: auth('host;x-amz-date;x-other') }, 'SignatureDoesNotMatch');
});

test('rejects missing payloads, credentials and invalid session tokens', async () => {
  const headers = { ...baseHeaders, authorization: auth() };
  await reject({ ...headers, 'x-amz-content-sha256': 'unsupported' }, 'InvalidRequest');
  await reject({ ...headers, 'x-amz-content-sha256': undefined, authorization: auth('host;x-amz-date') }, 'InvalidRequest');
  await reject(headers, 'InvalidAccessKeyId', '/', { resolveCredential: () => undefined });
  await reject(headers, 'InvalidToken', '/', { resolveCredential: () => ({ secretAccessKey: secret, sessionToken: 'token' }) });
  const tokenHeaders = { ...headers, 'x-amz-security-token': 'wrong',
    authorization: auth('host;x-amz-content-sha256;x-amz-date;x-amz-security-token') };
  await reject(tokenHeaders, 'InvalidToken', '/', { resolveCredential: () => ({ secretAccessKey: secret, sessionToken: 'token' }) });
  await reject(tokenHeaders, 'InvalidToken');
  await reject(tokenHeaders, 'InvalidToken', '/?X-Amz-Security-Token=wrong');
  await reject(headers, 'SignatureDoesNotMatch');
});

test('validates presigned parameter limits and timing', async () => {
  const params = { 'X-Amz-Algorithm': 'AWS4-HMAC-SHA256', 'X-Amz-Credential': credential,
    'X-Amz-Date': date, 'X-Amz-Expires': '60', 'X-Amz-SignedHeaders': 'host', 'X-Amz-Signature': zeros };
  const path = (changes) => '/?' + new URLSearchParams({ ...params, ...changes });
  for (const expires of ['0', '604801', 'no']) {
    await reject({ host: 'example.test' }, 'AuthorizationHeaderMalformed', path({ 'X-Amz-Expires': expires }));
  }
  await reject({ host: 'example.test' }, 'AccessDenied', path({}), { now: () => now + 61_000 });
  await reject({ host: 'example.test' }, 'AccessDenied', path({}), { now: () => now - 900_001 });
  await reject({ host: 'example.test' }, 'AuthorizationHeaderMalformed', path({ 'X-Amz-Algorithm': 'other' }));
  await reject({ host: 'example.test' }, 'SignatureDoesNotMatch', path({}));
});
