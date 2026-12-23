import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { parseRequestTarget, RequestHeaders } from '../dist/protocol/request.js';
import { isSignatureV2, signV2, verifySignatureV2 } from '../dist/protocol/sigv2.js';
import { emptySha256, isSignatureV4, signingKey, verifySignatureV4 } from '../dist/protocol/sigv4.js';
import { presign, sha256, sign } from './support/signer.mjs';

// The credentials and signatures below are the published examples of the Amazon S3 documentation.
const example = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' };
const exampleTime = Date.UTC(2013, 4, 24);
const now = Date.UTC(2024, 0, 1);
const credentials = { accessKeyId: 'TESTKEY', secretAccessKey: 'long-secret-for-signature-tests' };
const zeros = '0'.repeat(64);

const verify = (method, path, headers, { time = now, known = credentials, ...options } = {}, ...rest) =>
  verifySignatureV4(method, parseRequestTarget(path), RequestHeaders.from(headers), {
    region: 'us-east-1', now: () => time, resolveCredential: (id) => id === known.accessKeyId ? known : undefined, ...options,
  }, ...rest);
const verifyV2 = (method, path, headers, { time = now, known = credentials } = {}, bucket) =>
  verifySignatureV2(method, parseRequestTarget(path), RequestHeaders.from(headers), {
    region: 'us-east-1', now: () => time, resolveCredential: (id) => id === known.accessKeyId ? known : undefined,
  }, bucket);

test('verifies the examples in the AWS documentation', async () => {
  const host = 'examplebucket.s3.amazonaws.com';
  const authorization = (names, signature) =>
    `AWS4-HMAC-SHA256 Credential=${example.accessKeyId}/20130524/us-east-1/s3/aws4_request,SignedHeaders=${names},Signature=${signature}`;
  const at = { time: exampleTime, known: example };
  const get = await verify('GET', '/test.txt', {
    host, range: 'bytes=0-9', 'x-amz-content-sha256': emptySha256, 'x-amz-date': '20130524T000000Z',
    authorization: authorization('host;range;x-amz-content-sha256;x-amz-date', 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41'),
  }, at);
  assert.deepEqual([get.type, get.version, get.accessKeyId, get.signedAt], ['REST-HEADER', 'AWS4-HMAC-SHA256', example.accessKeyId, exampleTime]);
  await verify('PUT', '/test%24file.text', {
    host, date: 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-date': '20130524T000000Z', 'x-amz-storage-class': 'REDUCED_REDUNDANCY',
    'x-amz-content-sha256': '44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072',
    authorization: authorization('date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class', '98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd'),
  }, at);
  const presigned = await verify('GET', '/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request' +
    '&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404',
  { host }, at);
  assert.deepEqual([presigned.type, presigned.payloadHash], ['REST-QUERY-STRING', 'UNSIGNED-PAYLOAD']);
});

test('verifies the chunk signatures in the AWS documentation', async () => {
  const seed = '4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9';
  const verified = await verify('PUT', '/examplebucket/chunkObject.txt', {
    host: 's3.amazonaws.com', 'x-amz-date': '20130524T000000Z', 'x-amz-storage-class': 'REDUCED_REDUNDANCY',
    'content-encoding': 'aws-chunked', 'content-length': '66824', 'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
    'x-amz-decoded-content-length': '66560',
    authorization: `AWS4-HMAC-SHA256 Credential=${example.accessKeyId}/20130524/us-east-1/s3/aws4_request,` +
      `SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=${seed}`,
  }, { time: exampleTime, known: example });
  assert.equal(verified.seedSignature, seed);
  const chunks = ['ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648', '0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497',
    'b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9'];
  let previous = seed;
  for (const [index, size] of [65_536, 1024, 0].entries()) {
    assert.equal(verified.verifyChunk(previous, sha256('a'.repeat(size)), chunks[index]), true);
    previous = chunks[index];
  }
  assert.equal(verified.verifyChunk(seed, sha256('b'), chunks[0]), false);
  assert.equal(verified.verifyChunk(seed, sha256('b'), 'short'), false);
  assert.equal(verified.verifyTrailer(previous, sha256('x'), zeros), false);
});

test('accepts keys, headers and queries with any characters', async () => {
  for (const path of ['/', '/bucket/a%20b/%C3%A9%2F%2B+~!*', '/bucket//a/../b?prefix=a%2Fb+c&list-type=2&empty', "/b/it's(1)", '/b/@=$&,;:']) {
    const { headers } = sign({ method: 'GET', path, credentials, now, headers: { host: 'localhost', 'x-amz-meta-note': '  two   spaces ' } });
    assert.equal((await verify('GET', path, headers)).accessKeyId, 'TESTKEY', path);
  }
  // A header value reaches the server as one character per byte.
  const { headers } = sign({ method: 'PUT', path: '/b/k', credentials, now, headers: { host: 'localhost', 'x-amz-meta-name': 'é中' } });
  headers['x-amz-meta-name'] = Buffer.from('é中').toString('latin1');
  await verify('PUT', '/b/k', headers);
  const latin1 = sign({ method: 'PUT', path: '/b/k', credentials, now, headers: { host: 'localhost', 'x-amz-meta-name': 'é' } });
  await verify('PUT', '/b/k', latin1.headers);
});

test('takes only spaces and tabs in headers for white space', async () => {
  // Header values are bytes. In UTF-8, letters such as these have the byte that is a space without a break elsewhere.
  for (const text of ['voilà', 'Россия', ' two  spaces\tand a tab ', 'à', '\u3000']) {
    const value = Buffer.from(text).toString('latin1');
    const { headers } = sign({ method: 'PUT', path: '/bucket/key', headers: { host: 'localhost', 'x-amz-meta-text': value }, credentials, now });
    await verify('PUT', '/bucket/key', headers);
    const old = { host: 'localhost', date: new Date(now).toUTCString(), 'x-amz-meta-text': value };
    const authorization = `AWS ${credentials.accessKeyId}:${signV2(credentials.secretAccessKey, `PUT\n\n\n${old.date}\nx-amz-meta-text:${value.replace(/[ \t]+/gu, ' ').replace(/^ | $/gu, '')}\n/bucket/key`)}`;
    await verifyV2('PUT', '/bucket/key', { ...old, authorization });
  }
});

test('takes the time from the Date header when there is no other', async () => {
  const names = ['date', 'host'];
  const { headers } = sign({ method: 'GET', path: '/', credentials, now, headers: { host: 'localhost', date: new Date(now).toUTCString() }, signedHeaders: names });
  delete headers['x-amz-date'];
  await verify('GET', '/', headers);
  for (const date of [undefined, 'yesterday']) {
    await assert.rejects(verify('GET', '/', { ...headers, date }), { code: 'AccessDenied' });
  }
});

test('checks session tokens', async () => {
  const session = { ...credentials, sessionToken: 'temporary-token' };
  const { headers } = sign({ method: 'GET', path: '/', credentials: session, now, headers: { host: 'localhost' } });
  await verify('GET', '/', headers, { known: session });
  await assert.rejects(verify('GET', '/', headers), { code: 'InvalidToken' });
  await assert.rejects(verify('GET', '/', headers, { known: { ...session, sessionToken: 'other' } }), { code: 'InvalidToken' });
  const plain = sign({ method: 'GET', path: '/', credentials, now, headers: { host: 'localhost' } });
  await assert.rejects(verify('GET', '/', plain.headers, { known: session }), { code: 'InvalidToken' });
  const url = presign({ method: 'GET', path: '/', host: 'localhost', credentials: session, now });
  await verify('GET', url, { host: 'localhost' }, { known: session });
});

test('refuses requests that were changed after signing', async () => {
  const { headers } = sign({ method: 'PUT', path: '/b/k?tagging', credentials, now, headers: { host: 'localhost', 'x-amz-acl': 'private' }, body: 'x' });
  await verify('PUT', '/b/k?tagging', headers);
  const mismatch = { code: 'SignatureDoesNotMatch', status: 403 };
  await assert.rejects(verify('DELETE', '/b/k?tagging', headers), mismatch);
  await assert.rejects(verify('PUT', '/b/other?tagging', headers), mismatch);
  await assert.rejects(verify('PUT', '/b/k?acl', headers), mismatch);
  await assert.rejects(verify('PUT', '/b/k?tagging', { ...headers, 'x-amz-acl': 'public-read' }), mismatch);
  await assert.rejects(verify('PUT', '/b/k?tagging', { ...headers, 'x-amz-content-sha256': zeros }), mismatch);
  await assert.rejects(verify('PUT', '/b/k?tagging', headers, { known: { ...credentials, secretAccessKey: 'another-secret-key' } }), mismatch);
  await assert.rejects(verify('PUT', '/b/k?tagging', { ...headers, 'x-amz-grant-read': 'id=x' }), { code: 'AccessDenied', details: { HeadersNotSigned: 'x-amz-grant-read' } });
  await assert.rejects(verify('PUT', '/b/k?tagging', headers, { known: { accessKeyId: 'OTHER', secretAccessKey: 'x' } }), { code: 'InvalidAccessKeyId' });
});

test('refuses malformed authorization headers', async () => {
  const good = sign({ method: 'GET', path: '/', credentials, now, headers: { host: 'localhost' } }).headers;
  const scope = 'TESTKEY/20240101/us-east-1/s3/aws4_request';
  const names = 'host;x-amz-content-sha256;x-amz-date';
  const authorization = (credential = scope, signed = names, signature = zeros) => `AWS4-HMAC-SHA256 Credential=${credential},SignedHeaders=${signed},Signature=${signature}`;
  const reject = (changes, code, options) => assert.rejects(verify('GET', '/', { ...good, ...changes }, options), { code });
  for (const value of ['AWS4-HMAC-SHA256 broken', 'AWS4-HMAC-SHA256 A=1,A=2', 'AWS4-HMAC-SHA256 A=1', 'AWS4-HMAC-SHA512 x', authorization('bad-scope'), authorization(scope, ''),
    authorization('TESTKEY/20240101/other/s3/aws4_request'), authorization('TESTKEY/20240101/us-east-1/sts/aws4_request'), authorization('TESTKEY/20240102/us-east-1/s3/aws4_request'),
    authorization(scope, 'x-amz-date'), authorization(scope, 'Host;x-amz-date')]) await reject({ authorization: value }, 'AuthorizationHeaderMalformed');
  await reject({ authorization: 'Bearer token' }, 'InvalidArgument');
  await reject({ authorization: undefined }, 'InvalidArgument');
  await reject({ 'x-amz-content-sha256': 'unsupported' }, 'InvalidArgument');
  await reject({ 'x-amz-content-sha256': undefined }, 'InvalidRequest');
  await reject({ 'x-amz-date': '20240230T000000' }, 'AccessDenied');
  await reject({}, 'RequestTimeTooSkewed', { time: now + 900_001 });
  await reject({}, 'RequestTimeTooSkewed', { time: now - 60_001, clockSkewMs: 60_000 });
  await assert.rejects(verify('GET', '/?X-Amz-Algorithm=AWS4-HMAC-SHA256', good), { code: 'InvalidArgument', message: /Only one auth/u });
});

test('checks the limits of presigned URLs', async () => {
  const host = 'localhost';
  const url = (options) => presign({ method: 'GET', path: '/b/k?versionId=1', host, credentials, now, ...options });
  await verify('GET', url(), { host });
  await verify('GET', url({ expires: 604_800 }), { host }, { time: now + 604_799_000 });
  await verify('PUT', url({ method: 'PUT', headers: { 'x-amz-acl': 'private' } }), { host, 'x-amz-acl': 'private' });
  for (const expires of ['no', '-1', '604801']) await assert.rejects(verify('GET', url({ expires }), { host }), { code: 'AuthorizationQueryParametersError' });
  await assert.rejects(verify('GET', url({ expires: 0 }), { host }), { code: 'AccessDenied', message: /expired/u });
  await assert.rejects(verify('GET', url(), { host }, { time: now + 60_000 }), { code: 'AccessDenied', message: /expired/u });
  await assert.rejects(verify('GET', url(), { host }, { time: now - 900_001 }), { code: 'AccessDenied', message: /not yet valid/u });
  await assert.rejects(verify('GET', url().replace('SHA256', 'SHA512'), { host }), { code: 'AuthorizationQueryParametersError' });
  await assert.rejects(verify('GET', url().replace(/&X-Amz-Expires=\d+/u, ''), { host }), { code: 'AuthorizationQueryParametersError' });
  await assert.rejects(verify('GET', url().replace(/X-Amz-Date=\w+/u, 'X-Amz-Date=today'), { host }), { code: 'AuthorizationQueryParametersError' });
  await assert.rejects(verify('GET', url().replace('/b/k', '/b/other'), { host }), { code: 'SignatureDoesNotMatch' });
  await assert.rejects(verify('GET', url(), { host, 'x-amz-acl': 'private' }), { code: 'AccessDenied' });
});

test('checks the complete body for services other than S3', async () => {
  const service = (changes = {}) => verify('POST', '/', { ...signed, ...changes }, {}, ['sts'], { content: Buffer.from('Action=x') });
  const base = { host: 'localhost', 'x-amz-date': '20240101T000000Z' };
  const canonical = ['POST', '/', '', 'host:localhost\nx-amz-date:20240101T000000Z\n', 'host;x-amz-date', sha256('Action=x')].join('\n');
  const scope = '20240101/us-east-1/sts/aws4_request';
  const { createHmac } = await import('node:crypto');
  const signature = createHmac('sha256', signingKey(credentials.secretAccessKey, '20240101', 'us-east-1', 'sts'))
    .update(['AWS4-HMAC-SHA256', '20240101T000000Z', scope, sha256(canonical)].join('\n')).digest('hex');
  const signed = { ...base, authorization: `AWS4-HMAC-SHA256 Credential=TESTKEY/${scope},SignedHeaders=host;x-amz-date,Signature=${signature}` };
  assert.equal((await service()).service, 'sts');
  await assert.rejects(service({ 'x-amz-content-sha256': zeros }), { code: 'XAmzContentSHA256Mismatch' });
});

test('keeps a bounded number of derived keys', () => {
  const first = signingKey('secret', '20240101', 'us-east-1', 's3');
  assert.equal(signingKey('secret', '20240101', 'us-east-1', 's3'), first);
  for (let index = 0; index < 1100; index++) signingKey('secret' + index, '20240101', 'us-east-1', 's3');
  assert.notEqual(signingKey('secret', '20240101', 'us-east-1', 's3'), first);
  assert.deepEqual(signingKey('secret', '20240101', 'us-east-1', 's3'), first);
});

test('verifies Signature Version 2', async () => {
  const date = 'Tue, 27 Mar 2007 19:36:42 +0000';
  const time = Date.parse(date);
  const at = { time, known: example };
  // The example of the AWS documentation.
  await verifyV2('GET', '/photos/puppy.jpg', { host: 'awsexamplebucket1.us-west-1.s3.amazonaws.com', date, authorization: `AWS ${example.accessKeyId}:qgk2+6Sv9/oM7G3qLEjTH1a1l1g=` },
    at, 'awsexamplebucket1');
  const text = ['PUT', 'md5', 'text/plain', '', 'x-amz-date:' + date, 'x-amz-meta-a:1 2,3', '/bucket/k?acl&versionId=v'].join('\n');
  const headers = { 'content-md5': 'md5', 'content-type': 'text/plain', 'x-amz-date': date, 'x-amz-meta-a': ['1  2', '3'],
    authorization: `AWS ${example.accessKeyId}:${signV2(example.secretAccessKey, text)}` };
  const verified = await verifyV2('PUT', '/bucket/k?versionId=v&acl&other=1', headers, at);
  assert.deepEqual([verified.version, verified.type, verified.verifyChunk(), verified.verifyTrailer()], ['AWS', 'REST-HEADER', false, false]);
  await assert.rejects(verifyV2('PUT', '/bucket/k?versionId=w&acl', headers, at), { code: 'SignatureDoesNotMatch' });
  await assert.rejects(verifyV2('PUT', '/bucket/k', headers, { ...at, time: time + 900_001 }), { code: 'RequestTimeTooSkewed' });
  await assert.rejects(verifyV2('GET', '/', { authorization: `AWS ${example.accessKeyId}:x` }, at), { code: 'AccessDenied' });
  await assert.rejects(verifyV2('GET', '/', { authorization: 'AWS broken' }, at), { code: 'InvalidArgument' });
  const slash = `AWS ${example.accessKeyId}:${signV2(example.secretAccessKey, `GET\n\n\n${date}\n/bucket/`)}`;
  await verifyV2('GET', '/bucket', { date, authorization: slash }, at);
  const expires = String(time / 1000 + 60);
  const signature = encodeURIComponent(signV2(example.secretAccessKey, `GET\n\n\n${expires}\n/bucket/k`));
  const url = `/bucket/k?AWSAccessKeyId=${example.accessKeyId}&Expires=${expires}&Signature=${signature}`;
  assert.equal((await verifyV2('GET', url, {}, at)).type, 'REST-QUERY-STRING');
  await assert.rejects(verifyV2('GET', url, {}, { ...at, time: time + 61_000 }), { code: 'AccessDenied', message: /expired/u });
  await assert.rejects(verifyV2('GET', url.replace(expires, 'soon'), {}, at), { code: 'AccessDenied' });
});

test('tells the signature versions apart', () => {
  const kinds = (path, headers = {}) => [isSignatureV2, isSignatureV4].map((is) => is(parseRequestTarget(path), RequestHeaders.from(headers)));
  assert.deepEqual(kinds('/'), [false, false]);
  assert.deepEqual(kinds('/', { authorization: 'AWS a:b' }), [true, false]);
  assert.deepEqual(kinds('/', { authorization: 'AWS4-HMAC-SHA256 x' }), [false, true]);
  assert.deepEqual(kinds('/?AWSAccessKeyId=a&Signature=b'), [true, false]);
  assert.deepEqual(kinds('/?X-Amz-Algorithm=a'), [false, true]);
  assert.equal(createHash('sha256').digest('hex'), emptySha256);
});
