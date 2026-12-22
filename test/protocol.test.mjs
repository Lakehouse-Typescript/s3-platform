import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createStaticAuthenticator } from '../dist/auth/static.js';
import { compareKeys, integerQuery, validateBucket, validateKey } from '../dist/http/validation.js';
import { byteRange, readConditions, writeConditions, assertWriteConditions } from '../dist/protocol/conditions.js';
import { canonicalQuery, objectLocation, parseRequestTarget, queryValue, requestHeader } from '../dist/protocol/request.js';
import { childText, parseXml } from '../dist/protocol/xml-input.js';

const code = (expected) => (error) => error.code === expected;
const target = parseRequestTarget;
const xml = (text, root = 'Root') => parseXml(Buffer.from(text), root);
const info = { etag: 'abc', lastModified: Date.parse('2024-01-01T00:00:00.123Z') };

test('validates request targets, duplicate parameters and headers', () => {
  for (const path of ['relative', '/a#b', '/a\nb', '/' + 'a'.repeat(16_384), '/bad%xx', '/a?x=%zz']) {
    assert.throws(() => target(path), code('InvalidArgument'));
  }
  const parsed = target('/bucket/a%20b?z=2&z=1&a=+&empty');
  assert.equal(canonicalQuery(parsed), 'a=%2B&empty=&z=1&z=2');
  assert.throws(() => queryValue(parsed, 'z'), code('InvalidArgument'));
  assert.equal(queryValue(parsed, 'absent'), undefined);
  assert.equal(requestHeader({ A: ['value'], missing: undefined }, 'a'), 'value');
  assert.throws(() => requestHeader({ a: 'one', A: 'two' }, 'a'), code('InvalidRequest'));
  assert.deepEqual(objectLocation(target('/'), 'localhost'), {});
  assert.deepEqual(objectLocation(target('/bucket'), 'localhost'), { bucket: 'bucket' });
  assert.deepEqual(objectLocation(target('/'), 'bucket.s3.example.test:9000', '.s3.example.test'), { bucket: 'bucket' });
  assert.deepEqual(objectLocation(target('/a%20b'), 'bucket.s3.example.test', 's3.example.test'), { bucket: 'bucket', key: 'a b' });
});

test('validates bucket names, keys and numeric listing parameters', () => {
  for (const bucket of ['ab', 'A-b', 'a..b', 'a.-b', 'a-.b', '127.0.0.1', 'xn--test', 'test-s3alias', 'a'.repeat(64)]) {
    assert.throws(() => validateBucket(bucket), code('InvalidArgument'));
  }
  validateBucket('valid.bucket');
  assert.throws(() => validateKey(''), code('InvalidArgument'));
  assert.throws(() => validateKey('é'.repeat(513)), code('InvalidArgument'));
  validateKey('é'.repeat(512));
  assert.equal(integerQuery(target('/'), 'max', 4, 10), 4);
  assert.equal(integerQuery(target('/?max=20'), 'max', 4, 10), 10);
  for (const value of ['-1', 'x', '999999999999999999999']) {
    assert.throws(() => integerQuery(target('/?max=' + value), 'max', 4, 10), code('InvalidArgument'));
  }
  assert.ok(compareKeys('a', 'é') < 0);
});

test('evaluates conditional requests and byte ranges', () => {
  for (const headers of [{ 'if-none-match': 'other' }, { 'if-match': '"abc' }, { 'if-match': 'abc"' }]) {
    assert.throws(() => writeConditions(headers), code('InvalidArgument'));
  }
  assert.throws(() => writeConditions({ 'if-none-match': '*' }, true), code('InvalidArgument'));
  assert.throws(() => writeConditions({ 'if-match': 'abc', 'if-none-match': '*' }), code('InvalidRequest'));
  assert.deepEqual(writeConditions({ 'if-match': '"abc"' }), { ifMatch: '"abc"' });
  assertWriteConditions(info, { ifMatch: '*' });
  assert.throws(() => assertWriteConditions(undefined, { ifMatch: '*' }), code('NoSuchKey'));
  assert.throws(() => assertWriteConditions(info, { ifMatch: 'other' }), code('PreconditionFailed'));
  assert.throws(() => assertWriteConditions(info, { ifNoneMatch: '*' }), code('PreconditionFailed'));
  assert.throws(() => assertWriteConditions(undefined, { ifNoneMatch: '*' }, true), code('InvalidArgument'));
  assert.equal(readConditions(info, { 'if-none-match': 'W/"abc"' }), true);
  assert.equal(readConditions(info, { 'if-none-match': '*' }), true);
  assert.equal(readConditions(info, { 'if-modified-since': 'Tue, 02 Jan 2024 00:00:00 GMT' }), true);
  assert.equal(readConditions(info, { 'if-modified-since': 'Sun, 31 Dec 2023 00:00:00 GMT' }), false);
  assert.throws(() => readConditions(info, { 'if-match': 'other' }), code('PreconditionFailed'));
  assert.throws(() => readConditions(info, { 'if-unmodified-since': 'Sun, 31 Dec 2023 00:00:00 GMT' }), code('PreconditionFailed'));
  assert.equal(readConditions(info, { 'if-match': 'abc', 'if-unmodified-since': 'Sun, 31 Dec 2023 00:00:00 GMT' }), false);
  assert.deepEqual(byteRange('bytes=2-4', 10), { start: 2, end: 5 });
  assert.deepEqual(byteRange('bytes=2-', 10), { start: 2, end: 10 });
  assert.deepEqual(byteRange('bytes=-20', 10), { start: 0, end: 10 });
  for (const [range, size] of [['bad', 10], ['bytes=-', 10], ['bytes=0-', 0], ['bytes=-0', 10],
    ['bytes=10-', 10], ['bytes=5-2', 10], ['bytes=999999999999999999-', 10]]) {
    assert.throws(() => byteRange(range, size), code('InvalidRange'));
  }
});

test('rejects malformed and ambiguous XML', () => {
  for (const source of ['<!DOCTYPE Root><Root/>', '<!ENTITY x "y"><Root/>', '<Other/>', '<Root><x></Root>', '']) {
    assert.throws(() => xml(source), code('MalformedXML'));
  }
  const root = xml('<Root><Value>hello</Value><Twice/><Twice/><Nested><Child/></Nested></Root>');
  assert.equal(childText(root, 'Value', true), 'hello');
  assert.equal(childText(root, 'Missing'), undefined);
  for (const [name, required] of [['Twice', false], ['Missing', true], ['Nested', false]]) {
    assert.throws(() => childText(root, name, required), code('MalformedXML'));
  }
});

test('validates access keys and enforces bucket and prefix grants', () => {
  const key = { accessKeyId: 'TESTKEY', secretAccessKey: 'long-test-secret-1234', sessionToken: 'session',
    grants: [{ bucket: 'bucket', prefix: 'team/', actions: ['s3:GetObject', 's3:ListBucket'] }] };
  for (const keys of [[], null, [null], [{ ...key, accessKeyId: '!' }], [{ ...key, secretAccessKey: 'short' }],
    [{ ...key, sessionToken: '' }], [key, key], [{ ...key, grants: [] }], [{ ...key, grants: [null] }],
    [{ ...key, grants: [{ bucket: 'bucket', actions: ['unknown'] }] }],
    [{ ...key, grants: [{ bucket: 'bucket', prefix: 1, actions: ['*'] }] }]]) {
    assert.throws(() => createStaticAuthenticator(keys), TypeError);
  }
  const auth = createStaticAuthenticator([key]);
  assert.deepEqual(auth.resolveCredential('TESTKEY'), { secretAccessKey: key.secretAccessKey, sessionToken: 'session' });
  assert.equal(auth.resolveCredential('missing'), undefined);
  const request = { accessKeyId: 'TESTKEY', action: 's3:GetObject', bucket: 'bucket', key: 'team/a' };
  assert.equal(auth.authorize(request), true);
  for (const change of [{ key: 'other/a' }, { bucket: 'other' }, { action: 's3:PutObject' }, { accessKeyId: 'missing' },
    { bucket: undefined }, { key: undefined }, { key: undefined, prefix: 'other/' }]) {
    assert.equal(auth.authorize({ ...request, ...change }), false);
  }
  assert.equal(auth.authorize({ ...request, action: 's3:ListBucket', key: undefined, prefix: 'team/sub/' }), true);
  const admin = createStaticAuthenticator([{ ...key, sessionToken: undefined, grants: [{ bucket: '*', actions: ['*'] }] }]);
  assert.equal(admin.authorize({ accessKeyId: 'TESTKEY', action: 's3:ListAllMyBuckets' }), true);
  assert.deepEqual(admin.resolveCredential('TESTKEY'), { secretAccessKey: key.secretAccessKey });
});

test('normalizes absent header values and identical query pairs', () => {
  assert.equal(requestHeader({ host: undefined }, 'host'), undefined);
  assert.equal(canonicalQuery(target('/?a=1&a=1')), 'a=1&a=1');
  assert.equal(canonicalQuery(target('/?a=1&a=2')), 'a=1&a=2');
  const root = xml('<Root><Empty/></Root>');
  const empty = root.firstChild;
  Object.defineProperty(empty, 'textContent', { value: null });
  assert.equal(childText(root, 'Empty'), '');
});
