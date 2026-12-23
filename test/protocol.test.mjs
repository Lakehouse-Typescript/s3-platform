import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertNoMarker, assertWriteConditions, byteRange, copyRange, hasConditions, parseDeleteConditions, readConditions, writeConditions } from '../dist/protocol/conditions.js';
import { S3Error, isS3ErrorCode } from '../dist/protocol/errors.js';
import { readFormUpload } from '../dist/protocol/form-data.js';
import { awsEncode, canonicalPath, canonicalQuery, listingEncode, objectLocation, parseRequestTarget, queryValue, RequestHeaders } from '../dist/protocol/request.js';
import { xmlDocument, xmlElement, xmlOptional, xmlText } from '../dist/protocol/xml.js';
import { childBoolean, childElement, childElements, childInteger, childText, parseXml } from '../dist/protocol/xml-input.js';

const xml = (source, root = 'A') => parseXml(Buffer.from(source), root);
const malformed = { code: 'MalformedXML', status: 400 };
const headers = (values) => RequestHeaders.from(values);

test('parses request targets without changing the key', () => {
  const target = parseRequestTarget('/bucket/a%2Fb//../c+d?prefix=x+y%2B&uploads&empty=&&name=a=b');
  assert.equal(target.path, '/bucket/a%2Fb//../c+d');
  assert.deepEqual(target.query, [{ name: 'prefix', value: 'x y+' }, { name: 'uploads', value: '' }, { name: 'empty', value: '' }, { name: 'name', value: 'a=b' }]);
  assert.deepEqual(objectLocation(target, 'localhost'), { bucket: 'bucket', key: 'a/b//../c+d' });
  assert.equal(parseRequestTarget('http://host:80/bucket?x').path, '/bucket');
  assert.equal(parseRequestTarget('http://host').path, '/');
  assert.deepEqual(parseRequestTarget('http://host?list-type=2'), { path: '/', query: [{ name: 'list-type', value: '2' }] });
  for (const path of ['bucket', '/%zz', '/a\0b', '/a#b', '/?x=%', '/' + 'a'.repeat(16_384), '/%ff']) {
    assert.throws(() => parseRequestTarget(path), { code: 'InvalidURI' }, path.slice(0, 20));
  }
  assert.throws(() => queryValue(parseRequestTarget('/?a=1&a=1'), 'a'), { code: 'InvalidArgument', message: /Duplicate/u });
});

test('finds the bucket in the path or in the host name', () => {
  const at = (path, host, suffixes = ['s3.example.com']) => objectLocation(parseRequestTarget(path), host, suffixes);
  assert.deepEqual(at('/', 'localhost'), {});
  assert.deepEqual(at('/bucket', 'localhost'), { bucket: 'bucket' });
  assert.deepEqual(at('/bucket/', 'localhost'), { bucket: 'bucket' });
  assert.deepEqual(at('/k/%C3%A9', 'My.Bucket.S3.example.com:9000'), { bucket: 'my.bucket', key: 'k/é', virtualHost: true });
  assert.deepEqual(at('/', 'bucket.s3.example.com'), { bucket: 'bucket', virtualHost: true });
  assert.deepEqual(at('/bucket/key', 's3.example.com'), { bucket: 'bucket', key: 'key' });
});

test('encodes paths and queries as signatures need them', () => {
  assert.equal(awsEncode("a b!'()*~é"), 'a%20b%21%27%28%29%2A~%C3%A9');
  assert.equal(listingEncode('a/b c'), 'a/b%20c');
  assert.equal(canonicalPath('/a+b/%2F/c'), '/a%2Bb/%2F/c');
  assert.equal(canonicalQuery(parseRequestTarget('/?b=2&a=2&a=1&c&X-Amz-Signature=x'), true), 'a=1&a=2&b=2&c=');
  assert.match(canonicalQuery(parseRequestTarget('/?a=1&X-Amz-Signature=x')), /Signature/u);
});

test('keeps repeated headers and refuses contradicting ones', () => {
  const values = RequestHeaders.fromRaw(['Host', 'a', 'X-Tag', '1', 'x-tag', '2', 'x-same', 'v', 'X-Same', 'v']);
  assert.equal(values.get('host'), 'a');
  assert.deepEqual(values.all('x-tag'), ['1', '2']);
  assert.equal(values.get('x-same'), 'v');
  assert.throws(() => values.get('x-tag'), { code: 'InvalidRequest' });
  assert.equal(values.get('missing'), undefined);
  assert.equal(values.has('x-tag'), true);
  assert.deepEqual(headers({ one: ['1', '2'], none: undefined }).all('one'), ['1', '2']);
});

test('writes XML that every parser accepts', () => {
  assert.equal(xmlText('plain'), 'plain');
  assert.equal(xmlText('<a & "b">\'\r\u0001\uFFFE'), '&lt;a &amp; &quot;b&quot;&gt;&apos;&#13;\uFFFD\uFFFD');
  assert.equal(xmlElement('A', true) + xmlElement('B', 3) + xmlOptional('C', undefined) + xmlOptional('D', 'x'), '<A>true</A><B>3</B><D>x</D>');
  assert.equal(xmlDocument('R', '', 'urn:x'), '<?xml version="1.0" encoding="UTF-8"?>\n<R xmlns="urn:x"></R>');
});

test('reads XML documents', () => {
  const root = xml('\ufeff<?xml version="1.0"?>\n<!-- c --><s:A xmlns:s="urn" b=\'1 &lt; 2\'><s:B> x&#x41;&#66;&amp; </s:B><C><![CDATA[<raw> &]]></C><D/><E>true</E><F> 12 </F></s:A>\n');
  assert.equal(root.name, 'A');
  assert.equal(root.attributes.b, '1 < 2');
  assert.equal(childText(root, 'B'), ' xAB& ');
  assert.equal(childText(root, 'C'), '<raw> &');
  assert.equal(childText(root, 'D', true), '');
  assert.equal(childBoolean(root, 'E'), true);
  assert.equal(childInteger(root, 'F'), 12);
  assert.equal(childText(root, 'missing') ?? childInteger(root, 'missing') ?? childBoolean(root, 'missing') ?? childElement(root, 'missing'), undefined);
  assert.deepEqual(childElements(root, 'missing'), []);
});

test('refuses malformed and dangerous XML', () => {
  for (const source of [
    '', 'text', '<A>', '</A>', '<A></B>', '<A></A><A></A>', '<A></A>text', '<B/>', '<A', '<A b>', '<A b="1" b="2"/>', '<A b="<"/>', '<A>&unknown;</A>', '<A>& </A>',
    '<A>&#0;</A>', '<A>&#xD800;</A>', '<A>&#x110000;</A>', '<!DOCTYPE A [<!ENTITY x "y">]><A>&x;</A>', '<A><!-- </A>', '<A><![CDATA[ </A>', '<![CDATA[x]]><A/>',
    '<?xml <A/>', '<A></A b>', '<A></A/>', '<A b="&bad;"/>', '<A>'.repeat(33) + '</A>'.repeat(33), '< A/>',
  ]) assert.throws(() => xml(source), malformed, source.slice(0, 40));
  assert.throws(() => parseXml(Buffer.from([0x3c, 0x41, 0x3e, 0xff]), 'A'), malformed);
  const root = xml('<A><B>x</B><B>y</B><C><D/></C><E>maybe</E><F>1.5</F></A>');
  assert.throws(() => childText(root, 'B'), malformed);
  assert.throws(() => childText(root, 'C'), malformed);
  assert.throws(() => childText(root, 'missing', true), malformed);
  assert.throws(() => childBoolean(root, 'E'), malformed);
  assert.throws(() => childInteger(root, 'F'), malformed);
});

test('evaluates write and delete conditions', () => {
  const current = { etag: 'abc', lastModified: 1_700_000_000_500, size: 3 };
  const failed = { code: 'PreconditionFailed', status: 412 };
  assertWriteConditions(undefined, { ifNoneMatch: '*' });
  assertWriteConditions(undefined, { ifSize: 3 });
  assertWriteConditions(current, { ifMatch: '"abc"' });
  assertWriteConditions(current, { ifMatch: '*', ifSize: 3, ifLastModified: 1_700_000_000_000 });
  assertWriteConditions(current, { ifNoneMatch: '"other"' });
  assert.throws(() => assertWriteConditions(undefined, { ifMatch: '"abc"' }), { code: 'NoSuchKey' });
  for (const conditions of [{ ifNoneMatch: '*' }, { ifNoneMatch: '"abc"' }, { ifMatch: '"x"' }, { ifSize: 4 }, { ifLastModified: 1_600_000_000_000 }]) {
    assert.throws(() => assertWriteConditions(current, conditions), failed);
    assert.throws(() => assertNoMarker(conditions), failed);
  }
  assertNoMarker({});
  assert.deepEqual(writeConditions(headers({ 'if-match': 'a' })), { ifMatch: 'a' });
  assert.throws(() => writeConditions(headers({ 'if-match': 'a', 'if-none-match': '*' })), { code: 'NotImplemented' });
  assert.deepEqual(parseDeleteConditions('a', '2024-01-01T00:00:00Z', '5'), { ifMatch: 'a', ifLastModified: Date.UTC(2024, 0, 1), ifSize: 5 });
  assert.throws(() => parseDeleteConditions(undefined, 'soon'), { code: 'InvalidArgument' });
  assert.throws(() => parseDeleteConditions(undefined, undefined, '-1'), { code: 'InvalidArgument' });
  assert.equal(hasConditions({}), false);
});

test('evaluates read conditions in the order HTTP defines', () => {
  const info = { etag: 'abc', lastModified: Date.UTC(2024, 0, 1, 0, 0, 0, 900) };
  const at = (hours) => new Date(Date.UTC(2024, 0, 1, hours)).toUTCString();
  const read = (values) => readConditions(info, headers(values));
  assert.equal(read({}), false);
  assert.equal(read({ 'if-none-match': 'W/"abc"' }), true);
  assert.equal(read({ 'if-none-match': '"x", "abc"' }), true);
  assert.equal(read({ 'if-none-match': '"x"', 'if-modified-since': at(1) }), false);
  assert.equal(read({ 'if-modified-since': at(0) }), true);
  assert.equal(read({ 'if-modified-since': at(-1) }), false);
  assert.equal(read({ 'if-modified-since': 'never' }), false);
  assert.equal(read({ 'if-match': '"abc"', 'if-unmodified-since': at(-1) }), false);
  assert.throws(() => read({ 'if-match': '"x"' }), { code: 'PreconditionFailed' });
  assert.throws(() => read({ 'if-unmodified-since': at(-1) }), { code: 'PreconditionFailed' });
});

test('parses byte ranges', () => {
  assert.deepEqual(byteRange('bytes=0-3', 10), { start: 0, end: 4 });
  assert.deepEqual(byteRange('bytes=5-', 10), { start: 5, end: 10 });
  assert.deepEqual(byteRange('bytes=5-99', 10), { start: 5, end: 10 });
  assert.deepEqual(byteRange('bytes=-3', 10), { start: 7, end: 10 });
  assert.deepEqual(byteRange('bytes=-30', 10), { start: 0, end: 10 });
  for (const value of ['bytes=-', 'items=0-1', 'bytes=3-1', 'bytes=0-1,3-4']) assert.equal(byteRange(value, 10), undefined, value);
  for (const [value, size] of [['bytes=10-', 10], ['bytes=-0', 10], ['bytes=-1', 0], ['bytes=0-', 0]]) {
    assert.throws(() => byteRange(value, size), { code: 'InvalidRange', status: 416, headers: { 'content-range': `bytes */${size}` } });
  }
  assert.deepEqual(copyRange('bytes=2-4', 5), { start: 2, end: 5 });
  assert.throws(() => copyRange('bytes=2-5', 5), { code: 'InvalidRange' });
  for (const value of ['bytes=2-', 'bytes=3-2', '2-3']) assert.throws(() => copyRange(value, 5), { code: 'InvalidArgument' });
});

test('describes errors', () => {
  const error = new S3Error('NoSuchKey', 'gone', { details: { Key: 'a' }, cause: 'reason' });
  assert.deepEqual([error.name, error.code, error.status, error.details.Key, error.cause], ['S3Error', 'NoSuchKey', 404, 'a', 'reason']);
  assert.equal(isS3ErrorCode('NoSuchKey'), true);
  assert.equal(isS3ErrorCode('toString'), false);
});

async function form(source, size = 7, type = 'multipart/form-data; boundary=XX', limit) {
  const bytes = Buffer.from(source);
  const chunks = (async function* () { for (let at = 0; at < bytes.length; at += size) yield bytes.subarray(at, at + size); })();
  const upload = await readFormUpload(chunks, type, limit);
  const data = [];
  for await (const chunk of upload.file) data.push(chunk);
  return { ...upload, file: Buffer.concat(data).toString() };
}
const part = (disposition, value, extra = '') => `--XX\r\nContent-Disposition: form-data; ${disposition}\r\n${extra}\r\n${value}\r\n`;

test('reads HTML form uploads in chunks of any size', async () => {
  const source = part('name="key"', 'a/${filename}') + part('name=policy', 'line\r\n--X') +
    part('name="file"; filename="C:\\\\dir\\"%22.txt"', 'data\r\n--X\r\n--not', 'Content-Type: text/plain\r\n') + '--XX\r\nignored\r\n--XX--\r\n';
  for (const size of [1, 2, 3, 7, 64, 10_000]) {
    const upload = await form(source, size);
    assert.deepEqual(upload.fields, [['key', 'a/${filename}'], ['policy', 'line\r\n--X']]);
    assert.equal(upload.fileName, 'C:\\dir"".txt');
    assert.equal(upload.fileType, 'text/plain');
    assert.equal(upload.file, 'data\r\n--X\r\n--not');
  }
  assert.equal((await form(part('name="file"', '') + '--XX--', 5, 'multipart/form-data; boundary="XX"')).file, '');
});

test('refuses malformed forms', async () => {
  const bad = { code: 'MalformedPOSTRequest' };
  await assert.rejects(form('--XX', 7, 'multipart/form-data'), bad);
  await assert.rejects(form('preamble--XX\r\n'), bad);
  await assert.rejects(form('--XX\r\nno colon\r\n\r\n'), bad);
  await assert.rejects(form('--XX\r\nContent-Type: a\r\n\r\n'), bad);
  await assert.rejects(form(part('nothing=1', 'x')), bad);
  await assert.rejects(form('--XX\r\nContent-Disp'), bad);
  await assert.rejects(form(part('name="key"', 'x') + '--XX--\r\n'), { code: 'InvalidArgument', message: /exactly one file/u });
  await assert.rejects(form(part('name="key"', 'x'.repeat(100)), 7, undefined, 50), { code: 'MaxPostPreDataLengthExceededError' });
  await assert.rejects(form('--XX\r\nContent-Disposition: form-data; name="file"\r\n\r\ndata'), { code: 'IncompleteBody' });
});
