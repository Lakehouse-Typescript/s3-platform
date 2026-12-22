import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { test } from 'node:test';
import { bucketLocation, createBucket, deleteBucket, headBucket, listObjects } from '../dist/http/buckets.js';
import {
  checkUnsupportedObjectOptions, checkUnsupportedRequestOptions, headerOrQuery, objectMetadata,
  requestedChecksum, requestedChecksumType, suppliedChecksum,
} from '../dist/http/context.js';
import { deleteObjects } from '../dist/http/delete-objects.js';
import { completeMultipart, initiateMultipart, listMultipart, uploadPart } from '../dist/http/multipart.js';
import { copySource, deleteObject, putObject, readObject } from '../dist/http/objects.js';
import { parseRequestTarget } from '../dist/protocol/request.js';
import { S3Error } from '../dist/protocol/errors.js';

class Response extends Writable {
  headers = {};
  chunks = [];
  setHeader(name, value) { this.headers[name] = value; }
  writeHead(status, headers = {}) { this.status = status; Object.assign(this.headers, headers); return this; }
  _write(chunk, _encoding, done) { this.chunks.push(Buffer.from(chunk)); done(); }
  get text() { return Buffer.concat(this.chunks).toString(); }
}

function context({ path = '/', headers = {}, body = '', store = {}, authorize = () => true, region = 'us-east-1', method = 'GET' } = {}) {
  const request = Readable.from([Buffer.from(body)]);
  request.method = method;
  request.socket = {};
  const response = new Response();
  return { request, response, headers, target: parseRequestTarget(path), store, authorize, region, ownerId: 'owner',
    signature: { accessKeyId: 'key', payloadHash: 'UNSIGNED-PAYLOAD', seedSignature: '' } };
}

const rejects = (promise, code) => assert.rejects(promise, { code });
const object = (key) => ({ key, etag: 'a'.repeat(32), size: 1, lastModified: 0, userMetadata: {},
  checksums: { crc32: 'AAAAAA==' }, checksumType: 'FULL_OBJECT' });
const upload = (key, uploadId) => ({ key, uploadId, initiatedAt: 0, userMetadata: {} });
const stream = (items) => async function* () { yield* items; };

test('handles bucket lifecycle and region configuration', async () => {
  const calls = [];
  const store = { createBucket: async (b) => calls.push('create:' + b), headBucket: async (b) => calls.push('head:' + b),
    deleteBucket: async (b) => calls.push('delete:' + b) };
  const config = (region) => `<CreateBucketConfiguration><LocationConstraint>${region}</LocationConstraint></CreateBucketConfiguration>`;
  const create = context({ store, body: config('eu-west-1'), region: 'eu-west-1' });
  await createBucket(create, 'bucket');
  assert.equal(create.response.headers.location, '/bucket');
  await rejects(createBucket(context({ store, body: config('wrong') }), 'bucket'), 'InvalidRequest');
  const head = context({ store });
  await headBucket(head, 'bucket');
  assert.equal(head.response.headers['x-amz-bucket-region'], 'us-east-1');
  const location = context({ store, region: 'eu-west-1' });
  await bucketLocation(location, 'bucket');
  assert.match(location.response.text, /eu-west-1/u);
  await deleteBucket(context({ store }), 'bucket');
  assert.deepEqual(calls, ['create:bucket', 'head:bucket', 'head:bucket', 'delete:bucket']);
});

test('lists objects with markers, encoding, owners and invalid cursors', async () => {
  const items = ['a/one', 'a/two', 'b/one', 'c é', 'd'].map(object);
  const store = { headBucket: async () => {}, listObjects: () => stream(items)() };
  const v1 = context({ store, path: '/?delimiter=%2F&max-keys=2&encoding-type=url' });
  await listObjects(v1, 'bucket');
  assert.match(v1.response.text, /NextMarker>[^<]+/u);
  assert.match(v1.response.text, /CommonPrefixes/u);
  const v2 = context({ store, path: '/?list-type=2&fetch-owner=true&start-after=b%2Fone&encoding-type=url' });
  await listObjects(v2, 'bucket');
  assert.match(v2.response.text, /c%20%C3%A9/u);
  assert.match(v2.response.text, /<Owner>/u);
  assert.match(v2.response.text, /StartAfter/u);
  const page = context({ store, path: '/?list-type=2&max-keys=1' });
  await listObjects(page, 'bucket');
  const token = /<NextContinuationToken>([^<]+)/u.exec(page.response.text)[1];
  const next = context({ store, path: '/?list-type=2&continuation-token=' + token });
  await listObjects(next, 'bucket');
  assert.match(next.response.text, /ContinuationToken/u);
  for (const path of ['/?list-type=3', '/?encoding-type=other', '/?fetch-owner=maybe', '/?start-after=x',
    '/?list-type=2&continuation-token=!', '/?list-type=2&continuation-token=bnVsbA',
    '/?list-type=2&continuation-token=' + Buffer.from('{"bucket":"other"}').toString('base64url')]) {
    await rejects(listObjects(context({ store, path }), 'bucket'), 'InvalidArgument');
  }
  const filtered = context({ store, path: '/?prefix=c' });
  await listObjects(filtered, 'bucket');
  assert.match(filtered.response.text, /c é/u);
});

test('validates checksums, metadata and unsupported options', () => {
  const withHeaders = (headers, path = '/') => context({ headers, path });
  assert.equal(headerOrQuery(withHeaders({ a: '1' }, '/?a=1'), 'a'), '1');
  assert.throws(() => headerOrQuery(withHeaders({ a: '1' }, '/?a=2'), 'a'), { code: 'InvalidRequest' });
  assert.throws(() => headerOrQuery(withHeaders({}, '/?a=1&a=1'), 'a'), { code: 'InvalidRequest' });
  assert.throws(() => requestedChecksum(withHeaders({ 'x-amz-sdk-checksum-algorithm': 'other' })), { code: 'NotImplemented' });
  assert.throws(() => requestedChecksum(withHeaders({ 'x-amz-checksum-crc32': 'a', 'x-amz-checksum-sha256': 'b' })), { code: 'InvalidRequest' });
  assert.throws(() => requestedChecksumType(withHeaders({ 'x-amz-checksum-type': 'BAD' })), { code: 'InvalidArgument' });
  assert.deepEqual(suppliedChecksum(withHeaders({ 'x-amz-checksum-sha256': 'abc' })), { algorithm: 'sha256', value: 'abc' });
  assert.equal(suppliedChecksum(withHeaders({ 'x-amz-sdk-checksum-algorithm': 'SHA256' })), undefined);
  const metadata = objectMetadata(withHeaders({ 'x-amz-meta-one': '1', 'content-encoding': 'gzip, aws-chunked',
    'content-type': 'text/plain' }, '/?x-amz-meta-two=2'));
  assert.deepEqual({ ...metadata.userMetadata }, { one: '1', two: '2' });
  assert.equal(metadata.contentEncoding, 'gzip');
  assert.equal(metadata.contentType, 'text/plain');
  for (const [headers, path] of [[{ 'x-amz-meta-': 'x' }, '/'], [{ 'x-amz-meta-a': 'x\n' }, '/'],
    [{ 'x-amz-meta-a': 'x' }, '/?x-amz-meta-a=y'], [{ 'x-amz-meta-a': 'x'.repeat(2049) }, '/']]) {
    assert.throws(() => objectMetadata(withHeaders(headers, path)), (error) => ['InvalidArgument', 'InvalidRequest'].includes(error.code));
  }
  for (const headers of [{ 'x-amz-acl': 'public-read' }, { 'x-amz-storage-class': 'GLACIER' }, { 'x-amz-tagging': 'a=b' }]) {
    assert.throws(() => checkUnsupportedObjectOptions(withHeaders(headers)), { code: 'NotImplemented' });
  }
  checkUnsupportedObjectOptions(withHeaders({ 'x-amz-acl': 'private', 'x-amz-storage-class': 'STANDARD' }));
  assert.throws(() => checkUnsupportedRequestOptions(withHeaders({ 'x-amz-request-payer': 'requester' })), { code: 'NotImplemented' });
});

test('reports per-object deletion errors and enforces conditional access', async () => {
  const store = { deleteObject: async () => {} };
  const body = `<Delete><Object><Key>a</Key></Object><Object><Key>b</Key><VersionId>v</VersionId></Object>` +
    `<Object><Key>c</Key><ETag>wrong</ETag></Object><Object><Key>d</Key><ETag>*</ETag></Object></Delete>`;
  const result = context({ store, body, authorize: ({ key }) => key !== 'c' });
  await deleteObjects(result, 'bucket');
  assert.match(result.response.text, /NotImplemented/u);
  assert.match(result.response.text, /AccessDenied/u);
  assert.match(result.response.text, /<Deleted><Key>d<\/Key>/u);
  const quiet = context({ store, body: '<Delete><Object><Key>a</Key></Object><Quiet>true</Quiet></Delete>' });
  await deleteObjects(quiet, 'bucket');
  assert.doesNotMatch(quiet.response.text, /<Deleted>/u);
  await rejects(deleteObjects(context({ store, body: '<Delete/>' }), 'bucket'), 'InvalidRequest');
  await rejects(deleteObjects(context({ store, body: '<Delete><Object><Key>a</Key></Object><Quiet>x</Quiet></Delete>' }), 'bucket'), 'MalformedXML');
  await rejects(deleteObjects(context({ store: { deleteObject: async () => { throw new S3Error('NoSuchBucket', 'missing'); } },
    body: '<Delete><Object><Key>a</Key></Object></Delete>' }), 'bucket'), 'NoSuchBucket');
  await assert.rejects(deleteObjects(context({ store: { deleteObject: async () => { throw new Error('disk'); } },
    body: '<Delete><Object><Key>a</Key></Object></Delete>' }), 'bucket'), /disk/u);
});

test('validates copy sources, metadata directives and response headers', async () => {
  let closed = 0;
  const store = { openObject: async () => ({ info: object('a'), read: () => stream([Buffer.from('a')])(), close: async () => { closed++; } }) };
  for (const [source, code] of [['', 'InvalidArgument'], ['bucket', 'InvalidArgument'], ['bucket/a?versionId=1', 'NotImplemented']]) {
    await rejects(copySource(context({ store, headers: { 'x-amz-copy-source': source } })), code);
  }
  await rejects(copySource(context({ store, headers: { 'x-amz-copy-source': '/bucket/a', 'x-amz-copy-source-if-none-match': '*' } })), 'PreconditionFailed');
  assert.equal(closed, 1);
  await rejects(putObject(context({ store, headers: { 'x-amz-copy-source': 'bucket/a', 'x-amz-metadata-directive': 'bad' } }), 'bucket', 'b'), 'InvalidArgument');
  await rejects(readObject(context({ store, path: '/?response-content-type=bad%0D%0Aheader' }), 'bucket', 'a'), 'InvalidArgument');
  assert.equal(closed, 2);
  await rejects(deleteObject(context({ store, headers: { 'if-match': 'abc' }, authorize: ({ action }) => action !== 's3:GetObject' }), 'bucket', 'a'), 'AccessDenied');
});

test('validates multipart requests and paginates uploads', async () => {
  const store = { headBucket: async () => {}, listMultipartUploads: () => stream([
    upload('a/one', '1'), upload('a/two', '2'), upload('b', '1'), upload('b', '2'), upload('c', '1'),
  ])() };
  const listing = context({ store, path: '/?uploads&delimiter=%2F&max-uploads=1&encoding-type=url' });
  await listMultipart(listing, 'bucket');
  assert.match(listing.response.text, /NextKeyMarker>a%2F/u);
  const marked = context({ store, path: '/?uploads&key-marker=b&upload-id-marker=1&max-uploads=1' });
  await listMultipart(marked, 'bucket');
  assert.match(marked.response.text, /NextUploadIdMarker>2/u);
  await rejects(listMultipart(context({ store, path: '/?uploads&encoding-type=bad' }), 'bucket'), 'InvalidArgument');
  await rejects(uploadPart(context({ path: '/?uploadId=&partNumber=1' }), 'bucket', 'key'), 'InvalidArgument');
  await rejects(uploadPart(context({ path: '/?uploadId=id&partNumber=0' }), 'bucket', 'key'), 'InvalidArgument');
  await rejects(initiateMultipart(context({ headers: { 'x-amz-checksum-type': 'COMPOSITE' } }), 'bucket', 'key'), 'InvalidRequest');
  await rejects(completeMultipart(context({ path: '/?uploadId=id', body: '<CompleteMultipartUpload/>' }), 'bucket', 'key'), 'InvalidPart');
  const tag = 'a'.repeat(32);
  const part = (number, etag) => `<Part><PartNumber>${number}</PartNumber><ETag>${etag}</ETag></Part>`;
  const complete = (parts) => context({ path: '/?uploadId=id', body: `<CompleteMultipartUpload>${parts}</CompleteMultipartUpload>` });
  await rejects(completeMultipart(complete(part(2, tag) + part(1, tag)), 'bucket', 'key'), 'InvalidPartOrder');
  await rejects(completeMultipart(complete(part(1, 'bad')), 'bucket', 'key'), 'InvalidPart');
});

test('handles optional object checksums and locations', async () => {
  const { checksumResponse } = await import('../dist/http/context.js');
  assert.deepEqual(checksumResponse({}), {});
  const location = context({ store: { headBucket: async () => {} } });
  await bucketLocation(location, 'bucket');
  assert.match(location.response.text, /LocationConstraint/u);
  const info = { key: 'plain', etag: 'abc', size: 1, lastModified: 0, userMetadata: {} };
  const listing = context({ store: { headBucket: async () => {}, listObjects: () => stream([info])() } });
  await listObjects(listing, 'bucket');
  assert.match(listing.response.text, /<Key>plain<\/Key>/u);
  assert.doesNotMatch(listing.response.text, /ChecksumType/u);
});

test('authorizes conditional deletes and copies with replaced metadata', async () => {
  const actions = [];
  const deleted = context({ body: '<Delete><Object><Key>key</Key><ETag>abc</ETag></Object></Delete>',
    authorize: ({ action }) => { actions.push(action); return true; }, store: { deleteObject: async () => {} } });
  await deleteObjects(deleted, 'bucket');
  assert.deepEqual(actions, ['s3:DeleteObject', 's3:GetObject']);
  let captured;
  let closed = 0;
  const info = { key: 'source', etag: 'a'.repeat(32), size: 1, lastModified: 0, userMetadata: { old: 'yes' } };
  const store = {
    openObject: async () => ({ info, read: () => stream([Buffer.from('x')])(), close: async () => { closed++; } }),
    putObject: async (_bucket, _key, input, metadata, _conditions, checksum) => {
      captured = { metadata, checksum };
      for await (const _ of input) {}
      return info;
    },
  };
  const replace = context({ store, headers: { 'x-amz-copy-source': 'bucket/source',
    'x-amz-metadata-directive': 'REPLACE', 'x-amz-meta-new': 'yes' } });
  await putObject(replace, 'bucket', 'destination');
  assert.deepEqual({ ...captured.metadata.userMetadata }, { new: 'yes' });
  assert.equal(captured.checksum, undefined);
  assert.equal(closed, 1);
  const requested = context({ store, headers: { 'x-amz-copy-source': 'bucket/source', 'x-amz-checksum-algorithm': 'SHA256' } });
  await putObject(requested, 'bucket', 'destination');
  assert.equal(captured.checksum, 'sha256');
  assert.equal(closed, 2);
});

test('handles multipart copy ranges, optional checksums and conditional completion', async () => {
  const part = { partNumber: 1, etag: 'a'.repeat(32), size: 1, lastModified: 0 };
  const info = { key: 'key', etag: 'b'.repeat(32), size: 1, lastModified: 0, userMetadata: {} };
  const ranges = [];
  const calls = [];
  const store = {
    openObject: async () => ({ info, read: (range) => { ranges.push(range); return stream([Buffer.from('x')])(); }, close: async () => {} }),
    putPart: async (_bucket, _key, _id, _number, input) => { for await (const _ of input) {} return part; },
    createMultipartUpload: async (_bucket, _key, _metadata, checksum) => { calls.push(checksum); return { uploadId: 'id' }; },
    completeMultipartUpload: async () => info,
  };
  await initiateMultipart(context({ store, headers: { 'x-amz-checksum-algorithm': 'SHA256' } }), 'bucket', 'key');
  await initiateMultipart(context({ store, headers: { 'x-amz-checksum-algorithm': 'CRC32', 'x-amz-checksum-type': 'FULL_OBJECT' } }), 'bucket', 'key');
  assert.deepEqual(calls, [{ algorithm: 'sha256' }, { algorithm: 'crc32', type: 'FULL_OBJECT' }]);
  for (const range of [undefined, 'bytes=0-0']) {
    const headers = { 'x-amz-copy-source': 'bucket/source', ...(range ? { 'x-amz-copy-source-range': range } : {}) };
    const result = context({ store, headers, path: '/?uploadId=id&partNumber=1' });
    await uploadPart(result, 'bucket', 'key');
    assert.match(result.response.text, /CopyPartResult/u);
  }
  assert.deepEqual(ranges, [undefined, { start: 0, end: 1 }]);
  const plainPart = context({ store, path: '/?uploadId=id&partNumber=1', body: 'x' });
  await uploadPart(plainPart, 'bucket', 'key');
  assert.equal(plainPart.response.headers.etag, '"' + part.etag + '"');
  const xml = `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>${part.etag}</ETag></Part></CompleteMultipartUpload>`;
  const denied = context({ store, path: '/?uploadId=id', body: xml, headers: { 'if-match': '*' },
    authorize: ({ action }) => action !== 's3:GetObject' });
  await rejects(completeMultipart(denied, 'bucket', 'key'), 'AccessDenied');
  const complete = context({ store, path: '/?uploadId=id', body: xml, headers: { host: 'example.test', 'if-match': '*' } });
  complete.request.socket = { encrypted: true };
  await completeMultipart(complete, 'bucket', 'key');
  assert.match(complete.response.text, /https:\/\/example.test/u);
  const noHost = context({ store, path: '/?uploadId=id', body: xml });
  await completeMultipart(noHost, 'bucket', 'key');
  assert.doesNotMatch(noHost.response.text, /ChecksumType/u);
});

test('filters multipart listings and handles entries without checksums', async () => {
  const items = [upload('other', '1'), upload('team/a', '1'), upload('team/a', '2'), upload('team/b', '1')];
  const store = { headBucket: async () => {}, listMultipartUploads: () => stream(items)(),
    listParts: async () => ({ parts: [{ partNumber: 1, etag: 'abc', size: 1, lastModified: 0 }] }) };
  const listing = context({ store, path: '/?uploads&prefix=team%2F&key-marker=team%2Fa&upload-id-marker=1' });
  await listMultipart(listing, 'bucket');
  assert.match(listing.response.text, /<Key>team\/a<\/Key>/u);
  assert.doesNotMatch(listing.response.text, /<Key>other<\/Key>/u);
  const { listParts } = await import('../dist/http/multipart.js');
  const parts = context({ store, path: '/?uploadId=id' });
  await listParts(parts, 'bucket', 'key');
  assert.match(parts.response.text, /<PartNumber>1<\/PartNumber>/u);
});
