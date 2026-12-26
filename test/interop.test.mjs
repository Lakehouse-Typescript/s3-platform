import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { after, before, test } from 'node:test';
import {
  AbortMultipartUploadCommand, CompleteMultipartUploadCommand, CopyObjectCommand, CreateBucketCommand,
  CreateMultipartUploadCommand, DeleteObjectCommand, DeleteObjectsCommand, GetObjectCommand,
  HeadObjectCommand, ListBucketsCommand, ListMultipartUploadsCommand, ListObjectsV2Command,
  ListPartsCommand, PutObjectCommand, S3Client, UploadPartCommand, UploadPartCopyCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { createS3Server, FileObjectStore } from '../dist/index.js';

const credentials = { accessKeyId: 'EXAMPLEKEY', secretAccessKey: 'example-secret' };
let server;
let client;
let endpoint;
let directory;
let store;
const errors = [];

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 's3-platform-interop-'));
  store = await FileObjectStore.open({ directory, onError: (error) => errors.push(error) });
  server = createS3Server({
    store, region: 'us-east-1', virtualHostSuffix: 's3.example.test',
    resolveCredential: (key) => key === credentials.accessKeyId ? credentials : undefined,
    authorize: () => true,
    onError: (error) => errors.push(error),
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  endpoint = `http://127.0.0.1:${server.address().port}`;
  client = new S3Client({ endpoint, region: 'us-east-1', forcePathStyle: true, credentials });
});

after(async () => {
  client?.destroy();
  if (server) await new Promise((resolve) => server.close(resolve));
  await store?.close();
  if (directory) await rm(directory, { recursive: true, force: true });
  assert.deepEqual(errors, []);
});

const send = (command) => client.send(command);
const status = (code) => (error) => error.$metadata?.httpStatusCode === code;
const createBucket = (Bucket) => send(new CreateBucketCommand({ Bucket }));
const put = (Bucket, Key, Body, extra = {}) => send(new PutObjectCommand({ Bucket, Key, Body, ...extra }));
async function get(Bucket, Key, extra = {}) {
  const result = await send(new GetObjectCommand({ Bucket, Key, ...extra }));
  return { result, bytes: Buffer.from(await result.Body.transformToByteArray()) };
}

test('supports bucket and object operations, ranges, metadata and copy', async () => {
  const Bucket = 'object-bucket';
  await createBucket(Bucket);
  assert.ok((await send(new ListBucketsCommand({}))).Buckets.some((item) => item.Name === Bucket));
  const Key = 'folder/space !%+é';
  const input = Buffer.from('abcdefghij');
  const uploaded = await put(Bucket, Key, Readable.from([input.subarray(0, 3), input.subarray(3)]), {
    ContentLength: input.length, ContentType: 'text/plain', Metadata: { source: 'lakehouse' },
  });
  const head = await send(new HeadObjectCommand({ Bucket, Key }));
  assert.equal(head.ContentLength, input.length);
  assert.equal(head.ContentType, 'text/plain');
  assert.deepEqual(head.Metadata, { source: 'lakehouse' });
  assert.equal(head.ETag, uploaded.ETag);
  assert.equal((await get(Bucket, Key, { Range: 'bytes=2-5' })).bytes.toString(), 'cdef');
  assert.equal((await get(Bucket, Key, { Range: 'bytes=-3' })).bytes.toString(), 'hij');
  await assert.rejects(get(Bucket, Key, { Range: 'bytes=99-' }), status(416));
  await assert.rejects(get(Bucket, Key, { IfNoneMatch: head.ETag }), status(304));
  const copy = await send(new CopyObjectCommand({
    Bucket, Key: 'copy', CopySource: Bucket + '/folder/space%20%21%25%2B%C3%A9',
  }));
  assert.equal(copy.CopyObjectResult.ETag, head.ETag);
  assert.deepEqual((await get(Bucket, 'copy')).bytes, input);
  // S3 reads a plus sign as a space here.
  await send(new CopyObjectCommand({ Bucket, Key: 'copy', CopySource: Bucket + '/folder/space+%21%25%2B%C3%A9' }));
  await assert.rejects(send(new CopyObjectCommand({ Bucket, Key: 'copy', CopySource: Bucket + '/folder/space%20%21%25+%C3%A9' })), status(404));
  const deleted = await send(new DeleteObjectsCommand({ Bucket, Delete: { Objects: [{ Key }, { Key: 'copy' }] } }));
  assert.equal(deleted.Deleted.length, 2);
  await assert.rejects(get(Bucket, Key), status(404));
  await send(new DeleteObjectCommand({ Bucket, Key: 'missing' }));
});

test('publishes conditional writes atomically and supports compare-and-swap', async () => {
  const Bucket = 'condition-bucket';
  const Key = 'log/commit';
  await createBucket(Bucket);
  const results = await Promise.allSettled(Array.from({ length: 12 }, (_, index) =>
    put(Bucket, Key, Buffer.from(String(index)), { IfNoneMatch: '*' })));
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
  for (const result of results.filter((item) => item.status === 'rejected')) {
    assert.equal(result.reason.$metadata.httpStatusCode, 412);
  }
  const original = await send(new HeadObjectCommand({ Bucket, Key }));
  await assert.rejects(put(Bucket, Key, Buffer.from('wrong'), { IfMatch: '"wrong"' }), status(412));
  await put(Bucket, Key, Buffer.from('next'), { IfMatch: original.ETag });
  await assert.rejects(send(new DeleteObjectCommand({ Bucket, Key, IfMatch: original.ETag })), status(412));
  assert.equal((await get(Bucket, Key)).bytes.toString(), 'next');
});

test('lists prefixes and paginates logical entries', async () => {
  const Bucket = 'listing-bucket';
  await createBucket(Bucket);
  for (const Key of ['a/one', 'a/two', 'b/one', 'c', 'é']) await put(Bucket, Key, Buffer.from(Key));
  const pages = [];
  let ContinuationToken;
  do {
    const result = await send(new ListObjectsV2Command({ Bucket, Delimiter: '/', MaxKeys: 2, ContinuationToken }));
    pages.push(result);
    ContinuationToken = result.NextContinuationToken;
  } while (ContinuationToken);
  assert.equal(pages.length, 2);
  assert.deepEqual(pages.flatMap((page) => page.CommonPrefixes ?? []).map((item) => item.Prefix), ['a/', 'b/']);
  assert.deepEqual(pages.flatMap((page) => page.Contents ?? []).map((item) => item.Key), ['c', 'é']);
  const filtered = await send(new ListObjectsV2Command({ Bucket, Prefix: 'a/' }));
  assert.deepEqual(filtered.Contents.map((item) => item.Key), ['a/one', 'a/two']);
});

test('completes, lists, copies and aborts multipart uploads', async () => {
  const Bucket = 'multipart-bucket';
  const Key = 'data.parquet';
  await createBucket(Bucket);
  const initiated = await send(new CreateMultipartUploadCommand({ Bucket, Key, ContentType: 'application/octet-stream' }));
  const UploadId = initiated.UploadId;
  const first = Buffer.alloc(5 * 1024 ** 2, 7);
  const second = Buffer.from('tail');
  const part1 = await send(new UploadPartCommand({ Bucket, Key, UploadId, PartNumber: 1, Body: first }));
  await put(Bucket, 'source', second);
  const part2 = await send(new UploadPartCopyCommand({ Bucket, Key, UploadId, PartNumber: 2, CopySource: Bucket + '/source' }));
  const uploads = await send(new ListMultipartUploadsCommand({ Bucket }));
  assert.equal(uploads.Uploads[0].UploadId, UploadId);
  const listed = await send(new ListPartsCommand({ Bucket, Key, UploadId, MaxParts: 1 }));
  assert.equal(listed.IsTruncated, true);
  assert.equal(listed.NextPartNumberMarker, '1');
  await assert.rejects(send(new HeadObjectCommand({ Bucket, Key })), status(404));
  const completed = await send(new CompleteMultipartUploadCommand({
    Bucket, Key, UploadId, IfNoneMatch: '*',
    MultipartUpload: { Parts: [
      { PartNumber: 1, ETag: part1.ETag }, { PartNumber: 2, ETag: part2.CopyPartResult.ETag },
    ] },
  }));
  assert.match(completed.ETag, /-2"$/);
  const data = (await get(Bucket, Key, { Range: `bytes=${first.length - 1}-` })).bytes;
  assert.deepEqual(data, Buffer.concat([Buffer.from([7]), second]));
  const abandoned = await send(new CreateMultipartUploadCommand({ Bucket, Key: 'abandoned' }));
  await send(new AbortMultipartUploadCommand({ Bucket, Key: 'abandoned', UploadId: abandoned.UploadId }));
  await assert.rejects(send(new ListPartsCommand({ Bucket, Key: 'abandoned', UploadId: abandoned.UploadId })), status(404));
});

test('accepts presigned uploads and downloads', async () => {
  const Bucket = 'presign-bucket';
  const Key = 'file name';
  await createBucket(Bucket);
  const signingClient = new S3Client({ endpoint, region: 'us-east-1', forcePathStyle: true, credentials,
    requestChecksumCalculation: 'WHEN_REQUIRED' });
  try {
    const upload = await getSignedUrl(signingClient, new PutObjectCommand({ Bucket, Key, IfNoneMatch: '*' }), { expiresIn: 60 });
    assert.equal((await fetch(upload, { method: 'PUT', headers: { 'if-none-match': '*' }, body: 'hello' })).status, 200);
    assert.equal((await fetch(upload, { method: 'PUT', headers: { 'if-none-match': '*' }, body: 'hello' })).status, 412);
    const download = await getSignedUrl(signingClient, new GetObjectCommand({ Bucket, Key }), { expiresIn: 60 });
    assert.equal(await (await fetch(download)).text(), 'hello');
  } finally {
    signingClient.destroy();
  }
});

test('validates checksums and multipart checksum types before publishing', async () => {
  const Bucket = 'checksum-bucket';
  const Key = 'checked';
  const data = Buffer.from('checksum data');
  const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
  await createBucket(Bucket);
  await assert.rejects(put(Bucket, Key, data, { ChecksumSHA256: Buffer.alloc(32).toString('base64') }), status(400));
  await assert.rejects(send(new HeadObjectCommand({ Bucket, Key })), status(404));
  const { UploadId } = await send(new CreateMultipartUploadCommand({ Bucket, Key, ChecksumAlgorithm: 'SHA256', ChecksumType: 'COMPOSITE' }));
  const part = await send(new UploadPartCommand({ Bucket, Key, UploadId, PartNumber: 1, Body: data, ChecksumAlgorithm: 'SHA256' }));
  assert.equal(part.ChecksumSHA256, sha256(data).toString('base64'));
  const input = { Bucket, Key, UploadId, MultipartUpload: { Parts: [
    { PartNumber: 1, ETag: part.ETag, ChecksumSHA256: part.ChecksumSHA256 },
  ] } };
  await assert.rejects(send(new CompleteMultipartUploadCommand({ ...input, ChecksumType: 'FULL_OBJECT' })), status(400));
  await assert.rejects(send(new HeadObjectCommand({ Bucket, Key })), status(404));
  const completed = await send(new CompleteMultipartUploadCommand({ ...input, ChecksumType: 'COMPOSITE' }));
  const expected = sha256(sha256(data)).toString('base64') + '-1';
  assert.equal(completed.ChecksumSHA256, expected);
  const { result, bytes } = await get(Bucket, Key, { ChecksumMode: 'ENABLED' });
  assert.equal(result.ChecksumSHA256, expected);
  assert.deepEqual(bytes, data);
});

test('reports options that the server cannot fulfil', async () => {
  const Bucket = 'options-bucket';
  await createBucket(Bucket);
  await assert.rejects(put(Bucket, 'encrypted', Buffer.from('data'), { ServerSideEncryption: 'AES256' }), status(400));
  await assert.rejects(send(new HeadObjectCommand({ Bucket, Key: 'missing', ExpectedBucketOwner: '123456789012' })), status(403));
});

test('serves virtual-hosted presigned requests', async () => {
  const Bucket = 'virtual-bucket';
  const Key = 'folder/a b';
  await createBucket(Bucket);
  const port = server.address().port;
  const virtualClient = new S3Client({ endpoint: `http://s3.example.test:${port}`, region: 'us-east-1', credentials,
    requestChecksumCalculation: 'WHEN_REQUIRED' });
  const sendToLocal = (url, method, body) => new Promise((resolve, reject) => {
    const target = new URL(url);
    const request = httpRequest({ hostname: '127.0.0.1', port, method,
      path: target.pathname + target.search, headers: { host: target.host } }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString() }));
    });
    request.on('error', reject);
    request.end(body);
  });
  try {
    const upload = await getSignedUrl(virtualClient, new PutObjectCommand({ Bucket, Key }), { expiresIn: 60 });
    assert.equal((await sendToLocal(upload, 'PUT', 'virtual')).status, 200);
    const download = await getSignedUrl(virtualClient, new GetObjectCommand({ Bucket, Key }), { expiresIn: 60 });
    assert.deepEqual(await sendToLocal(download, 'GET'), { status: 200, body: 'virtual' });
  } finally { virtualClient.destroy(); }
});

test('presigned PUT enforces the signed CRC32 even when it belongs to an empty body', async () => {
  const Bucket = 'presigned-checksums';
  await createBucket(Bucket);
  const sign = (Key, Body) => getSignedUrl(client, new PutObjectCommand({ Bucket, Key, Body }));
  const upload = async (url, body, status) => {
    const response = await fetch(url, { method: 'PUT', body });
    const text = await response.text();
    assert.equal(response.status, status);
    if (status === 400) assert.match(text, /<Code>BadDigest<\/Code>/);
  };
  const empty = await sign('empty');
  assert.equal(new URL(empty).searchParams.get('x-amz-checksum-crc32'), 'AAAAAA==');
  await upload(empty, '', 200);
  await upload(empty, 'hello', 400);
  const known = await sign('known', 'hello');
  await upload(known, 'hello', 200);
  await upload(known, 'other', 400);
  assert.equal((await get(Bucket, 'known')).bytes.toString(), 'hello');
});
