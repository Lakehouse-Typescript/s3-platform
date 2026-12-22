import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { Readable } from 'node:stream';
import { after, before, test } from 'node:test';
import { GetObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { parseRequestTarget, canonicalQuery, objectLocation } from '../dist/protocol/request.js';
import { verifySignatureV4 } from '../dist/protocol/sigv4.js';
import { S3Error } from '../dist/protocol/errors.js';
import { verifiedRequestBody } from '../dist/protocol/body.js';

const credentials = { accessKeyId: 'EXAMPLEKEY', secretAccessKey: 'example-secret' };
let server;
let client;
let endpoint;
let observed;

before(async () => {
  server = createServer(async (request, response) => {
    try {
      const target = parseRequestTarget(request.url);
      const signature = await verifySignatureV4(request.method, target, request.headersDistinct, {
        region: 'us-east-1',
        resolveCredential: (key) => key === credentials.accessKeyId ? credentials : undefined,
      });
      const chunks = [];
      for await (const chunk of verifiedRequestBody(request.iterator({ destroyOnReturn: false }),
        signature, request.headersDistinct, target, 16 * 1024 * 1024)) chunks.push(chunk);
      observed = { target, signature, body: Buffer.concat(chunks) };
      response.writeHead(200, { etag: '"example"', 'content-length': '0' });
      response.end();
    } catch (error) {
      response.writeHead(error instanceof S3Error ? error.status : 500, { 'content-type': 'application/xml' });
      response.end('<Error><Code>AccessDenied</Code><Message>Request rejected</Message></Error>');
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  endpoint = `http://127.0.0.1:${server.address().port}`;
  client = new S3Client({ endpoint, region: 'us-east-1', forcePathStyle: true, credentials });
});

after(async () => {
  client?.destroy();
  if (server) await new Promise((resolve) => server.close(resolve));
});

test('verifies SDK signed requests and preserves object key encoding', async () => {
  const key = 'folder/space !%+é//file';
  await client.send(new PutObjectCommand({ Bucket: 'example-bucket', Key: key, Body: Buffer.from('hello'), IfNoneMatch: '*' }));
  assert.equal(observed.signature.accessKeyId, credentials.accessKeyId);
  assert.deepEqual(objectLocation(observed.target, 'localhost'), { bucket: 'example-bucket', key });
  const result = await client.send(new GetObjectCommand({ Bucket: 'example-bucket', Key: key, Range: 'bytes=0-1' }));
  assert.equal(result.$metadata.httpStatusCode, 200);
});

test('decodes SDK streaming uploads and validates their trailing checksum', async () => {
  const bytes = Buffer.from('streaming data');
  await client.send(new PutObjectCommand({
    Bucket: 'example-bucket', Key: 'stream',
    Body: Readable.from([bytes.subarray(0, 4), bytes.subarray(4)]), ContentLength: bytes.length,
  }));
  assert.equal(observed.signature.payloadHash, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER');
  assert.deepEqual(observed.body, bytes);
});

test('verifies the published S3 signed streaming example', async () => {
  const target = parseRequestTarget('/examplebucket/chunkObject.txt');
  const headers = {
    host: 's3.amazonaws.com',
    'content-encoding': 'aws-chunked',
    'content-length': '66824',
    'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
    'x-amz-date': '20130524T000000Z',
    'x-amz-decoded-content-length': '66560',
    'x-amz-storage-class': 'REDUCED_REDUNDANCY',
    authorization: 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,' +
      'SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,' +
      'Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9',
  };
  const signature = await verifySignatureV4('PUT', target, headers, {
    region: 'us-east-1', now: () => Date.parse('2013-05-24T00:00:00Z'),
    resolveCredential: () => ({ secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' }),
  });
  const wire = Buffer.concat([
    Buffer.from('10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n'),
    Buffer.alloc(65536, 'a'), Buffer.from('\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n'),
    Buffer.alloc(1024, 'a'), Buffer.from('\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n'),
  ]);
  const chunks = [];
  for await (const chunk of verifiedRequestBody(Readable.from([wire]), signature, headers, target, 100000)) chunks.push(chunk);
  assert.deepEqual(Buffer.concat(chunks), Buffer.alloc(66560, 'a'));
});

test('verifies presigned URLs and rejects modified or expired signatures', async () => {
  const command = new GetObjectCommand({ Bucket: 'example-bucket', Key: 'folder/file name' });
  const url = await getSignedUrl(client, command, { expiresIn: 60 });
  assert.equal((await fetch(url)).status, 200);
  assert.equal((await fetch(url.replace('file%20name', 'other%20name'))).status, 403);
  const expired = await getSignedUrl(client, command, { expiresIn: 1, signingDate: new Date(Date.now() - 60_000) });
  assert.equal((await fetch(expired)).status, 403);
});

test('rejects an unknown access key and an unsigned request', async () => {
  const other = new S3Client({
    endpoint, region: 'us-east-1', forcePathStyle: true,
    credentials: { accessKeyId: 'OTHERKEY', secretAccessKey: 'other-secret' },
  });
  try {
    await assert.rejects(other.send(new GetObjectCommand({ Bucket: 'example-bucket', Key: 'file' })),
      (error) => error.$metadata?.httpStatusCode === 403);
    assert.equal((await fetch(endpoint + '/example-bucket/file')).status, 403);
  } finally {
    other.destroy();
  }
});

test('canonicalizes query parameters without treating plus as a space', () => {
  const target = parseRequestTarget('/bucket/a/../b//c?z=+&a=two%20words&a=%2F&empty');
  assert.equal(target.path, '/bucket/a/../b//c');
  assert.equal(canonicalQuery(target), 'a=%2F&a=two%20words&empty=&z=%2B');
  assert.deepEqual(objectLocation(target, 'localhost'), { bucket: 'bucket', key: 'a/../b//c' });
  assert.throws(() => parseRequestTarget('/bucket/%ZZ'), S3Error);
});
