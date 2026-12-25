import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer, Agent, request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { after, before, test } from 'node:test';
import { createS3RequestHandler, FileObjectStore } from '../dist/index.js';
import { errorCode, eventually, fails, startServer, users } from './support/server.mjs';
import { chunked, sign } from './support/signer.mjs';

const mib = 1024 ** 2;
let s3;
before(async () => { s3 = await startServer({ virtualHostSuffix: ['s3.example.test', '.other.test'], trustProxy: true, maximumObjectBytes: 2 * mib, bucketDefaults: 'legacy' }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

/** Sends bytes as they are and returns everything that comes back. */
function exchange(...chunks) {
  return new Promise((resolve, reject) => {
    const socket = connect(s3.port, '127.0.0.1');
    let text = '';
    socket.setTimeout(5000, () => { socket.destroy(); resolve(text); });
    socket.on('data', (chunk) => { text += chunk.toString('latin1'); }).on('error', reject).on('close', () => resolve(text));
    for (const chunk of chunks) socket.write(chunk);
  });
}

const signedHead = (method, path, headers = {}, more = {}) => {
  const { headers: all } = sign({ method, path, headers: { host: 'localhost', ...headers }, credentials: users.owner, ...more });
  return `${method} ${path} HTTP/1.1\r\n${Object.entries(all).map(([name, value]) => `${name}: ${value}\r\n`).join('')}`;
};

test('answers carry IDs, and errors say what went wrong', async () => {
  const Bucket = await s3.bucket();
  const result = await s3.raw('GET', `/${Bucket}/a%26b`);
  assert.equal(result.status, 404);
  assert.match(result.headers['x-amz-request-id'], /^[0-9A-F]{16}$/u);
  assert.ok(result.headers['x-amz-id-2']);
  assert.equal(result.headers['content-type'], 'application/xml');
  assert.match(result.text, new RegExp(`^<\\?xml version="1.0" encoding="UTF-8"\\?>\n?<Error><Code>NoSuchKey</Code><Message>[^<]+</Message><Key>a&amp;b</Key><Resource>/${Bucket}/a&amp;b</Resource><RequestId>${result.headers['x-amz-request-id']}</RequestId>`, 'u'));
  const head = await s3.raw('HEAD', `/${Bucket}/missing`);
  assert.deepEqual([head.status, head.bytes.length, head.headers['content-type']], [404, 0, 'application/xml']);
  for (const [method, path, status, code] of [
    ['PATCH', `/${Bucket}/key`, 405, 'MethodNotAllowed'], ['PATCH', `/${Bucket}/key?uploadId=id`, 405, 'MethodNotAllowed'], ['PUT', '/', 405, 'MethodNotAllowed'],
    ['GET', `/${Bucket}/key?torrent`, 501, 'NotImplemented'], ['POST', `/${Bucket}/key?select&select-type=2`, 404, 'NoSuchKey'], ['GET', '/no%20name', 400, 'InvalidBucketName'],
    ['GET', `/${Bucket}/%ff`, 400, 'InvalidURI'], ['GET', `/${Bucket}/%zz`, 400, 'InvalidURI'], ['GET', `/${Bucket}/a%00b`, 404, 'NoSuchKey'], ['POST', `/${Bucket}`, 412, 'PreconditionFailed'],
  ]) {
    const { status: actual, text } = path.includes('%zz') || path.includes('%ff') ? await s3.raw(method, path, { user: null }) : await s3.raw(method, path);
    assert.equal(actual, status, `${method} ${path} ${text}`);
    if (code) assert.equal(errorCode(text), code, `${method} ${path}`);
  }
});

test('calls it does not know never end up as the plain call', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'key', 'content');
  for (const [method, path] of [
    ['PUT', 'key?annotation&annotationName=a'], ['DELETE', 'key?annotation&annotationName=a'], ['GET', 'key?annotation'], ['PUT', 'key?renameObject'], ['PUT', 'key?encryption'],
    ['PUT', 'key?some-new-call'], ['DELETE', 'key?some-new-call='], ['DELETE', '?some-new-call'], ['DELETE', '?metadataConfiguration'], ['DELETE', '?metadataTable'], ['POST', '?metadataTable'],
    ['PUT', '?metadataJournalTable'], ['PUT', '?metadataInventoryTable'], ['GET', '?session'],
  ]) {
    const { status, text } = await s3.raw(method, `/${Bucket}/${path}`.replace('/?', '?'), { body: method === 'PUT' ? 'other' : '' });
    assert.deepEqual([status, errorCode(text)], [501, 'NotImplemented'], `${method} ${path}`);
  }
  assert.equal((await s3.get(Bucket, 'key')).bytes.toString(), 'content');
  assert.equal(errorCode((await s3.raw('DELETE', `/${Bucket}/key?versionId=`)).text), 'InvalidArgument');
  assert.equal((await s3.raw('PUT', `/${Bucket}/key?x-id=PutObject&unknown=1`, { body: 'new' })).status, 200);
});

test('refuses documents with anything unknown in them', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'key', 'content');
  const rule = (filter, more = '') => `<LifecycleConfiguration><Rule><Status>Enabled</Status>${filter}<Expiration><Days>1</Days>${more}</Expiration></Rule></LifecycleConfiguration>`;
  const schema = 'http://www.w3.org/2001/XMLSchema-instance';
  for (const [method, path, body, code = 'MalformedXML'] of [
    // Without the check, each of these rules would delete the whole bucket.
    ...['<Filter><Prefx>logs/</Prefx></Filter>', '<Filter>logs/</Filter>', '<Filter><And><Prefix>a</Prefix><Tags><Key>a</Key><Value>b</Value></Tags></And></Filter>',
      '<Filter><Prefix><Name>logs/</Name></Prefix></Filter>'].map((filter) => ['PUT', '?lifecycle', rule(filter)]),
    ['PUT', '?lifecycle', rule('<Filter/>', '<OnlyIf>x</OnlyIf>')],
    ['POST', '?delete', '<Delete><Object><Key>key</Key><VersionID>x</VersionID></Object></Delete>'], ['POST', '?delete', '<Delete><Object><Key>key</Key></Object><DryRun>true</DryRun></Delete>'],
    ['PUT', '?publicAccessBlock', '<PublicAccessBlockConfiguration><BlockAll>true</BlockAll></PublicAccessBlockConfiguration>'],
    ['PUT', '?versioning', '<VersioningConfiguration><Status>Enabled</Status><constructor/></VersioningConfiguration>'], ['PUT', 'key?tagging', '<Tagging><TagSet/><More/></Tagging>'],
    ['PUT', '-new', '<CreateBucketConfiguration><Region>eu-west-1</Region></CreateBucketConfiguration>'],
    ['PUT', '?acl', `<AccessControlPolicy><AccessControlList><Grant><Grantee xmlns:xsi="${schema}" xsi:type="Group"><URI>x</URI></Grantee><Permission>READ</Permission><Until>x</Until></Grant></AccessControlList></AccessControlPolicy>`, 'MalformedACLError'],
  ]) {
    const { status, text } = await s3.raw(method, `/${Bucket}${/^[?-]/u.test(path) ? path : `/${path}`}`, { body });
    assert.deepEqual([status, errorCode(text)], [400, code], body);
  }
  assert.equal((await s3.get(Bucket, 'key')).bytes.toString(), 'content');
});

test('finds the bucket in the host name', async () => {
  const Bucket = await s3.bucket();
  for (const suffix of ['s3.example.test', 'other.test', 'S3.Example.test:9000']) {
    assert.equal((await s3.raw('PUT', '/dir/key', { host: `${Bucket}.${suffix}`, body: suffix })).status, 200, suffix);
    assert.equal((await s3.get(Bucket, 'dir/key')).bytes.toString(), suffix);
  }
  assert.equal((await s3.raw('GET', `/${Bucket}/dir/key`, { host: 's3.example.test' })).status, 200);
  assert.match((await s3.raw('GET', '/?list-type=2', { host: `${Bucket}.s3.example.test` })).text, /<Key>dir\/key<\/Key>/u);
});

test('reports each finished request', async () => {
  const Bucket = await s3.bucket();
  await s3.raw('PUT', `/${Bucket}/a`, { body: 'four', headers: { 'user-agent': 'tester', referer: 'here', 'x-forwarded-for': '203.0.113.9, 10.0.0.1', 'x-forwarded-proto': 'https' } });
  const record = s3.records.at(-1);
  assert.deepEqual(
    [record.operation, record.method, record.target, record.status, record.completed, record.bytesReceived, record.objectSize, record.userAgent, record.referer, record.remoteAddress, record.bucket, record.key, record.accessKeyId, record.signatureVersion, record.authenticationType],
    ['PutObject', 'PUT', `/${Bucket}/a`, 200, true, 4, 4, 'tester', 'here', '10.0.0.1', Bucket, 'a', 'OWNERKEY', 'AWS4-HMAC-SHA256', 'REST-HEADER']);
  assert.ok(record.durationMs >= record.turnaroundMs && record.turnaroundMs > 0 && record.principal.type === 'root');
  assert.deepEqual(s3.events.at(-1).name + s3.events.at(-1).key, 'ObjectCreated:Puta');
  await s3.raw('GET', `/${Bucket}/a?X-Amz-Security-Token=secret&prefix=1`);
  assert.match(s3.records.at(-1).target, /X-Amz-Security-Token=REDACTED&prefix=1$/u);
});

test('a client that asks first learns of a refusal before it sends the body', async () => {
  const Bucket = await s3.bucket();
  const send = (user, body = 'x'.repeat(1000)) => new Promise((resolve, reject) => {
    const path = `/${Bucket}/a`;
    const { headers } = sign({ method: 'PUT', path, headers: { host: `127.0.0.1:${s3.port}`, expect: '100-continue' }, credentials: users[user], body });
    const request = httpRequest({ port: s3.port, host: '127.0.0.1', method: 'PUT', path, headers: { ...headers, 'content-length': body.length } });
    let continued = false;
    request.on('continue', () => { continued = true; request.end(body); });
    request.on('response', (response) => { response.resume(); response.on('end', () => { request.destroy(); resolve([response.statusCode, continued]); }); });
    request.on('error', reject);
    request.flushHeaders();
  });
  assert.deepEqual(await send('owner'), [200, true]);
  assert.deepEqual(await send('nobody'), [403, false]);
});

test('reads the rest of a refused upload, so the connection can go on', async () => {
  const Bucket = await s3.bucket();
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  let connections = 0;
  const count = () => { connections += 1; };
  s3.server.on('connection', count);
  const send = (method, path, body, user) => new Promise((resolve, reject) => {
    const { headers } = sign({ method, path, headers: { host: 'localhost' }, credentials: users[user], payloadHash: 'UNSIGNED-PAYLOAD' });
    const request = httpRequest({ port: s3.port, host: '127.0.0.1', agent, method, path, headers: { ...headers, 'content-length': body.length } }, (response) => {
      response.resume();
      response.on('end', () => resolve([response.statusCode, connections]));
    });
    request.on('error', reject);
    request.end(body);
  });
  const body = Buffer.alloc(5 * mib);
  assert.deepEqual(await send('PUT', `/${Bucket}/a`, body, 'nobody'), [403, 1]);
  assert.deepEqual(await send('GET', `/${Bucket}`, '', 'owner'), [200, 1]);
  assert.deepEqual(await send('PUT', `/${Bucket}/a`, body, 'owner'), [400, 1]);
  assert.deepEqual(await send('GET', `/${Bucket}`, '', 'owner'), [200, 1]);
  s3.server.off('connection', count);
  agent.destroy();
});

test('takes up to 5 GiB in one request, as AWS does, unless told otherwise', async (t) => {
  const own = await startServer();
  t.after(() => own.stop());
  const Bucket = await own.bucket();
  const ask = (size) => new Promise((resolve, reject) => {
    const socket = connect(own.port, '127.0.0.1');
    let text = '';
    socket.on('data', (chunk) => { text += chunk.toString('latin1'); }).on('error', reject).on('close', () => resolve(text));
    socket.write(signedHead('PUT', `/${Bucket}/huge`, {}, { payloadHash: 'UNSIGNED-PAYLOAD' }) + `content-length: ${size}\r\nconnection: close\r\n\r\n`);
    // The answer comes before any of the body, or not at all.
    setTimeout(() => { socket.destroy(); }, 1000);
  });
  assert.match(await ask(5 * 1024 ** 3 + 1), /<Code>EntityTooLarge<\/Code>.*<MaxSizeAllowed>5368709120<\/MaxSizeAllowed>/su);
  assert.doesNotMatch(await ask(5 * 1024 ** 3), /EntityTooLarge/u);
});

test('limits the size of uploads', async () => {
  const Bucket = await s3.bucket();
  const large = await s3.raw('PUT', `/${Bucket}/a`, { body: Buffer.alloc(2 * mib + 1) });
  assert.deepEqual([large.status, errorCode(large.text)], [400, 'EntityTooLarge']);
  assert.equal((await s3.raw('PUT', `/${Bucket}/a`, { body: Buffer.alloc(2 * mib) })).status, 200);
  // Without a length up front, the limit applies to what arrives.
  const path = `/${Bucket}/b`;
  const announce = signedHead('PUT', path, { 'transfer-encoding': 'chunked' }, { payloadHash: 'UNSIGNED-PAYLOAD' });
  const chunk = Buffer.concat([Buffer.from((mib).toString(16) + '\r\n'), Buffer.alloc(mib), Buffer.from('\r\n')]);
  assert.match(await exchange(announce + 'connection: close\r\n\r\n', chunk, chunk, chunk, '0\r\n\r\n'), /<Code>(?:EntityTooLarge|MissingContentLength)<\/Code>/u);
  assert.deepEqual((await s3.run('ListObjectsV2', { Bucket })).Contents.map(({ Key }) => Key), ['a']);
});

test('accepts bodies in signed and unsigned chunks', async () => {
  const started = performance.now();
  const Bucket = await s3.bucket();
  const send = async (key, body, headers, payloadHash, options) => {
    const path = `/${Bucket}/${key}`;
    const size = body.reduce((total, item) => total + item.length, 0);
    const signed = sign({ method: 'PUT', path, headers: { host: 'localhost', 'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': size, ...headers }, credentials: users.owner, payloadHash });
    const encoded = chunked(body, { ...(payloadHash.startsWith('STREAMING-UNSIGNED') ? {} : { signed }), ...options });
    return exchange(`PUT ${path} HTTP/1.1\r\n${Object.entries({ ...signed.headers, 'content-length': encoded.length, connection: 'close' }).map(([name, value]) => `${name}: ${value}\r\n`).join('')}\r\n`, encoded);
  };
  const body = [Buffer.alloc(8192, 1), Buffer.alloc(100, 2)];
  const checksum = createHash('sha256').update(Buffer.concat(body)).digest('base64');
  const trailers = { 'x-amz-checksum-sha256': checksum };
  assert.match(await send('signed', body, {}, 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD'), /^HTTP\/1\.1 200/u);
  assert.match(await send('trailer', body, { 'x-amz-trailer': 'x-amz-checksum-sha256' }, 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER', { trailers }), /^HTTP\/1\.1 200/u);
  assert.match(await send('unsigned', body, { 'x-amz-trailer': 'x-amz-checksum-sha256' }, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER', { trailers }), /^HTTP\/1\.1 200/u);
  for (const key of ['signed', 'trailer', 'unsigned']) {
    const stored = await s3.get(Bucket, key);
    assert.ok(stored.bytes.equals(Buffer.concat(body)), key);
    assert.equal(stored.ContentEncoding, undefined);
  }
  assert.match(await send('bad', body, {}, 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD', { corrupt: 1 }), /SignatureDoesNotMatch/u);
  assert.match(await send('bad', body, { 'x-amz-trailer': 'x-amz-checksum-sha256' }, 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER', { trailers, corrupt: 'trailer' }), /SignatureDoesNotMatch/u);
  assert.match(await send('bad', body, { 'x-amz-trailer': 'x-amz-checksum-sha256' }, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER', { trailers: { 'x-amz-checksum-sha256': createHash('sha256').digest('base64') } }), /BadDigest/u);
  assert.equal((await s3.raw('GET', `/${Bucket}/bad`)).status, 404);
  assert.ok(performance.now() - started < 4000, 'a refused upload has to end its connection right away');
});

test('an upload that breaks off leaves nothing behind', async () => {
  const Bucket = await s3.bucket();
  const socket = connect(s3.port, '127.0.0.1');
  socket.on('error', () => {});
  socket.write(signedHead('PUT', `/${Bucket}/broken`, {}, { payloadHash: 'UNSIGNED-PAYLOAD' }) + `content-length: ${2 * mib}\r\n\r\n`);
  socket.write(Buffer.alloc(mib));
  await new Promise((resolve) => { setTimeout(resolve, 100); });
  socket.destroy();
  await eventually(() => {
    const record = s3.records.findLast(({ key }) => key === 'broken');
    assert.deepEqual([record?.completed, record?.errorCode], [false, 'RequestTimeout']);
  });
  assert.equal((await s3.raw('GET', `/${Bucket}/broken`)).status, 404);
  await eventually(async () => assert.deepEqual((await s3.store.verify()).orphans, []));
});

test('a download that breaks off is no error', async (t) => {
  const own = await startServer();
  t.after(async () => { await own.stop(); assert.deepEqual(own.errors, []); });
  const Bucket = await own.bucket();
  // More than the buffers of a connection can hold at both ends together, so that the server cannot have sent it all.
  await own.raw('PUT', `/${Bucket}/big`, { body: Buffer.alloc(48 * mib) });
  const socket = connect(own.port, '127.0.0.1');
  socket.on('error', () => {});
  socket.write(Array(2).fill(signedHead('GET', `/${Bucket}/big`) + '\r\n').join(''));
  await once(socket, 'data');
  socket.destroy();
  await eventually(() => assert.ok(own.records.some(({ method, key, completed }) => method === 'GET' && key === 'big' && !completed)));
});

test('refuses what is not HTTP', async () => {
  for (const [text, status, code] of [
    ['nonsense\r\n\r\n', 400, 'BadRequest'], ['GET / HTTP/1.1\r\nhost: x\r\nbad header\r\n\r\n', 400, 'BadRequest'],
    [`GET / HTTP/1.1\r\nhost: x\r\nx-long: ${'x'.repeat(70_000)}\r\n\r\n`, 400, 'RequestHeaderSectionTooLarge'],
    ['PUT /b/a HTTP/1.1\r\nhost: x\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n', 400, 'BadRequest'],
  ]) {
    const answer = await exchange(text);
    assert.ok(answer.startsWith(`HTTP/1.1 ${status} `), answer);
    assert.equal(errorCode(answer), code);
  }
});

test('requests in a pipeline are answered in order', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'first');
  await s3.put(Bucket, 'b', 'second');
  const text = await exchange(['a', 'b', 'a'].map((key) => signedHead('GET', `/${Bucket}/${key}`) + '\r\n').join('') + signedHead('HEAD', `/${Bucket}`) + 'connection: close\r\n\r\n');
  assert.deepEqual(text.match(/first|second/gu), ['first', 'second', 'first']);
});

test('requester pays only applies to others', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'x', { ACL: 'public-read' });
  await s3.run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer: 'Requester' } });
  await s3.get(Bucket, 'a');
  assert.equal((await s3.raw('GET', `/${Bucket}/a`, { user: 'other' })).status, 403);
  assert.equal((await s3.raw('GET', `/${Bucket}/a`, { user: null })).status, 403);
  assert.equal((await s3.get(Bucket, 'a', { RequestPayer: 'requester' }, 'other')).RequestCharged, 'requester');
  // The source of a copy is read as well.
  const own = await s3.bucket({}, 'other');
  const copy = { Bucket: own, Key: 'b', CopySource: `${Bucket}/a` };
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket: own, Key: 'b' }, 'other');
  for (const [name, input] of [['CopyObject', copy], ['UploadPartCopy', { ...copy, UploadId, PartNumber: 1 }]]) {
    await assert.rejects(s3.run(name, input, 'other'), fails(403, 'AccessDenied'));
    assert.equal((await s3.run(name, { ...input, RequestPayer: 'requester' }, 'other')).RequestCharged, 'requester');
  }
});

test('failures of the store and of callbacks do not reach the client', async (t) => {
  const seen = [];
  const boom = () => { throw new Error('callback failed'); };
  const own = await startServer({ onError: (error) => { seen.push(error.message); boom(); }, onRequest: boom, onEvent: boom });
  t.after(() => own.stop());
  const Bucket = await own.bucket();
  await own.put(Bucket, 'a');
  const { getObject } = own.store;
  own.store.getObject = own.store.openObject = async () => { throw new Error('disk /secret/path failed'); };
  const failed = await own.raw('GET', `/${Bucket}/a`);
  assert.deepEqual([failed.status, errorCode(failed.text), failed.text.includes('secret')], [500, 'InternalError', false]);
  assert.ok(seen.includes('disk /secret/path failed') && seen.includes('callback failed'));
  own.store.getObject = getObject;
  assert.equal((await own.raw('GET', '/')).status, 200);
});

test('a handler can run in any server and waits for its requests', async (t) => {
  const store = await FileObjectStore.open({ directory: s3.directory + '/handler' });
  t.after(() => store.close());
  assert.throws(() => createS3RequestHandler({ store, region: 'INVALID', resolveCredential: () => undefined }), /region/u);
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const handler = createS3RequestHandler({
    store, region: 'us-east-1', resolveCredential: () => users.owner, authorize: async () => { entered.resolve(); await release.promise; return true; },
  });
  const server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  await handler.waitForIdle();
  const { headers } = sign({ method: 'GET', path: '/', headers: { host: 'localhost' }, credentials: users.owner });
  const answer = new Promise((resolve) => { httpRequest({ port: server.address().port, host: '127.0.0.1', headers }, (response) => { response.resume(); resolve(response.statusCode); }).end(); });
  await entered.promise;
  let idle = false;
  const waiting = handler.waitForIdle().then(() => { idle = true; });
  await new Promise(setImmediate);
  assert.equal(idle, false);
  release.resolve();
  await waiting;
  assert.equal(await answer, 200);
  server.closeAllConnections();
  server.close();
});
