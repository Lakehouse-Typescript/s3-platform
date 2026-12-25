import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, readFile, rename, rm, truncate, writeFile } from 'node:fs/promises';
import { createServer, request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import * as sdk from '@aws-sdk/client-s3';
import { FileObjectStore } from '../dist/index.js';
import { credentials, startCluster } from './support/cluster.mjs';
import { errorCode, eventually, fails, tick } from './support/server.mjs';
import { sign } from './support/signer.mjs';

const bin = new URL('../dist/bin.js', import.meta.url).pathname;
const text = async ({ Body }) => Body.transformToString();
const queue = 'arn:aws:sqs:us-east-1:000000000000:queue';

async function command(args, environment = {}) {
  const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, S3_ACCESS_KEY_ID: credentials.accessKeyId, S3_SECRET_ACCESS_KEY: credentials.secretAccessKey, ...environment } });
  let output = '';
  child.stdout.on('data', (data) => { output += data; });
  child.stderr.on('data', (data) => { output += data; });
  const timer = setTimeout(() => child.kill('SIGKILL'), 15_000);
  const [code] = await once(child, 'close');
  clearTimeout(timer);
  return { code, output };
}

/** Sends a signed request in pieces, the way slow or careful clients do. */
function raw(node, method, path, { body = '', headers = {}, unsigned = {}, expect = false } = {}) {
  const host = `127.0.0.1:${node.port}`;
  const signed = sign({ method, path, headers: { host, ...headers }, body, credentials }).headers;
  return new Promise((resolve, reject) => {
    const request = httpRequest({ port: node.port, host: '127.0.0.1', method, path, headers: { 'content-length': Buffer.byteLength(body), ...signed, ...unsigned, ...(expect ? { expect: '100-continue' } : {}) } }, async (response) => {
      let content = '';
      try { for await (const chunk of response) content += chunk; } catch (error) { reject(error); return; }
      resolve({ status: response.statusCode, headers: response.headers, text: content, continued });
    });
    let continued = false;
    request.on('error', reject);
    if (expect) { request.flushHeaders(); request.on('continue', () => { continued = true; request.end(body); }); } else request.end(body);
  });
}

/** Asks the token service. */
async function sts(node, body) {
  const headers = { host: `127.0.0.1:${node.port}`, 'content-type': 'application/x-www-form-urlencoded' };
  const user = { accessKeyId: 'USERKEY', secretAccessKey: 'user-secret-key-1234567890' };
  const response = await fetch(`http://127.0.0.1:${node.port}/`, { method: 'POST', body, headers: sign({ method: 'POST', path: '/', headers, body, credentials: user, service: 'sts' }).headers });
  const answer = await response.text();
  assert.equal(response.status, 200, answer);
  return { bytes: answer };
}

test('events, sessions and client addresses work whoever leads', async (t) => {
  const events = [];
  const receiver = createServer(async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    for (const record of JSON.parse(body).Records ?? []) events.push(record);
    response.end();
  }).listen(0, '127.0.0.1');
  await once(receiver, 'listening');
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-targets-'));
  t.after(async () => { receiver.close(); await rm(directory, { recursive: true, force: true }); });
  await writeFile(join(directory, 'targets.json'), JSON.stringify({ [queue]: { url: `http://127.0.0.1:${receiver.address().port}/` } }), { mode: 0o600 });
  await writeFile(join(directory, 'keys.json'), JSON.stringify({
    keys: [credentials, { accessKeyId: 'USERKEY', secretAccessKey: 'user-secret-key-1234567890', user: 'worker', policy: { Version: '2012-10-17', Statement: { Effect: 'Allow', Action: ['sts:*', 's3:*'], Resource: '*' } } }],
  }), { mode: 0o600 });
  const cluster = await startCluster({ args: ['--event-targets-file', join(directory, 'targets.json'), '--credentials-file', join(directory, 'keys.json'), '--request-log', '--access-log-interval', '1'] });
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  const leader = await cluster.leader();
  const [first, second] = names.filter((name) => name !== leader);
  for (const Bucket of ['watched', 'logs']) await run(first, 'CreateBucket', { Bucket });
  await run(first, 'PutBucketNotificationConfiguration', { Bucket: 'watched', NotificationConfiguration: { QueueConfigurations: [{ QueueArn: queue, Events: ['s3:ObjectCreated:*'] }] } });
  await run(first, 'PutBucketPolicy', { Bucket: 'logs', Policy: JSON.stringify({ Version: '2012-10-17', Statement: { Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: 'arn:aws:s3:::logs/*' } }) });
  await run(first, 'PutBucketLogging', { Bucket: 'watched', BucketLoggingStatus: { LoggingEnabled: { TargetBucket: 'logs', TargetPrefix: 'l/' } } });
  await run(second, 'PutObject', { Bucket: 'watched', Key: 'one', Body: '1' });
  await eventually(() => { assert.ok(events.some(({ s3 }) => s3.object.key === 'one')); });
  // The node that answers knows the address of the client, not that of the node in between. A client cannot make one up.
  const spoofed = await raw(nodes.get(first), 'GET', '/watched/one', { unsigned: { 'x-s3-platform-client': JSON.stringify({ address: '10.9.8.7', secure: true }) } });
  assert.equal(spoofed.status, 200, spoofed.text);
  const lines = nodes.get(leader).output.split('\n').filter((line) => line.startsWith('{')).map((line) => JSON.parse(line));
  assert.ok(lines.length > 5 && lines.every(({ remoteAddress }) => remoteAddress === '127.0.0.1'));
  assert.ok(!nodes.get(first).output.includes('{"time"'));
  await eventually(async () => { assert.ok((await run(first, 'ListObjectsV2', { Bucket: 'logs' })).KeyCount > 0); });

  const { bytes } = await sts(nodes.get(second), 'Action=GetSessionToken&Version=2011-06-15');
  const value = (name) => new RegExp(`<${name}>([^<]*)</${name}>`, 'u').exec(bytes)[1];
  const session = { accessKeyId: value('AccessKeyId'), secretAccessKey: value('SecretAccessKey'), sessionToken: value('SessionToken') };
  await cluster.kill(leader);
  // The secret behind the tokens is the same on every node.
  const temporary = new sdk.S3Client({ endpoint: `http://127.0.0.1:${nodes.get(second).port}`, region: 'us-east-1', forcePathStyle: true, maxAttempts: 1, credentials: session });
  t.after(() => temporary.destroy());
  assert.equal(await text(await temporary.send(new sdk.GetObjectCommand({ Bucket: 'watched', Key: 'one' }))), '1');
  assert.equal(await text(await run(first, 'GetObject', { Bucket: 'watched', Key: 'one' })), '1');
  await run(second, 'PutObject', { Bucket: 'watched', Key: 'two', Body: '2' });
  await eventually(() => { assert.ok(events.some(({ s3 }) => s3.object.key === 'two')); });
  const health = async (name, path) => { const response = await fetch(`http://127.0.0.1:${nodes.get(name).admin}${path}`); return [response.status, await response.text()]; };
  const next = await cluster.leader();
  const other = [first, second].find((name) => name !== next);
  assert.deepEqual(await Promise.all([health(next, '/leader'), health(other, '/leader'), health(other, '/health')]), [[200, `${next}\n`], [503, `${next}\n`], [200, 'ok\n']]);
});

test('a cluster without a majority refuses requests, and goes on when it has one', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'quorum' });
  await run('node1', 'PutObject', { Bucket: 'quorum', Key: 'key', Body: 'before' });
  const [last, ...gone] = names;
  for (const name of gone) await cluster.kill(name);
  await assert.rejects(run(last, 'PutObject', { Bucket: 'quorum', Key: 'key', Body: 'after' }), fails(503, 'ServiceUnavailable'));
  // Not even old data is sent, since the others might have newer data.
  const refused = await raw(nodes.get(last), 'GET', '/quorum/key');
  assert.deepEqual([refused.status, errorCode(refused.text)], [503, 'ServiceUnavailable']);
  assert.match(refused.headers['x-amz-request-id'], /^[0-9A-F]{16}$/u);
  assert.equal((await fetch(`http://127.0.0.1:${nodes.get(last).admin}/health`)).status, 503);
  // Those who have waited for long enough get their answer soon.
  const started = performance.now();
  assert.equal((await raw(nodes.get(last), 'PUT', '/quorum/key', { body: randomBytes(300_000), expect: true })).status, 503);
  assert.ok(performance.now() - started < 5000);
  cluster.start(gone[0]);
  await cluster.leader();
  assert.equal(await eventually(async () => text(await run(last, 'GetObject', { Bucket: 'quorum', Key: 'key' }))), 'before');
  await run(last, 'PutObject', { Bucket: 'quorum', Key: 'key', Body: 'after' });
  cluster.start(gone[1]);
  await cluster.settled();
  assert.equal(await text(await run(gone[1], 'GetObject', { Bucket: 'quorum', Key: 'key' })), 'after');
});

test('uploads through any node behave as at a single server', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'uploads' });
  const leader = await cluster.leader();
  for (const node of [nodes.get(leader), nodes.get(names.find((name) => name !== leader))]) {
    const body = randomBytes(3_000_000);
    const accepted = await raw(node, 'PUT', '/uploads/patient', { body, expect: true });
    assert.deepEqual([accepted.status, accepted.continued], [200, true], accepted.text);
    assert.equal(accepted.headers.etag, `"${createHash('md5').update(body).digest('hex')}"`);
    // A refusal comes before the client has sent anything.
    const refused = await raw(node, 'PUT', '/nowhere/patient', { body, expect: true });
    assert.deepEqual([refused.status, refused.continued, errorCode(refused.text)], [404, false, 'NoSuchBucket']);
    const early = await raw(node, 'PUT', '/nowhere/eager', { body });
    assert.deepEqual([early.status, errorCode(early.text)], [404, 'NoSuchBucket']);
    const head = await raw(node, 'HEAD', '/uploads/patient');
    assert.deepEqual([head.status, head.headers['content-length'], head.text], [200, '3000000', '']);
    const part = await raw(node, 'GET', '/uploads/patient', { headers: { range: 'bytes=5-9' } });
    assert.deepEqual([part.status, part.headers['content-range']], [206, 'bytes 5-9/3000000']);
    assert.equal((await raw(node, 'GET', '/uploads/patient', { headers: { 'if-none-match': accepted.headers.etag } })).status, 304);
    assert.equal((await raw(node, 'DELETE', '/uploads/patient')).status, 204);
    // A client that goes away in the middle leaves nothing behind.
    const socket = connect(node.port, '127.0.0.1');
    const { headers } = sign({ method: 'PUT', path: '/uploads/broken', headers: { host: `127.0.0.1:${node.port}` }, payloadHash: 'UNSIGNED-PAYLOAD', credentials });
    socket.write(`PUT /uploads/broken HTTP/1.1\r\ncontent-length: 9000000\r\n${Object.entries(headers).map(([name, value]) => `${name}: ${value}\r\n`).join('')}\r\n`);
    socket.write(randomBytes(4_000_000));
    await tick(200);
    socket.destroy();
  }
  await cluster.settled();
  await assert.rejects(run('node2', 'HeadObject', { Bucket: 'uploads', Key: 'broken' }), fails(404));
  for (const name of names) assert.equal(await cluster.kill(name, 'SIGTERM'), 0);
  for (const name of names) assert.match((await cluster.verify(name)).text, /^0 object versions, 0 bytes, 0 damaged, 0 orphan files\n$/u);
});

test('every node answers reads from its own data, and never old ones', async (t) => {
  const cluster = await startCluster({ args: ['--access-log-interval', '1', '--request-log'] });
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  const leader = await cluster.leader();
  const [first, second] = names.filter((name) => name !== leader);
  const answered = (name) => nodes.get(name).output.split('\n').filter((line) => line.startsWith('{')).map((line) => JSON.parse(line));
  await run(first, 'CreateBucket', { Bucket: 'reads' });
  await run(first, 'CreateBucket', { Bucket: 'logs' });
  await run(first, 'PutBucketPolicy', { Bucket: 'logs', Policy: JSON.stringify({ Version: '2012-10-17', Statement: { Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: 'arn:aws:s3:::logs/*' } }) });
  await run(first, 'PutBucketLogging', { Bucket: 'reads', BucketLoggingStatus: { LoggingEnabled: { TargetBucket: 'logs', TargetPrefix: 'l/' } } });
  for (let index = 0; index < 60; index++) {
    const Body = index % 3 ? `value ${index}` : Buffer.alloc(300_000, String(index));
    await run(names[index % 3], 'PutObject', { Bucket: 'reads', Key: 'key', Body });
    const found = await Promise.all(names.map(async (name) => Buffer.from(await (await run(name, 'GetObject', { Bucket: 'reads', Key: 'key' })).Body.transformToByteArray())));
    for (const bytes of found) assert.ok(bytes.equals(Buffer.from(Body)), String(index));
  }
  for (const name of [first, second]) {
    const own = answered(name).map(({ operation }) => operation);
    assert.ok(own.filter((operation) => operation === 'GetObject').length > 40 && !own.includes('PutObject'), `${name} answered ${own.length}`);
    assert.ok(Object.entries(await cluster.metrics(name)).some(([label, value]) => label.startsWith('s3_requests_total') && label.includes('GetObject') && value > 40));
  }
  // The access logs have the reads of all nodes, too.
  await eventually(async () => {
    const lines = [];
    for (const { Key } of (await run(first, 'ListObjectsV2', { Bucket: 'logs' })).Contents ?? []) lines.push(...(await text(await run(first, 'GetObject', { Bucket: 'logs', Key }))).trim().split('\n'));
    assert.equal(lines.filter((line) => line.includes('REST.GET.OBJECT')).length, 180);
    assert.equal(lines.filter((line) => line.includes('REST.PUT.OBJECT')).length, 60);
  }, 20_000);

  // An object with many parts is replaced while a client reads it through a node that does not lead.
  const { UploadId } = await run(first, 'CreateMultipartUpload', { Bucket: 'reads', Key: 'long' });
  const part = randomBytes(5 * 1024 ** 2);
  const Parts = [];
  for (let PartNumber = 1; PartNumber <= 18; PartNumber++) Parts.push({ PartNumber, ETag: (await run(names[PartNumber % 3], 'UploadPart', { Bucket: 'reads', Key: 'long', UploadId, PartNumber, Body: PartNumber < 18 ? part : 'end' })).ETag });
  await run(first, 'CompleteMultipartUpload', { Bucket: 'reads', Key: 'long', UploadId, MultipartUpload: { Parts } });
  await cluster.settled();
  const files = async (name) => {
    const root = join(nodes.get(name).directory, 'blobs');
    return (await Promise.all((await readdir(root)).map((folder) => readdir(join(root, folder)).catch(() => [])))).flat().length;
  };
  const { Body, ContentLength } = await run(second, 'GetObject', { Bucket: 'reads', Key: 'long' });
  const pieces = Body[Symbol.asyncIterator]();
  const hash = createHash('md5').update((await pieces.next()).value);
  await run(first, 'PutObject', { Bucket: 'reads', Key: 'long', Body: 'short' });
  assert.equal(await text(await run(second, 'GetObject', { Bucket: 'reads', Key: 'long' })), 'short');
  await eventually(async () => { assert.ok(await files(leader) < 3 && await files(first) < 3); });
  assert.ok(await files(second) > 16);
  for (let piece = await pieces.next(); !piece.done; piece = await pieces.next()) hash.update(piece.value);
  const expected = createHash('md5');
  for (let index = 0; index < 17; index++) expected.update(part);
  assert.equal(hash.digest('hex'), expected.update('end').digest('hex'));
  assert.equal(ContentLength, 17 * part.length + 3);
  await eventually(async () => { assert.ok(await files(second) < 3); });

  // A node without contact to the others knows nothing for certain.
  cluster.cut(second);
  const refused = await raw(nodes.get(second), 'GET', '/reads/key');
  assert.deepEqual([refused.status, errorCode(refused.text)], [503, 'ServiceUnavailable']);
  cluster.cut(second, false);
  await cluster.settled();
});

test('nodes do not wait for files from a leader that has gone silent', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'silent' });
  await run('node1', 'PutObject', { Bucket: 'silent', Key: 'old', Body: randomBytes(200_000) });
  await cluster.settled();
  const leader = await cluster.leader();
  const others = names.filter((name) => name !== leader);
  // A client sends a part of its data, and then nothing for now.
  const { headers } = sign({ method: 'PUT', path: '/silent/slow', headers: { host: `127.0.0.1:${nodes.get(leader).port}` }, payloadHash: 'UNSIGNED-PAYLOAD', credentials });
  const socket = connect(nodes.get(leader).port, '127.0.0.1');
  t.after(() => socket.destroy());
  socket.on('error', () => {}).write(`PUT /silent/slow HTTP/1.1\r\ncontent-length: 9000000\r\n${Object.entries(headers).map(([name, value]) => `${name}: ${value}\r\n`).join('')}\r\n`);
  socket.write(randomBytes(4_000_000));
  await tick(500);
  cluster.cut(leader);
  await cluster.leader(others);
  await run(others[0], 'DeleteObject', { Bucket: 'silent', Key: 'old' });
  const files = async (name) => {
    const root = join(nodes.get(name).directory, 'blobs');
    return (await Promise.all((await readdir(root)).map((folder) => readdir(join(root, folder)).catch(() => [])))).flat().length;
  };
  await eventually(async () => { for (const name of others) assert.equal(await files(name), 0, name); }, 10_000);
  cluster.cut(leader, false);
  await cluster.settled();
  const started = performance.now();
  assert.equal(await cluster.kill(others[0], 'SIGTERM'), 0);
  assert.ok(performance.now() - started < 5000);
});

test('nobody waits for a leader whose machine is gone', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { names } = cluster;
  await cluster.run('node1', 'CreateBucket', { Bucket: 'gone' });
  const leader = await cluster.leader();
  const others = names.filter((name) => name !== leader);
  const client = cluster.client(others[0], { requestHandler: { httpAgent: { maxSockets: 100 } } });
  let [stopping, longest, written] = [false, 0, 0];
  const workers = Array.from({ length: 30 }, async (_, id) => {
    for (let count = 0; !stopping; count++) {
      const started = performance.now();
      const command = count % 3 ? new sdk.PutObjectCommand({ Bucket: 'gone', Key: `${id}`, Body: 'x' }) : new sdk.DeleteObjectCommand({ Bucket: 'gone', Key: `${id}` });
      await client.send(command, { abortSignal: AbortSignal.timeout(30_000) }).then(() => { written++; }, ({ name }) => assert.equal(name, 'ServiceUnavailable'));
      longest = Math.max(longest, performance.now() - started);
    }
  });
  await tick(1000);
  cluster.cut(leader);
  await cluster.leader(others);
  const before = written;
  await eventually(() => assert.ok(written > before + 30));
  stopping = true;
  await Promise.all(workers);
  assert.ok(longest < 16_000, `${longest}`);
});

test('no request waits for ever on a connection that has gone silent', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { names, nodes } = cluster;
  await cluster.run('node1', 'CreateBucket', { Bucket: 'silent' });
  await cluster.run('node1', 'PutObject', { Bucket: 'silent', Key: 'key', Body: 'x' });
  const leader = await cluster.leader();
  const [other] = names.filter((name) => name !== leader);
  const timed = async (request) => {
    const started = performance.now();
    const { status } = await request;
    return { status, elapsed: performance.now() - started };
  };
  const read = () => timed(raw(nodes.get(other), 'GET', '/silent/key'));
  const write = () => timed(raw(nodes.get(other), 'PUT', '/silent/new', { body: 'y'.repeat(100_000) }));
  /** Keeps connections busy, so that some are in use and others wait to be used again. */
  const busy = async (action) => {
    let stopping = false;
    const results = [];
    const workers = Array.from({ length: 6 }, async (_, index) => { while (!stopping) results.push(await (index % 2 ? read() : write())); });
    await tick(1000);
    await action();
    stopping = true;
    await Promise.all(workers);
    return results;
  };

  // Only the connections are lost, not the machine: a new one works.
  const silent = await busy(async () => { cluster.silence(other); await tick(1000); });
  assert.ok(silent.every(({ status, elapsed }) => [200, 503].includes(status) && elapsed < 13_000), JSON.stringify(silent.filter(({ elapsed }) => elapsed > 5000)));
  await eventually(async () => assert.deepEqual([(await read()).status, (await write()).status], [200, 200]));

  // The node cannot reach anybody, and tries again and again to elect a leader.
  const lonely = await busy(async () => { cluster.cut(other); await tick(3000); });
  assert.equal((await read()).status, 503);
  assert.ok(lonely.every(({ status, elapsed }) => [200, 503].includes(status) && elapsed < 25_000), JSON.stringify(lonely.filter(({ elapsed }) => elapsed > 5000)));
  cluster.cut(other, false);
  await cluster.settled();
});

test('a node reads on from others when the object is deleted or the sender lost, before it has the file itself', async (t) => {
  const cluster = await startCluster({ args: ['--request-log'] });
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'late' });
  const leader = await cluster.leader();
  const late = names.find((name) => name !== leader);
  await cluster.kill(late);
  const objects = Array.from({ length: 10 }, (_, index) => ({ Key: `${index}`, Body: randomBytes(index < 5 ? 4_000_000 : 16_000_000) }));
  for (const { Key, Body } of objects) await run(leader, 'PutObject', { Bucket: 'late', Key, Body });
  cluster.slow(late, 1e6);
  cluster.start(late);
  await eventually(async () => assert.ok((await cluster.metrics(late)).s3_cluster_missing_files > 5));
  const answered = (operation) => nodes.get(late).output.split(`"operation":"${operation}"`).length - 1;
  // At first it leaves the questions to the node that leads.
  await eventually(async () => {
    await run(late, 'HeadObject', { Bucket: 'late', Key: '0' });
    assert.ok(answered('HeadObject'));
  });
  const reads = await Promise.all(objects.map(async ({ Key }) => {
    const pieces = (await run(late, 'GetObject', { Bucket: 'late', Key })).Body[Symbol.asyncIterator]();
    return { pieces, chunks: [(await pieces.next()).value] };
  }));
  assert.ok((await cluster.metrics(late)).s3_cluster_missing_files > 3);
  await run(leader, 'DeleteObjects', { Bucket: 'late', Delete: { Objects: objects.slice(0, 5).map(({ Key }) => ({ Key })) } });
  const files = async (name) => {
    const root = join(nodes.get(name).directory, 'blobs');
    return (await Promise.all((await readdir(root)).map((folder) => readdir(join(root, folder)).catch(() => [])))).flat().length;
  };
  await eventually(async () => { for (const name of names) if (name !== late) assert.equal(await files(name), 5, name); }, 20_000);
  cluster.slow(late, undefined);
  for (const [index, { pieces, chunks }] of reads.entries()) {
    // The other node has the rest as well.
    if (index === 5) await cluster.kill(leader);
    for (let piece = await pieces.next(); !piece.done; piece = await pieces.next()) chunks.push(piece.value);
    assert.ok(Buffer.concat(chunks).equals(objects[index].Body));
  }
  await eventually(() => assert.equal(answered('GetObject'), objects.length));
  assert.ok(!cluster.output().includes('MaxListeners'), cluster.output());
  cluster.start(leader);
  await cluster.settled();
});

test('requests mean the same at every node, also unusual ones', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { run, names, nodes } = cluster;
  await run('node1', 'CreateBucket', { Bucket: 'odd' });
  /** Sends the headers exactly as they are. */
  const send = async (name, method, path, { version = '1.1', host = true, more = {}, body = '' } = {}) => {
    const { headers: { host: signedHost, ...headers } } = sign({ method, path, headers: { host: 'somewhere' }, body, credentials });
    const socket = connect(nodes.get(name).port, '127.0.0.1');
    socket.on('error', () => {}).write(`${method} ${path} HTTP/${version}\r\n${Object.entries({ ...(host ? { host: signedHost } : {}), ...headers, connection: 'close', ...more }).map(([key, value]) => `${key}: ${value}\r\n`).join('')}\r\n${body}`);
    let answer = '';
    for await (const chunk of socket) answer += chunk;
    return [Number(answer.split(' ')[1]), errorCode(answer)];
  };
  for (const name of names) {
    await run(name, 'PutObject', { Bucket: 'odd', Key: 'key', Body: 'precious' });
    // Without a length it is an error, and no order to empty the object.
    assert.deepEqual(await send(name, 'PUT', '/odd/key'), [411, 'MissingContentLength'], name);
    assert.equal(await text(await run(name, 'GetObject', { Bucket: 'odd', Key: 'key' })), 'precious');
    assert.deepEqual(await send(name, 'PUT', '/odd/key', { more: { 'content-length': 1, trailer: 'x' }, body: 'y' }), [200, undefined], name);
    assert.deepEqual(await send(name, 'PUT', '/odd/other', { version: '1.0', host: false, more: { 'content-length': 0 } }), [403, 'SignatureDoesNotMatch'], name);
  }
});

test('bytes that are no request do not end up in the answer that is on its way', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const data = Buffer.alloc(20_000_000, 'x');
  await cluster.run('node1', 'CreateBucket', { Bucket: 'mixed' });
  await cluster.run('node1', 'PutObject', { Bucket: 'mixed', Key: 'key', Body: data });
  await cluster.settled();
  for (const name of cluster.names) {
    const { port } = cluster.nodes.get(name);
    const { headers } = sign({ method: 'GET', path: '/mixed/key', headers: { host: `127.0.0.1:${port}` }, body: '', credentials });
    const socket = connect(port, '127.0.0.1');
    const chunks = [];
    socket.on('error', () => {}).on('data', (chunk) => {
      chunks.push(chunk);
      if (chunks.length > 1) return;
      socket.pause();
      socket.write('NOT HTTP AT ALL\r\n\r\n');
      setTimeout(() => socket.resume(), 200);
    });
    socket.write(`GET /mixed/key HTTP/1.1\r\n${Object.entries(headers).map(([key, value]) => `${key}: ${value}\r\n`).join('')}\r\n`);
    await once(socket, 'close');
    const all = Buffer.concat(chunks);
    assert.ok(all.subarray(all.indexOf('\r\n\r\n') + 4).equals(data), name);
  }
});

test('a cluster takes over the data of one server, and one node can go on alone', async (t) => {
  const cluster = await startCluster({ start: false });
  t.after(() => cluster.stop());
  const { names, nodes, run } = cluster;
  const big = randomBytes(2_000_000);
  const fill = async (name, bucket) => {
    const child = spawn(process.execPath, [bin, 'serve', '--data-dir', nodes.get(name).directory, '--port', nodes.get(name).port], { env: { ...process.env, S3_ACCESS_KEY_ID: credentials.accessKeyId, S3_SECRET_ACCESS_KEY: credentials.secretAccessKey } });
    await once(child.stdout, 'data');
    await run(name, 'CreateBucket', { Bucket: bucket });
    await run(name, 'PutObject', { Bucket: bucket, Key: 'big', Body: big });
    child.kill('SIGTERM');
    await once(child, 'exit');
  };
  await fill('node2', 'older');
  await fill('node3', 'other');
  for (const name of names) cluster.start(name);
  // Nobody may lose data without having been asked.
  await eventually(() => { assert.match(cluster.output(), /node\d and node\d have data of their own. A new cluster can take over only one of them/u); });
  assert.equal((await fetch(`http://127.0.0.1:${nodes.get('node1').admin}/health`)).status, 503);
  await cluster.kill('node3');
  await cluster.wipe('node3');
  cluster.start('node3');
  await cluster.settled();
  assert.equal((await run('node3', 'ListBuckets')).Buckets.map(({ Name }) => Name).join(), 'older');
  assert.deepEqual(Buffer.from(await (await run('node1', 'GetObject', { Bucket: 'older', Key: 'big' })).Body.transformToByteArray()), big);

  // Without the options for the cluster, a node would change its data behind the back of the others.
  for (const name of names) await cluster.kill(name, 'SIGTERM');
  const { directory, port } = nodes.get('node1');
  const alone = await command(['serve', '--data-dir', directory, '--port', String(port)]);
  assert.ok(alone.code === 1 && alone.output.includes('belongs to a node of a cluster'), alone.output);
  await assert.rejects(FileObjectStore.open({ directory }), /belongs to a node of a cluster/u);
  // Two of three machines are gone for good. What the last one has becomes a new cluster.
  await rm(join(directory, 'cluster.sqlite'));
  for (const suffix of ['-wal', '-shm']) await rm(join(directory, 'cluster.sqlite' + suffix), { force: true });
  await cluster.wipe('node2');
  await rename(nodes.get('node3').directory, join(cluster.directory, 'old'));
  for (const name of names) cluster.start(name);
  await cluster.settled();
  assert.equal((await run('node3', 'HeadObject', { Bucket: 'older', Key: 'big' })).ContentLength, big.length);
  // One that comes back later stays out, since it belongs to the old cluster.
  await cluster.kill('node3');
  await cluster.wipe('node3');
  await rename(join(cluster.directory, 'old'), nodes.get('node3').directory);
  cluster.start('node3');
  await eventually(() => { assert.match(nodes.get('node3').output, /node\d belongs to another cluster than node3/u); });
  await run('node1', 'PutObject', { Bucket: 'older', Key: 'new', Body: 'new' });
  await cluster.kill('node3');
  await cluster.wipe('node3');
  cluster.start('node3');
  await cluster.settled();
  assert.equal(await text(await run('node3', 'GetObject', { Bucket: 'older', Key: 'new' })), 'new');
});

test('replication can be started again from outside of the cluster', async (t) => {
  const target = await FileObjectStore.open({ directory: await mkdtemp(join(tmpdir(), 's3-platform-replica-')) });
  t.after(async () => { await target.close(); await rm(target.directory, { recursive: true, force: true }); });
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const { file } = cluster.nodes.get('node1');
  await cluster.run('node1', 'CreateBucket', { Bucket: 'plain' });
  const refused = await command(['resync', '--cluster-file', file, '--bucket', 'plain']);
  assert.ok(refused.code === 1 && refused.output.includes('has no enabled replication rules'), refused.output);
  const unknown = await command(['resync', '--cluster-file', file, '--bucket', 'unknown']);
  assert.ok(unknown.code === 1 && unknown.output.includes('does not exist'), unknown.output);
  const stranger = join(cluster.directory, 'stranger.json');
  await writeFile(stranger, JSON.stringify({ ...JSON.parse(await readFile(file, 'utf8')), secret: 'x'.repeat(40) }), { mode: 0o600 });
  const strange = await command(['resync', '--cluster-file', stranger, '--bucket', 'plain']);
  assert.ok(strange.code === 1 && strange.output.includes('No node of the cluster leads right now'), strange.output);
});

test('mistakes in the configuration of a cluster have clear messages', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-options-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const nodes = { a: '10.0.0.1:9100', b: '10.0.0.2:9100', c: '10.0.0.3:9100' };
  const secret = 'x'.repeat(32);
  const file = join(directory, 'cluster.json');
  const attempt = async (content, args = ['--cluster-node', 'a']) => {
    await writeFile(file, typeof content === 'string' ? content : JSON.stringify(content), { mode: 0o600 });
    const { code, output } = await command(['serve', '--data-dir', join(directory, 'data'), '--cluster-file', file, ...args]);
    assert.equal(code, 1);
    return output;
  };
  assert.match(await attempt('{'), /must contain an object with a secret/u);
  assert.match(await attempt({ secret, nodes: ['a', 'b', 'c'], more: 1 }), /cluster file/u);
  assert.match(await attempt({ secret, nodes: { a: 1 } }), /must contain an object with a secret/u);
  assert.match(await attempt({ secret: 'short', nodes }), /at least 32 characters/u);
  assert.match(await attempt({ secret, nodes: { a: nodes.a, b: nodes.b } }), /3, 5 or 7 nodes/u);
  assert.match(await attempt({ secret, nodes: { ...nodes, c: '10.0.0.3' } }), /is not an address with a port/u);
  assert.match(await attempt({ secret, nodes: { ...nodes, c: nodes.a } }), /the same address/u);
  assert.match(await attempt({ secret, nodes: { a: nodes.a, b: nodes.b, 'c d': nodes.c } }), /not a name for a node/u);
  assert.match(await attempt({ secret, nodes }, []), /Say which node of the cluster this is/u);
  assert.match(await attempt({ secret, nodes }, ['--cluster-node', 'z']), /does not name the node "z"/u);
  assert.match(await attempt({ secret, nodes }, ['--cluster-node', 'a', '--workers', '2']), /--workers must be 1/u);
  assert.match((await command(['serve', '--cluster-node', 'a'])).output, /with --cluster-file/u);
});

test('a node reads damaged data from another one and repairs its copy', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const leader = await cluster.leader();
  const follower = cluster.names.find((name) => name !== leader);
  await cluster.run(leader, 'CreateBucket', { Bucket: 'heal' });
  const body = randomBytes(1_300_000);
  await cluster.run(leader, 'PutObject', { Bucket: 'heal', Key: 'a', Body: body });
  // Reads come from the node itself only once it has the object.
  await eventually(() => {
    for (const name of cluster.names) {
      const database = new DatabaseSync(join(cluster.nodes.get(name).directory, 'metadata.sqlite'), { readOnly: true });
      try { assert.equal(database.prepare('SELECT count(*) AS n FROM crcs').get().n, 1); } finally { database.close(); }
    }
  });
  await cluster.settled();
  const fileOf = async (name) => {
    const root = join(cluster.nodes.get(name).directory, 'blobs');
    const [file] = (await Promise.all((await readdir(root)).map(async (folder) => (await readdir(join(root, folder))).map((entry) => join(root, folder, entry))))).flat();
    return file;
  };
  const damage = async (name, ...positions) => {
    const file = await fileOf(name);
    const bytes = await readFile(file);
    for (const position of positions) bytes[position] ^= 1;
    await writeFile(file, bytes);
  };
  const get = async (name, more = {}) => Buffer.from(await (await cluster.run(name, 'GetObject', { Bucket: 'heal', Key: 'a', ...more })).Body.transformToByteArray());
  // A follower passes reads to the leader until it is ready to answer them itself.
  assert.ok((await get(follower)).equals(body));
  await tick(1000);
  // A block in the first piece, and one in a later piece, after the answer has begun.
  await damage(follower, 5 * 65_536 + 7, 1_200_000);
  assert.ok((await get(follower)).equals(body));
  await eventually(async () => assert.ok((await readFile(await fileOf(follower))).equals(body)));
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /The data of "a" is damaged on this node/u));
  // The file is in place a moment before the node says so.
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /is repaired/u));
  // A range needs only its own blocks.
  await damage(follower, 700_000);
  assert.ok((await get(follower, { Range: 'bytes=699990-700010' })).equals(body.subarray(699_990, 700_011)));
  await eventually(async () => assert.ok((await readFile(await fileOf(follower))).equals(body)));
  // So does a file that is too short to be read.
  await truncate(await fileOf(follower), 1_000_000);
  assert.ok((await get(follower)).equals(body));
  await eventually(async () => assert.ok((await readFile(await fileOf(follower))).equals(body)));
  // A node whose copy is damaged as well is passed over.
  const [first, second] = cluster.names.filter((name) => name !== follower).sort((a, b) => Number(b === leader) - Number(a === leader));
  await damage(follower, 900_000);
  await damage(first, 900_001);
  assert.ok((await get(follower)).equals(body));
  await eventually(async () => assert.ok((await readFile(await fileOf(follower))).equals(body)));
  // If every copy is damaged, nobody gets the data.
  for (const name of cluster.names) await damage(name, 100);
  await assert.rejects(get(follower), fails(500, 'InternalError'));
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /block 0 of "a" does not match its CRC-32 on any node/u));
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /no other node has a good copy/u));
});


/** The data files of a node, by name. Every node gives a file the same name. */
async function dataFiles(cluster, name) {
  const root = join(cluster.nodes.get(name).directory, 'blobs');
  return (await Promise.all((await readdir(root)).map(async (folder) => (await readdir(join(root, folder))).map((entry) => join(folder, entry))))).flat().sort();
}
const pathOf = (cluster, name, file) => join(cluster.nodes.get(name).directory, 'blobs', file);
/** Every node has the same keys. */
async function keysFile(t) {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-keys-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, 'keys.json');
  await writeFile(file, JSON.stringify({ 'aws/s3': randomBytes(32).toString('base64') }), { mode: 0o600 });
  return file;
}
async function untilEveryNodeHasCrcs(cluster, count) {
  await eventually(() => {
    for (const name of cluster.names) {
      const database = new DatabaseSync(join(cluster.nodes.get(name).directory, 'metadata.sqlite'), { readOnly: true });
      try { assert.equal(database.prepare('SELECT count(DISTINCT blob) AS n FROM crcs').get().n, count); } finally { database.close(); }
    }
  });
}

test('every node scrubs its files, and repairs encrypted ones as well', async (t) => {
  const cluster = await startCluster({ args: ['--scrub-interval', '0.0003', '--scrub-rate', '50', '--encryption-keys-file', await keysFile(t)] });
  t.after(() => cluster.stop());
  const leader = await cluster.leader();
  const follower = cluster.names.find((name) => name !== leader);
  await cluster.run(leader, 'CreateBucket', { Bucket: 'scrub' });
  // More damaged files than are repaired at once.
  const bodies = Object.fromEntries(['plain', 'secret', 'p1', 'p2', 'p3', 'p4'].map((Key) => [Key, randomBytes(400_000)]));
  for (const [Key, Body] of Object.entries(bodies)) await cluster.run(leader, 'PutObject', { Bucket: 'scrub', Key, Body, ...(Key === 'secret' ? { ServerSideEncryption: 'AES256' } : {}) });
  await untilEveryNodeHasCrcs(cluster, 6);
  await cluster.settled();
  const files = await dataFiles(cluster, follower);
  assert.equal(files.length, 6);
  const good = await Promise.all(files.map((file) => readFile(pathOf(cluster, leader, file))));
  for (const file of files) {
    const bytes = await readFile(pathOf(cluster, follower, file));
    bytes[123_456] ^= 1;
    await writeFile(pathOf(cluster, follower, file), bytes);
  }
  // Nobody reads them. The scrub finds them anyway.
  await eventually(async () => { for (const [index, file] of files.entries()) assert.ok((await readFile(pathOf(cluster, follower, file))).equals(good[index]), file); }, 30_000);
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /The data of "plain" is damaged on this node/u));
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /The data of "secret" is damaged on this node/u));
  await eventually(async () => assert.equal((await cluster.metrics(follower)).s3_repaired_files_total, 6));
  await eventually(async () => assert.ok((await cluster.metrics(follower)).s3_scrubbed_bytes_total > 2_400_000));
  for (const Key of Object.keys(bodies)) {
    const { Body } = await cluster.run(follower, 'GetObject', { Bucket: 'scrub', Key });
    assert.ok(Buffer.from(await Body.transformToByteArray()).equals(bodies[Key]), Key);
  }
});

test('a node whose copy of encrypted data does not decrypt checks the file and repairs it', async (t) => {
  const cluster = await startCluster({ args: ['--encryption-keys-file', await keysFile(t)] });
  t.after(() => cluster.stop());
  const leader = await cluster.leader();
  const follower = cluster.names.find((name) => name !== leader);
  await cluster.run(leader, 'CreateBucket', { Bucket: 'sealed' });
  const body = randomBytes(300_000);
  await cluster.run(leader, 'PutObject', { Bucket: 'sealed', Key: 'secret', Body: body, ServerSideEncryption: 'AES256' });
  await untilEveryNodeHasCrcs(cluster, 1);
  await cluster.settled();
  const get = async () => Buffer.from(await (await cluster.run(follower, 'GetObject', { Bucket: 'sealed', Key: 'secret' })).Body.transformToByteArray());
  // A follower passes reads to the leader until it is ready to answer them itself.
  assert.ok((await get()).equals(body));
  await tick(1000);
  const [file] = await dataFiles(cluster, follower);
  const good = await readFile(pathOf(cluster, leader, file));
  const bytes = Buffer.from(good);
  bytes[1000] ^= 1;
  await writeFile(pathOf(cluster, follower, file), bytes);
  await assert.rejects(get());
  await eventually(async () => assert.ok((await readFile(pathOf(cluster, follower, file))).equals(good)));
  assert.ok((await get()).equals(body));
  await eventually(() => assert.match(cluster.nodes.get(follower).output, /The data of "secret" is damaged on this node/u));
});

test('a node that fetches a damaged copy of a file fetches a good one instead', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const leader = await cluster.leader();
  const [away, other] = cluster.names.filter((name) => name !== leader);
  await cluster.run(leader, 'CreateBucket', { Bucket: 'fetch' });
  await cluster.settled();
  await cluster.kill(away);
  const body = randomBytes(1_300_000);
  await cluster.run(leader, 'PutObject', { Bucket: 'fetch', Key: 'a', Body: body });
  await eventually(async () => assert.equal((await dataFiles(cluster, other)).length, 1));
  const [file] = await dataFiles(cluster, leader);
  const good = await readFile(pathOf(cluster, other, file));
  const bytes = Buffer.from(good);
  bytes[1_000_000] ^= 1;
  await writeFile(pathOf(cluster, leader, file), bytes);
  // The node that leads is asked first.
  cluster.start(away);
  await eventually(async () => assert.ok((await readFile(pathOf(cluster, away, file))).equals(good)), 20_000);
  await cluster.settled();
  await eventually(() => assert.match(cluster.nodes.get(away).output, /that this node fetched is damaged, and is fetched again from another node/u));
});

test('a node whose fetched copy is damaged while no good one can be had keeps trying', async (t) => {
  const cluster = await startCluster();
  t.after(() => cluster.stop());
  const leader = await cluster.leader();
  const [away, other] = cluster.names.filter((name) => name !== leader);
  await cluster.run(leader, 'CreateBucket', { Bucket: 'fetch' });
  await cluster.settled();
  await cluster.kill(away);
  await cluster.run(leader, 'PutObject', { Bucket: 'fetch', Key: 'a', Body: randomBytes(1_300_000) });
  await eventually(async () => assert.equal((await dataFiles(cluster, other)).length, 1));
  const [file] = await dataFiles(cluster, leader);
  const good = await readFile(pathOf(cluster, other, file));
  const bytes = Buffer.from(good);
  bytes[1_000_000] ^= 1;
  await writeFile(pathOf(cluster, leader, file), bytes);
  // The only good copy is away while the node fetches the damaged one.
  await cluster.kill(other);
  cluster.start(away);
  await eventually(() => assert.match(cluster.nodes.get(away).output, /could not be repaired, because no other node has a good copy/u), 30_000);
  cluster.start(other);
  await eventually(async () => assert.ok((await readFile(pathOf(cluster, away, file))).equals(good)), 60_000);
});
