import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readdir, readFile, rm, truncate, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { promisify } from 'node:util';
import {
  CreateBucketCommand, GetObjectCommand, ListObjectsV2Command, PutBucketLifecycleConfigurationCommand, PutBucketLoggingCommand,
  PutBucketNotificationConfigurationCommand, PutBucketPolicyCommand, PutBucketReplicationCommand, PutBucketVersioningCommand, PutObjectCommand, S3Client,
} from '@aws-sdk/client-s3';
import { FileObjectStore, objectBody } from '../dist/index.js';
import { eventually } from './support/server.mjs';
import { sign } from './support/signer.mjs';

const executable = new URL('../dist/bin.js', import.meta.url).pathname;
const admin = { accessKeyId: 'ADMINKEY', secretAccessKey: 'admin-test-secret-1234' };
const writer = { accessKeyId: 'WRITERKEY', secretAccessKey: 'writer-test-secret-1234' };
const status = (code) => (error) => error.$metadata?.httpStatusCode === code;

async function start(directory, credentialsFile, options = []) {
  const child = spawn(process.execPath, [executable, 'serve', '--port', '0', '--data-dir', directory,
    '--credentials-file', credentialsFile, ...options], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
  const lines = createInterface({ input: child.stdout });
  const output = [];
  lines.on('line', (line) => output.push(line));
  let timeout;
  try {
    const endpoint = await new Promise((resolve, reject) => {
      timeout = setTimeout(() => reject(new Error('Server startup timed out: ' + stderr)), 15_000);
      child.once('error', reject);
      child.once('exit', (code) => reject(new Error(`Server exited with ${code}: ${stderr}`)));
      lines.on('line', (line) => {
        const match = /^S3 endpoint listening on (http:\/\/127\.0\.0\.1:\d+)$/u.exec(line);
        if (match) resolve(match[1]);
      });
    });
    return {
      endpoint, output, pid: child.pid, // Node.js 22 calls its SQLite module experimental.
      get stderr() { return stderr.replace(/^\(node:\d+\) ExperimentalWarning: SQLite .*\n\(Use .*\n/gmu, ''); },
      async stop() {
        if (child.exitCode !== null || child.signalCode !== null) return;
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        const [code, signal] = await exited;
        assert.equal(signal, null);
        assert.equal(code, 0, stderr);
      },
    };
  } catch (error) {
    child.kill('SIGKILL');
    throw error;
  } finally { clearTimeout(timeout); }
}

test('CLI serves scoped keys and retains objects after a graceful restart', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-cli-'));
  const credentialsFile = join(directory, 'keys.json');
  await writeFile(credentialsFile, JSON.stringify([
    { ...admin, grants: [{ bucket: '*', actions: ['*'] }] },
    { ...writer, grants: [{ bucket: 'private-bucket', prefix: 'team/', actions: ['s3:PutObject', 's3:ListBucket'] }] },
  ]), { mode: 0o600 });
  let running;
  let adminClient;
  let writerClient;
  t.after(async () => {
    adminClient?.destroy();
    writerClient?.destroy();
    await running?.stop();
    await rm(directory, { recursive: true, force: true });
  });
  const connect = (endpoint, credentials) => new S3Client({ endpoint, region: 'us-east-1', forcePathStyle: true, credentials });
  running = await start(join(directory, 'data'), credentialsFile);
  adminClient = connect(running.endpoint, admin);
  writerClient = connect(running.endpoint, writer);
  const Bucket = 'private-bucket';
  const Key = 'team/commit';
  await adminClient.send(new CreateBucketCommand({ Bucket }));
  await writerClient.send(new PutObjectCommand({ Bucket, Key, Body: 'first', IfNoneMatch: '*' }));
  await assert.rejects(writerClient.send(new PutObjectCommand({ Bucket, Key, Body: 'next', IfMatch: '"wrong"' })), status(403));
  await assert.rejects(writerClient.send(new PutObjectCommand({ Bucket, Key: 'other/commit', Body: 'no' })), status(403));
  await assert.rejects(writerClient.send(new GetObjectCommand({ Bucket, Key })), status(403));
  await assert.rejects(writerClient.send(new ListObjectsV2Command({ Bucket })), status(403));
  const listing = await writerClient.send(new ListObjectsV2Command({ Bucket, Prefix: 'team/' }));
  assert.equal(listing.Contents[0].Key, Key);
  adminClient.destroy();
  writerClient.destroy();
  await running.stop();
  running = await start(join(directory, 'data'), credentialsFile);
  adminClient = connect(running.endpoint, admin);
  const result = await adminClient.send(new GetObjectCommand({ Bucket, Key }));
  assert.equal(await result.Body.transformToString(), 'first');
});

test('CLI checks credential file permissions and exposes help', async () => {
  const exec = promisify(execFile);
  assert.match((await exec(process.execPath, [executable, '--help'])).stdout, /s3-platform serve/u);
  if (process.platform === 'win32') return;
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-keys-'));
  try {
    const path = join(directory, 'keys.json');
    await writeFile(path, '[]', { mode: 0o644 });
    await assert.rejects(exec(process.execPath, [executable, 'serve', '--credentials-file', path]),
      (error) => /private regular file/u.test(error.stderr));
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('CLI exits cleanly when startup configuration fails', async () => {
  const exec = promisify(execFile);
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-startup-'));
  try {
    const keys = join(directory, 'keys.json');
    const tls = join(directory, 'invalid.pem');
    await writeFile(keys, JSON.stringify([{ ...admin, grants: [{ bucket: '*', actions: ['*'] }] }]), { mode: 0o600 });
    await writeFile(tls, 'invalid certificate');
    const args = [executable, 'serve', '--data-dir', join(directory, 'data'), '--credentials-file', keys];
    await assert.rejects(exec(process.execPath, [...args, '--region', 'INVALID'], { timeout: 5000 }),
      (error) => error.code === 1 && /Invalid S3 region/u.test(error.stderr));
    await assert.rejects(exec(process.execPath, [...args, '--tls-cert', tls, '--tls-key', tls], { timeout: 5000 }),
      (error) => error.code === 1 && !error.killed);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('CLI runs every service', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-services-'));
  const file = async (name, value) => {
    const path = join(directory, name);
    await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600 });
    return path;
  };
  const events = [];
  const hook = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; }).on('end', () => { events.push(...JSON.parse(body).Records); response.end(); });
  }).listen(0, '127.0.0.1');
  await once(hook, 'listening');
  const exec = promisify(execFile);
  const queue = 'arn:aws:sqs:us-east-1:111111111111:queue';
  const running = await start(join(directory, 'data'), await file('keys.json', { accounts: [{ id: '111111111111', displayName: 'First' }], keys: [{ ...admin, account: '111111111111' }] }), [
    '--admin-port', '0', '--request-log', '--lifecycle-interval', '0.1', '--lifecycle-day', '0.1', '--access-log-interval', '0.2', '--scrub-interval', '0.0003',
    '--event-targets-file', await file('targets.json', { [queue]: { url: `http://127.0.0.1:${hook.address().port}/` } }),
    '--encryption-keys-file', await file('enc.json', (await exec(process.execPath, [executable, 'generate-key'])).stdout),
  ]);
  const client = new S3Client({ endpoint: running.endpoint, region: 'us-east-1', forcePathStyle: true, credentials: admin });
  t.after(async () => { client.destroy(); hook.closeAllConnections(); hook.close(); await running.stop(); await rm(directory, { recursive: true, force: true }); });
  const run = (Command, input) => client.send(new Command({ Bucket: 'services', ...input }));
  await run(CreateBucketCommand);
  await run(CreateBucketCommand, { Bucket: 'services-logs' });
  await run(PutBucketNotificationConfigurationCommand, { NotificationConfiguration: { QueueConfigurations: [{ QueueArn: queue, Events: ['s3:ObjectCreated:*', 's3:LifecycleExpiration:*'] }] } });
  await run(PutBucketPolicyCommand, { Bucket: 'services-logs', Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: 'arn:aws:s3:::services-logs/*' }] }) });
  await run(PutBucketLoggingCommand, { BucketLoggingStatus: { LoggingEnabled: { TargetBucket: 'services-logs', TargetPrefix: '' } } });
  assert.equal((await run(PutObjectCommand, { Key: 'a', Body: 'x', ServerSideEncryption: 'AES256' })).ServerSideEncryption, 'AES256');
  await run(PutBucketLifecycleConfigurationCommand, { LifecycleConfiguration: { Rules: [{ ID: 'x', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: 1 } }] } });
  await eventually(() => assert.deepEqual(events.map(({ eventName }) => eventName), ['ObjectCreated:Put', 'LifecycleExpiration:Delete']));
  await eventually(async () => assert.ok((await run(ListObjectsV2Command, { Bucket: 'services-logs' })).KeyCount > 0));
  const [, address] = /^Health and metrics on (http:\/\/\S+)$/u.exec(running.output[0]);
  assert.equal(await (await fetch(address + '/health')).text(), 'ok\n');
  assert.match(await (await fetch(address + '/metrics')).text(), /^s3_requests_total\{operation="PutObject",status="200"\} 1$/mu);
  // The scrub checks the files, and notes when it is done, so that a restart does not begin it again. The rule above would expire the object.
  await run(CreateBucketCommand, { Bucket: 'services-data' });
  await run(PutObjectCommand, { Bucket: 'services-data', Key: 'large', Body: Buffer.alloc(300_000, 'y'), ServerSideEncryption: 'AES256' });
  await eventually(async () => assert.match(await (await fetch(address + '/metrics')).text(), /^s3_scrubbed_bytes_total [1-9]\d{5,}$/mu), 20_000);
  await eventually(async () => assert.equal(typeof JSON.parse(await readFile(join(directory, 'data', 'scrub.json'), 'utf8')).finished, 'number'));
  assert.match(await (await fetch(address + '/metrics')).text(), /^s3_damaged_files_total 0$/mu);
  assert.equal((await fetch(address + '/other')).status, 404);
  const logged = running.output.filter((line) => line.startsWith('{')).map((line) => JSON.parse(line)).find(({ operation }) => operation === 'PutObject');
  assert.deepEqual([logged.key, logged.status, logged.principal], ['a', 200, 'arn:aws:iam::111111111111:root']);
  assert.equal(running.stderr, '');
});

test('CLI shares the work between processes', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-workers-'));
  const events = [];
  const hook = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; }).on('end', () => { events.push(...JSON.parse(body).Records); response.end(); });
  }).listen(0, '127.0.0.1');
  await once(hook, 'listening');
  const queue = 'arn:aws:sqs:us-east-1:111111111111:queue';
  const [keys, targets] = [join(directory, 'keys.json'), join(directory, 'targets.json')];
  await writeFile(keys, JSON.stringify([admin]), { mode: 0o600 });
  await writeFile(targets, JSON.stringify({ [queue]: { url: `http://127.0.0.1:${hook.address().port}/` } }), { mode: 0o600 });
  const running = await start(join(directory, 'data'), keys, ['--workers', '3', '--admin-port', '0', '--request-log', '--event-targets-file', targets]);
  const client = new S3Client({ endpoint: running.endpoint, region: 'us-east-1', forcePathStyle: true, credentials: admin });
  t.after(async () => { client.destroy(); hook.closeAllConnections(); hook.close(); await running.stop(); await rm(directory, { recursive: true, force: true }); });
  const run = (Command, input) => client.send(new Command({ Bucket: 'workers', ...input }));
  await run(CreateBucketCommand);
  await run(PutBucketNotificationConfigurationCommand, { NotificationConfiguration: { QueueConfigurations: [{ QueueArn: queue, Events: ['s3:ObjectCreated:*'] }] } });
  await Promise.all(Array.from({ length: 60 }, (_, index) => run(PutObjectCommand, { Key: String(index), Body: Buffer.alloc(index % 3 ? 1000 : 300_000, 'x') })));
  assert.equal((await run(ListObjectsV2Command)).KeyCount, 60);
  await eventually(() => assert.equal(events.length, 60));
  const [, address] = /^Health and metrics on (http:\/\/\S+)$/u.exec(running.output[0]);
  const health = async () => (await fetch(address + '/health')).status;
  assert.equal(await health(), 200);
  await eventually(async () => assert.match(await (await fetch(address + '/metrics')).text(), /^s3_requests_total\{operation="PutObject",status="200"\} 60$/mu));

  // A worker that dies is replaced, and requests go on.
  const children = async () => (await promisify(execFile)('ps', ['-o', 'pid=', '--ppid', String(running.pid)])).stdout.split('\n').map(Number).filter(Boolean);
  const before = await children();
  assert.ok(before.length >= 3);
  process.kill(before[0], 'SIGKILL');
  await eventually(async () => {
    const now = await children();
    assert.ok(!now.includes(before[0]) && now.length === before.length);
    assert.equal(await health(), 200);
  });
  assert.match(running.stderr, /A worker stopped \(SIGKILL\), starting another one/u);
  assert.equal((await run(ListObjectsV2Command)).KeyCount, 60);
});

test('a worker that cannot be replaced at once is replaced later', async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [new URL('support/pool.mjs', import.meta.url).pathname], { timeout: 20_000 });
  assert.deepEqual(stdout.trimEnd().split('\n'), ['A worker stopped (SIGKILL), starting another one', 'A worker could not start', 'complete again']);
});

test('CLI keeps users of the IAM API, and all processes know them', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-users-'));
  const keys = join(directory, 'keys.json');
  await writeFile(keys, JSON.stringify([admin]), { mode: 0o600 });
  let running;
  t.after(async () => { await running?.stop(); await rm(directory, { recursive: true, force: true }); });
  const iam = async (parameters) => {
    const body = new URLSearchParams({ Version: '2010-05-08', UserName: 'ana', ...parameters }).toString();
    const headers = { host: new URL(running.endpoint).host, 'content-type': 'application/x-www-form-urlencoded' };
    const response = await fetch(running.endpoint, { method: 'POST', body, headers: sign({ method: 'POST', path: '/', headers, body, credentials: admin, service: 'iam' }).headers });
    const text = await response.text();
    assert.equal(response.status, 200, text);
    return (name) => new RegExp(`<${name}>([^<]*)`, 'u').exec(text)[1];
  };
  /** Asks over new connections, so that every process gets a part. */
  const statuses = async (credentials) => new Set(await Promise.all(Array.from({ length: 20 }, async () => {
    const headers = sign({ method: 'GET', path: '/', headers: { host: new URL(running.endpoint).host, connection: 'close' }, credentials }).headers;
    const response = await fetch(running.endpoint, { headers });
    await response.arrayBuffer();
    return response.status;
  })));
  running = await start(join(directory, 'data'), keys, ['--workers', '2']);
  await iam({ Action: 'CreateUser' });
  const created = await iam({ Action: 'CreateAccessKey' });
  const ana = { accessKeyId: created('AccessKeyId'), secretAccessKey: created('SecretAccessKey') };
  assert.deepEqual(await statuses(ana), new Set([403]));
  await iam({ Action: 'AttachUserPolicy', PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3FullAccess' });
  assert.deepEqual(await statuses(ana), new Set([200]));
  await running.stop();
  running = await start(join(directory, 'data'), keys, ['--workers', '2']);
  assert.deepEqual(await statuses(ana), new Set([200]));
  await iam({ Action: 'DeleteAccessKey', AccessKeyId: ana.accessKeyId });
  assert.deepEqual(await statuses(ana), new Set([403]));
  await running.stop();
  assert.equal(running.stderr, '');
});

test('CLI replicates between servers', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-replicas-'));
  const file = async (name, value) => { const path = join(directory, name); await writeFile(path, JSON.stringify(value), { mode: 0o600 }); return path; };
  const keys = await file('keys.json', { accounts: [{ id: '111111111111' }, { id: '222222222222' }], keys: [{ ...admin, account: '111111111111' }, { ...writer, account: '222222222222' }] });
  const second = await start(join(directory, 'second'), keys);
  const target = { endpoint: second.endpoint, ...admin, accounts: ['111111111111'] };
  const first = await start(join(directory, 'first'), keys, ['--workers', '2', '--admin-port', '0', '--replication-targets-file', await file('targets.json', { 'arn:aws:s3:::*': target })]);
  const clients = [];
  const connect = ({ endpoint }, credentials) => {
    const client = new S3Client({ endpoint, region: 'us-east-1', forcePathStyle: true, credentials });
    clients.push(client);
    return (Command, Bucket, input) => client.send(new Command({ Bucket, ...input }));
  };
  t.after(async () => { for (const client of clients) client.destroy(); await first.stop(); await second.stop(); await rm(directory, { recursive: true, force: true }); });
  const [here, there, stranger] = [connect(first, admin), connect(second, admin), connect(first, writer)];
  const versioned = async (run, bucket) => { await run(CreateBucketCommand, bucket); await run(PutBucketVersioningCommand, bucket, { VersioningConfiguration: { Status: 'Enabled' } }); };
  await versioned(here, 'copied');
  await versioned(there, 'copied');
  await versioned(stranger, 'foreign');
  await here(PutObjectCommand, 'copied', { Key: 'before', Body: 'x' });
  const rules = { Role: 'arn:aws:iam::111111111111:role/r', Rules: [{ ID: 'all', Priority: 1, Status: 'Enabled', Filter: { Prefix: '' }, DeleteMarkerReplication: { Status: 'Enabled' }, Destination: { Bucket: 'arn:aws:s3:::copied' } }] };
  // Another account cannot write to the bucket on the other server in this way.
  await assert.rejects(stranger(PutBucketReplicationCommand, 'foreign', { ReplicationConfiguration: rules }), status(400));
  await here(PutBucketReplicationCommand, 'copied', { ReplicationConfiguration: rules });
  await here(PutObjectCommand, 'copied', { Key: 'after', Body: 'x' });
  const copies = async () => (await there(ListObjectsV2Command, 'copied')).Contents?.map(({ Key }) => Key) ?? [];
  await eventually(async () => assert.deepEqual(await copies(), ['after']));
  const [, address] = /^Health and metrics on (http:\/\/\S+)$/u.exec(first.output[0]);
  await eventually(async () => assert.match(await (await fetch(address + '/metrics')).text(), /^s3_replication_waiting\{target="arn:aws:s3:::copied"\} 0$/mu));
  // The command works beside the running server.
  const resync = (...args) => promisify(execFile)(process.execPath, [executable, 'resync', '--data-dir', join(directory, 'first'), ...args]);
  assert.equal((await resync('--bucket', 'copied')).stdout, 'The server sends all versions in copied to arn:aws:s3:::copied\n');
  await eventually(async () => assert.deepEqual(await copies(), ['after', 'before']));
  await assert.rejects(resync('--bucket', 'foreign'), /has no enabled replication rules/u);
  await assert.rejects(resync('--bucket', 'missing'), /bucket does not exist/u);
  await assert.rejects(resync(), /Name the bucket/u);
  assert.equal(first.stderr, '');
});

test('CLI verifies a data directory', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-verify-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const data = join(directory, 'data');
  const store = await FileObjectStore.open({ directory: data });
  await store.createBucket({ name: 'verify', owner: 'owner' });
  for (const key of ['good', 'bad']) await store.putObject({ bucket: 'verify', key, owner: 'owner', metadata: { userMetadata: {} } }, objectBody(Buffer.alloc(100_000, key)));
  await store.close();
  const verify = () => promisify(execFile)(process.execPath, [executable, 'verify', '--data-dir', data]);
  assert.equal((await verify()).stdout, '2 object versions, 200000 bytes, 0 damaged, 0 orphan files\n');
  for (const folder of await readdir(join(data, 'blobs'))) for (const name of await readdir(join(data, 'blobs', folder))) {
    const path = join(data, 'blobs', folder, name);
    if ((await readFile(path))[0] === 'b'.charCodeAt(0)) await truncate(path, 10);
  }
  await assert.rejects(verify(), (error) => error.code === 2 && /^damaged \{"bucket":"verify","key":"bad",/u.test(error.stdout) && /1 damaged/u.test(error.stdout));
});

test('CLI refuses configurations it cannot use', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-refused-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'file.json');
  const run = async (args, extra = {}) => {
    try { await promisify(execFile)(process.execPath, [executable, 'serve', '--data-dir', join(directory, 'data'), ...args], { timeout: 5000, env: { ...process.env, S3_ACCESS_KEY_ID: admin.accessKeyId, S3_SECRET_ACCESS_KEY: admin.secretAccessKey, ...extra } }); }
    catch (error) { assert.equal(error.code, 1); return error.stderr; }
    return assert.fail('The server started');
  };
  for (const [option, contents, message] of [
    ['--event-targets-file', '[]', /must map ARNs/u], ['--event-targets-file', '{"arn:aws:sqs:us-east-1:1:x":{}}', /must map ARNs/u], ['--event-targets-file', '{', /JSON object/u],
    ['--replication-targets-file', '{"arn:aws:s3:::x":{"endpoint":"http://localhost"}}', /objects with endpoint, accessKeyId and secretAccessKey/u],
    ['--replication-targets-file', '{"arn:aws:s3:::x":{"endpoint":"localhost","accessKeyId":"a","secretAccessKey":"b"}}', /not the address of a server/u],
    ['--replication-targets-file', '{"arn:aws:s3:::x":{"endpoint":"http://localhost","accessKeyId":"a","secretAccessKey":"b","accounts":["1"]}}', /unknown account "1"/u],
    ['--replication-targets-file', '{"arn:aws:s3:::x":{"endpoint":"http://localhost","accessKeyId":"a","secretAccessKey":"b","accounts":"1"}}', /must be a list/u],
    ['--replication-targets-file', '{"arn:aws:s3:::x":{"endpoint":"http://localhost","accessKeyId":"a","secretAccessKey":"b","account":["1"]}}', /Unknown field "account" in replication targets for arn:aws:s3:::x/u],
    ['--event-targets-file', '{"arn:aws:sqs:us-east-1:1:x":{"url":"http://localhost","accounts":["1"]}}', /Event target \S+ names the unknown account "1"/u],
    ['--event-targets-file', '{"arn:aws:sqs:us-east-1:1:x":{"url":"http://localhost","header":{}}}', /Unknown field "header"/u],
    ['--credentials-file', JSON.stringify([{ ...admin, grant: [{ bucket: 'lake', actions: ['s3:GetObject'] }] }]), /Unknown field "grant" in access key/u],
    ['--encryption-keys-file', '[]', /JSON object/u], ['--encryption-keys-file', '{"aws/s3":"short"}', /32 byte/iu],
  ]) {
    await writeFile(path, contents, { mode: 0o600 });
    assert.match(await run([option, path]), message, contents);
  }
  const [keys, target] = [join(directory, 'keys.json'), '{"arn:aws:s3:::x":{"endpoint":"http://localhost","accessKeyId":"a","secretAccessKey":"b"}}'];
  await writeFile(keys, JSON.stringify({ accounts: [{ id: '1' }], keys: [{ ...admin, account: '1' }, writer] }), { mode: 0o600 });
  await writeFile(path, target, { mode: 0o600 });
  assert.match(await run(['--credentials-file', keys, '--replication-targets-file', path]), /must list the accounts/u);
  await writeFile(path, '{"arn:aws:sqs:us-east-1:1:x":{"url":"http://localhost"}}', { mode: 0o600 });
  assert.match(await run(['--credentials-file', keys, '--event-targets-file', path]), /Event target \S+ must list the accounts/u);
  assert.match(await run(['--bucket-defaults', 'open']), /secure or legacy/u);
  assert.match(await run(['--lifecycle-interval', '0']), /must be between/u);
  for (const workers of ['0', '1.5']) assert.match(await run(['--workers', workers]), /--workers must be/u);
  const taken = createServer().listen(0, '127.0.0.1');
  await once(taken, 'listening');
  try { for (const workers of ['1', '2']) assert.match(await run(['--workers', workers, '--port', String(taken.address().port)]), /EADDRINUSE/u); } finally { taken.close(); }
  assert.match(await run([], { S3_TRUST_PROXY: 'maybe' }), /S3_TRUST_PROXY must be true or false/u);
});
