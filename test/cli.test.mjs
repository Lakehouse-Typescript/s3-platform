import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { promisify } from 'node:util';
import {
  CreateBucketCommand, GetObjectCommand, ListObjectsV2Command, PutObjectCommand, S3Client,
} from '@aws-sdk/client-s3';

const executable = new URL('../dist/bin.js', import.meta.url).pathname;
const admin = { accessKeyId: 'ADMINKEY', secretAccessKey: 'admin-test-secret-1234' };
const writer = { accessKeyId: 'WRITERKEY', secretAccessKey: 'writer-test-secret-1234' };
const status = (code) => (error) => error.$metadata?.httpStatusCode === code;

async function start(directory, credentialsFile) {
  const child = spawn(process.execPath, [executable, 'serve', '--port', '0', '--data-dir', directory,
    '--credentials-file', credentialsFile], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (data) => { stderr += data; });
  const lines = createInterface({ input: child.stdout });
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
      endpoint,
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
  } finally { clearTimeout(timeout); lines.close(); }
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
