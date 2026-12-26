import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer as createTlsServer, get as httpsGet } from 'node:https';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { ListBucketsCommand, S3Client } from '@aws-sdk/client-s3';
import { Provider } from './support/provider.mjs';
import { sign } from './support/signer.mjs';

const executable = new URL('../dist/bin.js', import.meta.url).pathname;
const faults = new URL('./fixtures/cli-faults.mjs', import.meta.url).href;
const cert = new URL('./fixtures/localhost-test-cert.pem', import.meta.url).pathname;
const key = new URL('./fixtures/localhost-test-key.pem', import.meta.url).pathname;
const exec = promisify(execFile);
const credentials = { accessKeyId: 'TESTKEY', secretAccessKey: 'test-secret-key-1234' };
const env = (extra = {}) => ({
  ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('S3_'))),
  S3_ACCESS_KEY_ID: credentials.accessKeyId, S3_SECRET_ACCESS_KEY: credentials.secretAccessKey, ...extra,
});

async function directory(t) {
  const path = await mkdtemp(join(tmpdir(), 's3-options-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

async function start(args, environment) {
  const child = spawn(process.execPath, ['--import', faults, executable, 'serve', ...args], {
    env: environment, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  const lines = createInterface({ input: child.stdout });
  let timer;
  try {
    const endpoint = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Startup timed out: ' + stderr)), 15000);
      child.once('error', reject);
      child.once('exit', (code) => reject(new Error('Startup exited: ' + code + ' ' + stderr)));
      lines.on('line', (line) => {
        const match = /^S3 endpoint listening on (.+)$/u.exec(line);
        if (match) resolve(match[1]);
      });
    });
    return {
      child, endpoint,
      get stderr() { return stderr; },
      async stop(expected = 0, twice = false) {
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        if (twice) {
          await new Promise((resolve) => setTimeout(resolve, 30));
          child.kill('SIGINT');
        }
        const [code, signal] = await exited;
        assert.equal(signal, null);
        assert.equal(code, expected, stderr);
      },
    };
  } catch (error) {
    child.kill('SIGKILL');
    throw error;
  } finally {
    clearTimeout(timer);
    lines.close();
  }
}

test('reports CLI version, help, invalid options and credential errors', async (t) => {
  const path = await directory(t);
  const run = (args, environment = env()) => exec(process.execPath, [executable, ...args], { env: environment, timeout: 5000 });
  assert.equal((await run(['--version'])).stdout.trim(), JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')).version);
  assert.match((await run(['serve', '--help'])).stdout, /s3 serve/u);
  assert.match((await run([])).stdout, /s3 serve/u);
  const cases = [
    [['unknown'], /Unknown command/u],
    [['serve', '--port', '65536'], /Invalid listen port/u],
    [['serve', '--port', 'abc'], /Invalid listen port/u],
    [['serve', '--region', 'BAD'], /Invalid S3 region/u],
    [['serve', '--tls-cert', cert], /both TLS/u],
    [['serve', '--tls-key', key], /both TLS/u],
    [['serve', '--unknown'], /Unknown option/u],
    [['serve'], /Configure a credentials file/u, {}],
    [['serve'], /Configure a credentials file/u, { S3_ACCESS_KEY_ID: 'TESTKEY' }],
    [['serve'], /Configure a credentials file/u, { S3_SECRET_ACCESS_KEY: 'test-secret-key-1234' }],
    [['serve', '--credentials-file', path], /private regular file/u],
  ];
  for (const [args, message, extra] of cases) {
    await assert.rejects(run(args, extra ? {
      ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('S3_'))), ...extra,
    } : env()), (error) => error.code === 1 && message.test(error.stderr));
  }
  const keys = join(path, 'keys.json');
  for (const contents of ['{', '{}']) {
    await writeFile(keys, contents, { mode: 0o600 });
    await assert.rejects(run(['serve', '--credentials-file', keys]), (error) => /JSON array/u.test(error.stderr));
  }
  await assert.rejects(exec(process.execPath, ['--import', faults, executable, 'serve'], {
    env: env({ S3_TEST_FAULT: 'startup' }), timeout: 5000,
  }), (error) => error.code === 1 && /Startup failed/u.test(error.stderr));
});

test('serves TLS and IPv6 using environment configuration', async (t) => {
  const path = await directory(t);
  let running;
  try {
    running = await start(['--tls-cert', cert, '--tls-key', key, '--virtual-host-suffix', 's3.example.test'],
      env({ S3_DATA_DIR: join(path, 'data'), S3_PORT: '0', S3_HOST: '::1', S3_REGION: 'eu-west-1' }));
  } catch (error) {
    if (/EADDRNOTAVAIL|EAFNOSUPPORT/u.test(error.message)) return t.skip('IPv6 loopback is unavailable');
    throw error;
  }
  try {
    assert.match(running.endpoint, /^https:\/\/\[::1\]:\d+$/u);
    const status = await new Promise((resolve, reject) => {
      httpsGet(running.endpoint, { rejectUnauthorized: false }, (response) => {
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      }).on('error', reject);
    });
    assert.equal(status, 403);
  } finally { await running.stop(); }
});

test('reports request errors and handles repeated signals and shutdown errors', async (t) => {
  const path = await directory(t);
  const running = await start(['--data-dir', join(path, 'requests'), '--port', '0'], env({ S3_TEST_FAULT: 'requests' }));
  const client = new S3Client({ endpoint: running.endpoint, region: 'us-east-1', credentials, forcePathStyle: true, maxAttempts: 1 });
  try {
    for (let i = 0; i < 2; i++) {
      await assert.rejects(client.send(new ListBucketsCommand({})), (error) => error.$metadata?.httpStatusCode === 500);
    }
  } finally { client.destroy(); await running.stop(); }
  assert.match(running.stderr, /Storage operation failed/u);
  assert.match(running.stderr, /disk fault/u);
  const repeated = await start(['--data-dir', join(path, 'repeated'), '--port', '0'], env({ S3_TEST_FAULT: 'shutdown' }));
  await repeated.stop(0, true);
  const closing = await start(['--data-dir', join(path, 'close'), '--port', '0'], env({ S3_TEST_FAULT: 'close' }));
  await closing.stop(1);
  assert.match(closing.stderr, /close fault/u);
});

test('asks identity providers from the options for their keys', async (t) => {
  const path = await directory(t);
  let provider;
  const server = createTlsServer({ cert: await readFile(cert), key: await readFile(key) }, (request, response) => { response.end(JSON.stringify(provider.answer(request.url))); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  provider = new Provider(`https://localhost:${server.address().port}`);
  const running = await start(['--data-dir', join(path, 'data'), '--port', '0', '--token-issuer', provider.url, '--token-issuer', 'https://example.test'], env({ NODE_EXTRA_CA_CERTS: cert }));
  const call = async (service, Version, parameters, signed) => {
    const body = new URLSearchParams({ Version, ...parameters }).toString();
    const headers = { host: new URL(running.endpoint).host, 'content-type': 'application/x-www-form-urlencoded' };
    const response = await fetch(running.endpoint, { method: 'POST', body, headers: signed ? sign({ method: 'POST', path: '/', headers, body, credentials, service }).headers : headers });
    const text = await response.text();
    assert.equal(response.status, 200, text);
    return text;
  };
  try {
    const arn = `arn:aws:iam::000000000000:oidc-provider/${provider.url.slice(8)}`;
    const trust = { Version: '2012-10-17', Statement: { Effect: 'Allow', Principal: { Federated: arn }, Action: 'sts:AssumeRoleWithWebIdentity' } };
    assert.match(await call('iam', '2010-05-08', { Action: 'CreateOpenIDConnectProvider', Url: provider.url, 'ClientIDList.member.1': 'lake' }, true), new RegExp(arn, 'u'));
    assert.ok((await call('iam', '2010-05-08', { Action: 'GetOpenIDConnectProvider', OpenIDConnectProviderArn: arn }, true)).includes(`<Url>${provider.url}</Url>`));
    await call('iam', '2010-05-08', { Action: 'CreateRole', RoleName: 'readers', AssumeRolePolicyDocument: JSON.stringify(trust) }, true);
    const RoleArn = 'arn:aws:iam::000000000000:role/readers';
    assert.match(await call('sts', '2011-06-15', { Action: 'AssumeRoleWithWebIdentity', RoleArn, RoleSessionName: 'job', WebIdentityToken: provider.token() }), /<AccessKeyId>ASIA/u);
  } finally { await running.stop(); }
});

test('generate-key only prints key material when explicitly invoked without options', async () => {
  for (const flag of ['--help', '-h']) {
    const { stdout, stderr } = await exec(process.execPath, [executable, 'generate-key', flag]);
    assert.match(stdout, /^Usage: s3 generate-key\n/u);
    assert.doesNotMatch(stdout, /[A-Za-z0-9+/]{43}=/u);
    assert.equal(stderr, '');
  }
  await assert.rejects(exec(process.execPath, [executable, 'generate-key', '--typo']), {
    stdout: '', stderr: /generate-key --help/u,
  });
});
