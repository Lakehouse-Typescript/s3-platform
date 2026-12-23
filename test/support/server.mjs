// Runs a real server on a random port, with a few accounts and users to test access with.
import { randomInt } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as sdk from '@aws-sdk/client-s3';
import { createS3Server, createStaticAuthenticator, FileObjectStore } from '../../dist/index.js';
import { sign } from './signer.mjs';

const allow = (Action, Resource, more = {}) => ({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action, Resource, ...more }] });
const everything = allow('s3:*', '*');

/** "owner" and "other" are the roots of two accounts. "reader" may read, "nobody" may do nothing, and "guest" is a user of the other account. */
export const users = {
  owner: { accessKeyId: 'OWNERKEY', secretAccessKey: 'owner-secret-key-1234567890', account: '111111111111' },
  reader: {
    accessKeyId: 'READERKEY', secretAccessKey: 'reader-secret-key-1234567890', account: '111111111111', user: 'reader',
    policy: allow(['s3:GetObject', 's3:ListBucket'], '*'),
  },
  admin: { accessKeyId: 'ADMINKEY', secretAccessKey: 'admin-secret-key-1234567890', account: '111111111111', user: 'admin', policy: everything },
  nobody: { accessKeyId: 'NOBODYKEY', secretAccessKey: 'nobody-secret-key-1234567890', account: '111111111111', user: 'nobody' },
  other: { accessKeyId: 'OTHERKEY', secretAccessKey: 'other-secret-key-1234567890', account: '222222222222' },
  guest: { accessKeyId: 'GUESTKEY', secretAccessKey: 'guest-secret-key-1234567890', account: '222222222222', user: 'guest', policy: everything },
  weak: { accessKeyId: 'WEAKKEY', secretAccessKey: 'weak-secret-key-1234567890', account: '222222222222', user: 'weak' },
};
export const accounts = [
  { id: '111111111111', displayName: 'First', email: 'first@example.test' }, { id: '222222222222', displayName: 'Second', email: 'second@example.test' },
];

let counter = 0;

export async function startServer(options = {}, { keys = [], roles = [], storeOptions = {} } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-test-'));
  const [errors, records, events] = [[], [], []];
  const store = await FileObjectStore.open({ directory: join(directory, 'data'), onError: (error) => errors.push(error), ...storeOptions });
  const { accountsInUse, ...identity } = createStaticAuthenticator({ accounts, keys: [...Object.values(users), ...keys], roles }, { store });
  const server = createS3Server({
    store, region: 'us-east-1', ...identity,
    onError: (error) => errors.push(error), onRequest: (record) => records.push(record), onEvent: (event) => events.push(event), ...options,
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  const endpoint = `http://127.0.0.1:${port}`;
  const clients = new Map();
  const as = (name) => {
    let client = clients.get(name);
    if (!client) clients.set(name, client = new sdk.S3Client({
      endpoint, region: 'us-east-1', forcePathStyle: true, maxAttempts: 1, credentials: users[name] ?? name,
    }));
    return client;
  };

  /** Runs an SDK command by name, such as run('PutObject', {...}, 'reader'). */
  const run = (name, input = {}, user = 'owner') => as(user).send(new sdk[name + 'Command'](input));

  /** Sends a request without the SDK. Signed by a user, or not at all when user is null. */
  const raw = (method, path, { headers = {}, body = '', user = 'owner', signed = body, host = `127.0.0.1:${port}`, ...signing } = {}) => {
    const all = user === null ? { host, ...headers } : sign({ method, path, headers: { host, ...headers }, body: signed, credentials: users[user] ?? user, ...signing }).headers;
    return new Promise((resolve, reject) => {
      const request = httpRequest({ port, host: '127.0.0.1', method, path, headers: { 'content-length': Buffer.byteLength(body), ...all } }, (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk)).on('error', reject)
          .on('end', () => {
            const bytes = Buffer.concat(chunks);
            resolve({ status: response.statusCode, headers: response.headers, bytes, text: bytes.toString() });
          });
      });
      request.on('error', reject);
      request.end(body);
    });
  };

  return {
    directory, store, server, port, endpoint, errors, records, events, accounts: identity.accounts, as, run, raw,
    async bucket(input = {}, user = 'owner') {
      const Bucket = `test-${process.pid}-${++counter}`;
      await run('CreateBucket', { Bucket, ...input }, user);
      return Bucket;
    },
    put: (Bucket, Key, Body = 'data', more = {}, user = 'owner') => run('PutObject', { Bucket, Key, Body, ...more }, user),
    async get(Bucket, Key, more = {}, user = 'owner') {
      const { Body, ...result } = await run('GetObject', { Bucket, Key, ...more }, user);
      return { ...result, bytes: Buffer.from(await Body.transformToByteArray()) };
    },
    async stop() {
      for (const client of clients.values()) client.destroy();
      await new Promise((resolve) => { server.close(resolve); server.closeIdleConnections(); });
      await store.close();
      await rm(directory, { recursive: true, force: true });
    },
  };
}

/** Matches an SDK error by its status and code. */
export const fails = (status, code) => (error) => {
  if (error.$metadata?.httpStatusCode === status && (code === undefined || error.name === code || error.Code === code)) return true;
  throw new Error(`Expected ${status} ${code ?? ''} but got ${error.$metadata?.httpStatusCode} ${error.name}: ${error.message}`, { cause: error });
};

export const errorCode = (text) => /<Code>([^<]*)<\/Code>/u.exec(text)?.[1];
export const tick = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

/** Waits until a check stops failing. */
export async function eventually(check, timeout = 10_000) {
  for (const deadline = Date.now() + timeout; ;) {
    try { return await check(); } catch (error) { if (Date.now() > deadline) throw error; }
    await tick(20);
  }
}

const given = new Set();

/** A port that nobody listens on, and that is not among those the system gives to connections. */
export async function freePort() {
  for (;;) {
    const port = randomInt(15_000, 32_000);
    if (given.has(port)) continue;
    given.add(port);
    const server = createServer();
    const free = await new Promise((resolve) => { server.once('error', () => resolve(false)).listen(port, '127.0.0.1', () => { server.close(() => resolve(true)); }); });
    if (free) return port;
  }
}
