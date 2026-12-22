import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import { test } from 'node:test';
import { createS3RequestHandler } from '../dist/http/server.js';
import { canonicalQuery, parseRequestTarget } from '../dist/protocol/request.js';

const date = '20240101T000000Z';
const secret = 'server-test-secret-key';
const scope = '20240101/us-east-1/s3/aws4_request';
const names = ['host', 'x-amz-content-sha256', 'x-amz-date'];
const hash = (value) => createHash('sha256').update(value).digest('hex');
const mac = (key, value) => createHmac('sha256', key).update(value).digest();
const signingKey = mac(mac(mac(mac('AWS4' + secret, '20240101'), 'us-east-1'), 's3'), 'aws4_request');

class Response extends Writable {
  headers = new Map();
  chunks = [];
  headersSent = false;
  setHeader(name, value) { this.headers.set(name, value); return this; }
  getHeaderNames() { return [...this.headers.keys()]; }
  removeHeader(name) { this.headers.delete(name); }
  writeHead(status, headers = {}) {
    this.status = status;
    this.headersSent = true;
    for (const [name, value] of Object.entries(headers)) this.setHeader(name, value);
    return this;
  }
  _write(chunk, _encoding, done) { this.chunks.push(Buffer.from(chunk)); done(); }
  get text() { return Buffer.concat(this.chunks).toString(); }
}

function request(method, path) {
  const target = path ?? '/';
  const headers = { host: 'localhost', 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD', 'x-amz-date': date };
  const canonical = [method ?? '', parseRequestTarget(target).path, canonicalQuery(parseRequestTarget(target)),
    names.map((name) => name + ':' + headers[name] + '\n').join(''), names.join(';'), headers['x-amz-content-sha256']].join('\n');
  const signature = mac(signingKey, ['AWS4-HMAC-SHA256', date, scope, hash(canonical)].join('\n')).toString('hex');
  headers.authorization = `AWS4-HMAC-SHA256 Credential=TESTKEY/${scope},SignedHeaders=${names.join(';')},Signature=${signature}`;
  const req = Readable.from([]);
  req.url = path;
  req.method = method;
  req.headersDistinct = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, [value]]));
  req.socket = {};
  req.complete = true;
  return req;
}

const options = (store = {}, extra = {}) => ({
  region: 'us-east-1', now: () => Date.parse('2024-01-01T00:00:00Z'),
  resolveCredential: () => ({ secretAccessKey: secret }), authorize: () => true, store, ...extra,
});

async function invoke(handler, method, path, configure = () => {}) {
  const req = request(method, path);
  const res = new Response();
  configure(req, res);
  handler(req, res);
  await handler.waitForIdle();
  return res;
}

test('dispatches bucket routes and rejects unsupported requests', async () => {
  assert.throws(() => createS3RequestHandler(options({}, { region: 'INVALID' })), /region/u);
  const calls = [];
  const store = {
    listBuckets: async () => [{ name: 'my-bucket', createdAt: 0 }],
    headBucket: async (bucket) => calls.push('head:' + bucket),
    deleteBucket: async (bucket) => calls.push('delete:' + bucket),
  };
  const handler = createS3RequestHandler(options(store, { ownerId: 'custom-owner' }));
  await handler.waitForIdle();
  const listing = await invoke(handler, 'GET', '/');
  assert.match(listing.text, /custom-owner/u);
  assert.match((await invoke(handler, 'GET', '/my-bucket?location')).text, /LocationConstraint/u);
  assert.equal((await invoke(handler, 'HEAD', '/my-bucket')).status, 200);
  assert.equal((await invoke(handler, 'DELETE', '/my-bucket')).status, 204);
  assert.deepEqual(calls, ['head:my-bucket', 'head:my-bucket', 'delete:my-bucket']);
  for (const [method, path, status, code] of [
    ['POST', '/', 405, 'MethodNotAllowed'],
    ['POST', '/my-bucket', 405, 'MethodNotAllowed'],
    ['PATCH', '/my-bucket/key?uploadId=id', 405, 'MethodNotAllowed'],
    ['PATCH', '/my-bucket/key', 405, 'MethodNotAllowed'],
    ['GET', '/my-bucket?tagging', 501, 'NotImplemented'],
    ['GET', '/my-bucket/key?tagging', 501, 'NotImplemented'],
    [undefined, undefined, 405, 'MethodNotAllowed'],
  ]) {
    const response = await invoke(handler, method, path);
    assert.equal(response.status, status, method + ' ' + path);
    assert.match(response.text, new RegExp(code, 'u'));
  }
  const head = await invoke(handler, 'HEAD', '/my-bucket?tagging');
  assert.equal(head.status, 501);
  assert.equal(head.text, '');
});

test('finishes active requests and handles errors after response headers', async () => {
  let release;
  let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const blocked = new Promise((resolve) => { release = resolve; });
  const reports = [];
  const handler = createS3RequestHandler(options({
    headBucket: async () => { entered(); await blocked; },
  }, { onError: (error) => { reports.push(error); throw new Error('report failed'); } }));
  const res = new Response();
  handler(request('HEAD', '/my-bucket'), res);
  await started;
  let idle = false;
  const idlePromise = handler.waitForIdle().then(() => { idle = true; });
  await Promise.resolve();
  assert.equal(idle, false);
  release();
  await idlePromise;
  assert.equal(res.status, 200);
  const failing = createS3RequestHandler(options({ headBucket: async () => { throw new Error('disk failure'); } },
    { onError: (error) => { reports.push(error); throw new Error('report failed'); } }));
  const error = await invoke(failing, 'HEAD', '/my-bucket', (req) => { req.complete = false; });
  assert.equal(error.status, 500);
  assert.equal(error.shouldKeepAlive, false);
  assert.equal(reports.at(-1).message, 'disk failure');
  for (const flag of ['headersSent', 'destroyed']) {
    const result = await invoke(failing, 'HEAD', '/my-bucket', (_req, response) => { response[flag] = true; });
    assert.equal(result.destroyed, true);
  }
});
