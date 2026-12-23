import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { after, before, test } from 'node:test';
import { errorCode, fails, startServer, users } from './support/server.mjs';
import { signingKey, stamp } from './support/signer.mjs';

let s3;
before(async () => { s3 = await startServer({ bucketDefaults: 'legacy', websiteHostSuffix: 'web.test', virtualHostSuffix: 's3.test' }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const visit = (Bucket, path, options = {}) => s3.raw(options.method ?? 'GET', path, { user: null, host: `${Bucket}.web.test`, ...options });
const publish = async (WebsiteConfiguration, pages) => {
  const Bucket = await s3.bucket();
  for (const [key, body, more] of pages) await s3.put(Bucket, key, body, { ACL: 'public-read', ContentType: 'text/html', ...more });
  if (WebsiteConfiguration) await s3.run('PutBucketWebsite', { Bucket, WebsiteConfiguration });
  return Bucket;
};
const site = { IndexDocument: { Suffix: 'index.html' }, ErrorDocument: { Key: 'error.html' } };

test('serves index pages, files and error pages', async () => {
  const Bucket = await publish(site, [
    ['index.html', 'home'], ['docs/index.html', 'docs'], ['error.html', 'oops'], ['file.txt', '0123456789'], ['hidden', 'x', { ACL: 'private' }],
    ['moved', '', { WebsiteRedirectLocation: 'https://example.test/new' }], ['/double/index.html', 'x'],
  ]);
  const page = async (...args) => { const { status, text } = await visit(Bucket, ...args); return [status, text]; };
  assert.deepEqual(await page('/'), [200, 'home']);
  assert.deepEqual(await page('/docs/'), [200, 'docs']);
  assert.deepEqual(await page('/missing'), [404, 'oops'].map((value, index) => index ? value : 403));
  await s3.run('PutBucketAcl', { Bucket, ACL: 'public-read' });
  assert.deepEqual(await page('/missing'), [404, 'oops']);
  assert.deepEqual(await page('/hidden'), [403, 'oops']);
  assert.deepEqual(await page('/file.txt', { headers: { range: 'bytes=2-4' } }), [206, '234']);
  assert.deepEqual(await page('/file.txt', { method: 'HEAD' }), [200, '']);
  assert.equal((await visit(Bucket, '/file.txt', { headers: { 'if-none-match': `"${createHash('md5').update('0123456789').digest('hex')}"` } })).status, 304);
  const { headers, status } = await visit(Bucket, '/docs');
  assert.deepEqual([status, headers.location], [302, '/docs/']);
  assert.deepEqual([(await visit(Bucket, '/moved')).status, (await visit(Bucket, '/moved')).headers.location], [301, 'https://example.test/new']);
  // "//double/" as a location would lead browsers to a host of that name.
  assert.equal((await visit(Bucket, '//double')).headers.location, `http://${Bucket}.web.test//double/`);
  assert.equal((await visit(Bucket, '/', { method: 'POST' })).status, 405);
  const missing = await visit('no-such-bucket-here', '/<script>');
  assert.equal(missing.status, 404);
  assert.match(missing.text, /<h1>404 Not Found<\/h1>\n<ul>\n<li>Code: NoSuchBucket<\/li>/u);
  assert.ok(!missing.text.includes('<script>'));
  assert.match((await visit(await publish(undefined, []), '/')).text, /NoSuchWebsiteConfiguration/u);
});

test('nobody pays for the visitors of a website', async () => {
  const Bucket = await publish(site, [['index.html', 'home'], ['error.html', 'oops']]);
  const pay = (Payer) => s3.run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer } });
  await pay('Requester');
  for (const options of [{}, { headers: { 'x-amz-request-payer': 'requester' } }]) {
    const { status, text } = await visit(Bucket, '/', options);
    assert.deepEqual([status, /AccessDenied/u.test(text), /home|oops/u.test(text)], [403, true, false]);
  }
  await pay('BucketOwner');
  assert.equal((await visit(Bucket, '/')).text, 'home');
});

test('redirects by rule', async () => {
  const all = await publish({ RedirectAllRequestsTo: { HostName: 'example.test', Protocol: 'https' } }, []);
  assert.equal((await visit(all, '/a/b')).headers.location, 'https://example.test/a/b');
  const Bucket = await publish({ ...site, ErrorDocument: undefined, RoutingRules: [
    { Condition: { KeyPrefixEquals: 'old/' }, Redirect: { ReplaceKeyPrefixWith: 'new/' } },
    { Condition: { KeyPrefixEquals: 'img/', HttpErrorCodeReturnedEquals: '404' }, Redirect: { HostName: 'images.test', ReplaceKeyWith: 'none.png', HttpRedirectCode: '307', Protocol: 'https' } },
  ] }, [['img/there.png', 'x']]);
  await s3.run('PutBucketAcl', { Bucket, ACL: 'public-read' });
  const redirect = async (path) => { const { status, headers } = await visit(Bucket, path); return [status, headers.location]; };
  assert.deepEqual(await redirect('/old/a%20b?x=1'), [301, `http://${Bucket}.web.test/new/a%20b`]);
  assert.deepEqual(await redirect('/img/missing.png'), [307, 'https://images.test/none.png']);
  assert.deepEqual(await redirect('/img/there.png'), [200, undefined]);
  assert.match((await visit(Bucket, '/missing')).text, /<li>Code: NoSuchKey<\/li>/u);
});

test('browsers may only do what the CORS rules allow', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'x', { ACL: 'public-read' });
  await s3.run('PutBucketCors', { Bucket, CORSConfiguration: { CORSRules: [
    { AllowedOrigins: ['https://*.example.test'], AllowedMethods: ['PUT', 'GET'], AllowedHeaders: ['x-amz-*', 'content-type'], ExposeHeaders: ['ETag', 'x-amz-request-id'], MaxAgeSeconds: 300 },
    { AllowedOrigins: ['*'], AllowedMethods: ['GET'] },
  ] } });
  const ask = (origin, method, headers) => s3.raw('OPTIONS', `/${Bucket}/a`, { user: null, headers: { origin, 'access-control-request-method': method, ...(headers ? { 'access-control-request-headers': headers } : {}) } });
  const allowed = await ask('https://app.example.test', 'PUT', 'X-Amz-Date, Content-Type');
  assert.equal(allowed.status, 200);
  assert.deepEqual(Object.fromEntries(Object.entries(allowed.headers).filter(([name]) => name.startsWith('access-control-'))), {
    'access-control-allow-origin': 'https://app.example.test', 'access-control-allow-methods': 'PUT, GET', 'access-control-allow-credentials': 'true',
    'access-control-expose-headers': 'ETag, x-amz-request-id', 'access-control-max-age': '300', 'access-control-allow-headers': 'x-amz-date, content-type',
  });
  for (const [origin, method, headers] of [['https://app.example.test', 'DELETE'], ['https://app.example.test', 'PUT', 'authorization'], ['https://evil.test', 'PUT']]) {
    assert.equal((await ask(origin, method, headers)).status, 403, `${origin} ${method}`);
  }
  assert.equal((await ask('https://evil.test', 'GET')).headers['access-control-allow-origin'], '*');
  const read = (origin, more = {}) => s3.raw('GET', `/${Bucket}/a`, { user: null, headers: { origin }, ...more });
  assert.equal((await read('https://app.example.test')).headers['access-control-allow-origin'], 'https://app.example.test');
  assert.equal((await read('https://x.test')).headers.vary, 'Origin, Access-Control-Request-Headers, Access-Control-Request-Method');
  // Pages have to be able to read errors too.
  const missing = await s3.raw('GET', `/${Bucket}/missing`, { user: null, headers: { origin: 'https://app.example.test' } });
  assert.deepEqual([missing.status, missing.headers['access-control-allow-origin']], [403, 'https://app.example.test']);
  assert.equal((await s3.raw('OPTIONS', `/${Bucket}/a`, { user: null })).status, 400);
  assert.equal((await s3.raw('OPTIONS', `/${await s3.bucket()}/a`, { user: null, headers: { origin: 'https://x.test', 'access-control-request-method': 'GET' } })).status, 403);
  await s3.run('PutBucketWebsite', { Bucket, WebsiteConfiguration: site });
  assert.equal((await visit(Bucket, '/a', { headers: { origin: 'https://app.example.test' } })).headers['access-control-allow-origin'], 'https://app.example.test');
});

const boundary = '----form-boundary';
/** Builds an HTML form. A pair whose value is an object is a file. */
function form(parts) {
  const lines = parts.map(([name, value]) => typeof value === 'object'
    ? `--${boundary}\r\nContent-Disposition: form-data; name="${name}"; filename="${value.name}"\r\nContent-Type: ${value.type ?? 'text/plain'}\r\n\r\n${value.body}\r\n`
    : `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`);
  return lines.join('') + `--${boundary}--\r\n`;
}

/** Signs a policy that covers exactly the given fields. */
function signed(Bucket, fields, { conditions = [], expiration = new Date(Date.now() + 60_000).toISOString(), user = 'owner', secret } = {}) {
  const timestamp = stamp(Date.now());
  const { accessKeyId, secretAccessKey } = users[user];
  const all = { ...fields, 'x-amz-algorithm': 'AWS4-HMAC-SHA256', 'x-amz-credential': `${accessKeyId}/${timestamp.slice(0, 8)}/us-east-1/s3/aws4_request`, 'x-amz-date': timestamp };
  const policy = Buffer.from(JSON.stringify({ expiration, conditions: [{ bucket: Bucket }, ...Object.entries(all).filter(([, value]) => !value.includes('${')).map(([name, value]) => ({ [name]: value })), ...conditions] })).toString('base64');
  const signature = createHmac('sha256', signingKey(secret ?? secretAccessKey, timestamp.slice(0, 8), 'us-east-1')).update(policy).digest('hex');
  return Object.entries({ ...all, policy, 'x-amz-signature': signature });
}
const file = { name: 'C:\\photos\\cat.txt', body: 'meow' };
const post = (Bucket, parts, options = {}) => s3.raw('POST', `/${Bucket}`, { user: null, body: form(parts), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, ...options });

test('uploads objects from signed forms', async () => {
  const Bucket = await s3.bucket();
  const fields = { key: 'in/${filename}', acl: 'public-read', 'content-type': 'image/png', 'x-amz-meta-note': 'grüße', success_action_status: '201' };
  const created = await post(Bucket, [...signed(Bucket, fields, { conditions: [['starts-with', '$key', 'in/']] }), ['file', file]]);
  assert.equal(created.status, 201, created.text);
  assert.match(created.text, new RegExp(`<Bucket>${Bucket}</Bucket><Key>in/cat.txt</Key><ETag>`, 'u'));
  const stored = await s3.raw('GET', `/${Bucket}/in/cat.txt`, { user: null });
  assert.deepEqual([stored.text, stored.headers['content-type'], Buffer.from(stored.headers['x-amz-meta-note'], 'latin1').toString()], ['meow', 'image/png', 'grüße']);
  assert.deepEqual([s3.records.findLast(({ operation }) => operation === 'PostObject').authenticationType, s3.events.at(-1).name], ['POST', 'ObjectCreated:Post']);

  const redirected = await post(Bucket, [...signed(Bucket, { key: 'a', success_action_redirect: 'https://example.test/done?x=1' }), ['file', file]]);
  assert.equal(redirected.status, 303);
  assert.match(redirected.headers.location, new RegExp(`^https://example\\.test/done\\?x=1&bucket=${Bucket}&key=a&etag=%22[0-9a-f]{32}%22$`, 'u'));
  assert.equal((await post(Bucket, [...signed(Bucket, { key: 'b', tagging: '<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>' }), ['file', file]])).status, 204);
  assert.deepEqual((await s3.run('GetObjectTagging', { Bucket, Key: 'b' })).TagSet, [{ Key: 'k', Value: 'v' }]);
  assert.equal((await s3.raw('POST', '/', { user: null, host: `${Bucket}.s3.test`, body: form([...signed(Bucket, { key: 'c' }), ['file', file]]), headers: { 'content-type': `multipart/form-data; boundary="${boundary}"` } })).status, 204);
});

test('forms follow what the bucket and the client say about its owner', async () => {
  const Bucket = await s3.bucket();
  const status = async (fields, { user = 'owner', headers = {} } = {}) => (await post(Bucket, [...signed(Bucket, { key: 'a', ...fields }, { user }), ['file', file]], {
    headers: { 'content-type': `multipart/form-data; boundary=${boundary}`, ...headers } })).status;
  const [expected, payer] = ['x-amz-expected-bucket-owner', 'x-amz-request-payer'];
  const [owner, other] = [users.owner.account, users.other.account];
  assert.deepEqual([await status({ [expected]: owner }), await status({ [expected]: other })], [204, 403]);
  assert.deepEqual([await status({}, { headers: { [expected]: owner } }), await status({}, { headers: { [expected]: other } })], [204, 403]);
  await s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: other }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${Bucket}/*` }] }) });
  await s3.run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer: 'Requester' } });
  const [stranger, willing] = [{ user: 'other' }, { user: 'other', headers: { [payer]: 'requester' } }];
  assert.deepEqual([await status({}), await status({}, stranger), await status({ [payer]: 'requester' }, stranger), await status({}, willing)], [204, 403, 204, 204]);
});

test('forms have to match their policy', async () => {
  const Bucket = await s3.bucket();
  const send = async (parts) => { const { status, text } = await post(Bucket, parts); return [status, errorCode(text)]; };
  const upload = (fields, options, extra = []) => send([...signed(Bucket, fields, options), ...extra, ['file', file]]);
  assert.deepEqual(await upload({ key: 'a' }, { conditions: [['content-length-range', 1, 4]] }), [204, undefined]);
  for (const [fields, options, extra, status, code] of [
    [{ key: 'a' }, { expiration: '2020-01-01T00:00:00Z' }, [], 403, 'AccessDenied'], [{ key: 'a' }, { expiration: 'soon' }, [], 400, 'InvalidPolicyDocument'],
    [{ key: 'a' }, {}, [['acl', 'public-read']], 403, 'AccessDenied'], [{ key: 'a' }, { conditions: [{ acl: 'private' }] }, [], 403, 'AccessDenied'],
    [{ key: 'a' }, { conditions: [['starts-with', '$key', 'b']] }, [], 403, 'AccessDenied'], [{ key: 'a' }, { conditions: [['content-length-range', 0, 3]] }, [], 400, 'EntityTooLarge'],
    [{ key: 'a' }, { conditions: [['content-length-range', 5, 9]] }, [], 400, 'EntityTooSmall'], [{ key: 'a' }, { conditions: [['content-length-range', 'x', 9]] }, [], 400, 'InvalidPolicyDocument'],
    [{ key: 'a' }, { conditions: [['like', '$key', 'a']] }, [], 400, 'InvalidPolicyDocument'], [{ key: 'a' }, { conditions: [[1]] }, [], 400, 'InvalidPolicyDocument'], [{ key: 'a' }, { conditions: ['x'] }, [], 400, 'InvalidPolicyDocument'],
    [{ key: 'a' }, { conditions: [{ a: 1, b: 2 }] }, [], 400, 'InvalidPolicyDocument'], [{ key: 'a' }, { secret: 'wrong' }, [], 403, 'SignatureDoesNotMatch'], [{ key: 'a' }, { user: 'nobody' }, [], 403, 'AccessDenied'],
    [{}, {}, [], 400, 'InvalidArgument'], [{ key: 'a' }, {}, [['key', 'b']], 400, 'InvalidArgument'], [{ key: 'a', 'x-amz-storage-class': 'FAST' }, {}, [], 400, 'InvalidStorageClass'],
  ]) assert.deepEqual(await upload(fields, options, extra), [status, code], JSON.stringify([fields, options, extra]));
  assert.deepEqual(await send(signed(Bucket, { key: 'a' })), [400, 'InvalidArgument']);
  assert.deepEqual(await send([['key', 'a'], ['file', file]]), [403, 'AccessDenied']);
  assert.deepEqual(await send([['key', 'x'.repeat(21_000)], ['file', file]]), [400, 'MaxPostPreDataLengthExceededError']);
  assert.deepEqual(await send([['x-amz-algorithm', 'AWS4-HMAC-SHA256'], ['key', 'a'], ['file', file]]), [400, 'InvalidArgument']);
  for (const [body, type, code] of [
    ['nonsense', `multipart/form-data; boundary=${boundary}`, 'MalformedPOSTRequest'], ['', 'multipart/form-data; x=y', 'MalformedPOSTRequest'],
    [form([['file', file]]).slice(0, -20), `multipart/form-data; boundary=${boundary}`, 'InvalidArgument'], ['a=b', 'application/x-www-form-urlencoded', 'PreconditionFailed'],
  ]) assert.equal(errorCode((await post(Bucket, [], { body, headers: { 'content-type': type } })).text), code, type);
});

test('anonymous and Signature Version 2 forms', async () => {
  const Bucket = await s3.bucket();
  await s3.run('PutBucketAcl', { Bucket, ACL: 'public-read-write' });
  assert.equal((await post(Bucket, [['key', 'open'], ['file', file]])).status, 204);
  await assert.rejects(s3.run('GetObjectTagging', { Bucket, Key: 'missing' }), fails(404, 'NoSuchKey'));
  const policy = Buffer.from(JSON.stringify({ expiration: new Date(Date.now() + 60_000).toISOString(), conditions: [{ bucket: Bucket }, ['eq', '$key', 'old']] })).toString('base64');
  const signature = createHmac('sha1', users.owner.secretAccessKey).update(policy).digest('base64');
  const fields = [['key', 'old'], ['AWSAccessKeyId', 'OWNERKEY'], ['policy', policy]];
  assert.equal((await post(Bucket, [...fields, ['signature', signature], ['file', file]])).status, 204);
  assert.equal(errorCode((await post(Bucket, [...fields, ['signature', 'wrong'], ['file', file]])).text), 'SignatureDoesNotMatch');
  const strict = await startServer({ signatureV2: 'none' });
  try { assert.equal(errorCode((await strict.raw('POST', `/${await strict.bucket()}`, { user: null, body: form([...fields, ['signature', signature], ['file', file]]), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` } })).text), 'InvalidRequest'); }
  finally { await strict.stop(); }
});
