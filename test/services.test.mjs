import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { AccessLogWriter, accessLogLine, EventDispatcher, LifecycleWorker, LocalKeyProvider, Metrics, objectBody } from '../dist/index.js';
import { eventually, fails, startServer, users } from './support/server.mjs';

const keyProvider = new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64') });
const day = 86_400_000;
const queue = 'arn:aws:sqs:us-east-1:111111111111:queue';
let s3;
let listeners = [];
before(async () => {
  s3 = await startServer({
    keyProvider, eventTargets: new Set([queue]), onEvent: (event) => listeners.forEach(({ onEvent }) => onEvent?.(event)), onRequest: (record) => listeners.forEach(({ onRequest }) => onRequest?.(record)),
  });
});
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });
const listen = (t, listener) => { listeners.push(listener); t.after(() => { listeners = listeners.filter((item) => item !== listener); }); };

const lifecycle = (Bucket, ...Rules) => s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules: Rules.map((rule, index) => ({ ID: `rule ${index}`, Status: 'Enabled', Filter: { Prefix: '' }, ...rule })) } });
const keys = async (Bucket) => ((await s3.run('ListObjectsV2', { Bucket })).Contents ?? []).map(({ Key }) => Key);

test('lifecycle rules delete what is due and nothing else', async () => {
  const Bucket = await s3.bucket();
  const events = [];
  const worker = new LifecycleWorker({ store: s3.store, onEvent: (event) => events.push(event), onError: (error) => { throw error; } });
  await s3.put(Bucket, 'old/a', 'x');
  await s3.put(Bucket, 'old/tagged', 'x', { Tagging: 'keep=yes' });
  await s3.put(Bucket, 'new/a', 'x');
  await s3.put(Bucket, 'large', randomBytes(1000));
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'open' });
  await lifecycle(Bucket, { Filter: { Prefix: 'old/' }, Expiration: { Days: 10 } }, { Filter: { ObjectSizeGreaterThan: 500 }, Expiration: { Days: 3 } },
    { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 5 } }, { Status: 'Disabled', Expiration: { Days: 1 } });
  assert.match((await s3.run('HeadObject', { Bucket, Key: 'old/a' })).Expiration, /^expiry-date="[^"]+ 00:00:00 GMT", rule-id="rule%200"$/u);
  assert.equal((await s3.run('HeadObject', { Bucket, Key: 'new/a' })).Expiration, undefined);
  assert.deepEqual(await worker.run(), { expired: 0, transitioned: 0, abortedUploads: 0 });
  assert.deepEqual(await worker.run(Date.now() + 5 * day), { expired: 1, transitioned: 0, abortedUploads: 0 });
  assert.deepEqual(await worker.run(Date.now() + 6 * day), { expired: 0, transitioned: 0, abortedUploads: 1 });
  await assert.rejects(s3.run('ListParts', { Bucket, Key: 'open', UploadId }), fails(404, 'NoSuchUpload'));
  assert.deepEqual(await keys(Bucket), ['new/a', 'old/a', 'old/tagged']);
  assert.equal((await worker.run(Date.now() + 12 * day)).expired, 2);
  assert.deepEqual(await keys(Bucket), ['new/a']);
  assert.deepEqual(events.map(({ name, key }) => [name, key]), [['LifecycleExpiration:Delete', 'large'], ['LifecycleExpiration:Delete', 'old/a'], ['LifecycleExpiration:Delete', 'old/tagged']]);
  await worker.stop();
});

test('lifecycle rules treat versions, delete markers and locks with care', async () => {
  const Bucket = await s3.bucket({ ObjectLockEnabledForBucket: true });
  const worker = new LifecycleWorker({ store: s3.store, onError: (error) => { throw error; } });
  for (let index = 0; index < 4; index++) await s3.put(Bucket, 'a', String(index));
  await s3.put(Bucket, 'locked', 'x', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: new Date(Date.now() + 100 * day) });
  await lifecycle(Bucket, { Expiration: { Days: 1 } }, { NoncurrentVersionExpiration: { NoncurrentDays: 5, NewerNoncurrentVersions: 1 } });
  const versions = async (key) => { const page = await s3.run('ListObjectVersions', { Bucket, Prefix: key }); return [page.Versions?.length ?? 0, page.DeleteMarkers?.length ?? 0]; };
  await worker.run(Date.now() + 3 * day);
  assert.deepEqual(await versions('a'), [4, 1]);
  assert.deepEqual(await versions('locked'), [1, 1]);
  // The newest version that is no longer current stays, and so does the locked one.
  await worker.run(Date.now() + 8 * day);
  assert.deepEqual(await versions('a'), [1, 1]);
  await lifecycle(Bucket, { NoncurrentVersionExpiration: { NoncurrentDays: 1 } }, { Expiration: { ExpiredObjectDeleteMarker: true } });
  await worker.run(Date.now() + 8 * day);
  await worker.run(Date.now() + 8 * day);
  assert.deepEqual(await versions('a'), [0, 0]);
  assert.deepEqual(await versions('locked'), [1, 1]);
  await worker.stop();
});

test('lifecycle rules move objects to colder classes only', async () => {
  const Bucket = await s3.bucket();
  const worker = new LifecycleWorker({ store: s3.store, onError: (error) => { throw error; } });
  await s3.put(Bucket, 'a', randomBytes(200_000));
  await s3.put(Bucket, 'small', 'x');
  await s3.put(Bucket, 'cold', 'x', { StorageClass: 'DEEP_ARCHIVE' });
  const classOf = async (Key) => (await s3.run('HeadObject', { Bucket, Key })).StorageClass ?? 'STANDARD';
  const Rules = [{ ID: 'x', Status: 'Enabled', Filter: { Prefix: '' }, Transitions: [{ Days: 30, StorageClass: 'STANDARD_IA' }, { Days: 60, StorageClass: 'GLACIER' }] }];
  const configure = (more) => s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules }, ...more });
  await configure({ TransitionDefaultMinimumObjectSize: 'varies_by_storage_class' });
  assert.equal((await worker.run(Date.now() + 32 * day)).transitioned, 1);
  assert.deepEqual([await classOf('a'), await classOf('small'), await classOf('cold')], ['STANDARD_IA', 'STANDARD', 'DEEP_ARCHIVE']);
  await configure();
  assert.equal((await worker.run(Date.now() + 32 * day)).transitioned, 1);
  assert.equal((await worker.run(Date.now() + 62 * day)).transitioned, 2);
  assert.deepEqual([await classOf('a'), await classOf('small'), await classOf('cold')], ['GLACIER', 'GLACIER', 'DEEP_ARCHIVE']);
  await assert.rejects(s3.get(Bucket, 'a'), fails(403, 'InvalidObjectState'));
  await worker.stop();
});

test('lifecycle rules reach every page of a large bucket', async () => {
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  const worker = new LifecycleWorker({ store: s3.store, onError: (error) => { throw error; } });
  const put = (bucket, key) => s3.store.putObject({ bucket, key, owner }, objectBody('x'));
  const count = async (bucket) => (await s3.store.bucketUsage(bucket)).objects;
  const number = (index) => String(index).padStart(4, '0');

  // Without versions, the worker goes on after objects that it has just deleted.
  const plain = await s3.bucket();
  await Promise.all(Array.from({ length: 2300 }, (_, index) => put(plain, `${index % 2 ? 'old' : 'new'}/${number(index)}`)));
  await lifecycle(plain, { Filter: { Prefix: 'old/' }, Expiration: { Days: 1 } });
  assert.equal((await worker.run(Date.now() + 3 * day)).expired, 1150);
  assert.equal(await count(plain), 1150);
  await lifecycle(plain, { Expiration: { Days: 1 } });
  assert.equal((await worker.run(Date.now() + 3 * day)).expired, 1150);
  assert.equal(await count(plain), 0);

  // The versions of one key fill more than a page, and the limit counts across it.
  const versioned = await s3.bucket();
  await s3.run('PutBucketVersioning', { Bucket: versioned, VersioningConfiguration: { Status: 'Enabled' } });
  for (let batch = 0; batch < 6; batch++) await Promise.all(Array.from({ length: 200 }, () => put(versioned, 'many')));
  await lifecycle(versioned, { NoncurrentVersionExpiration: { NoncurrentDays: 1, NewerNoncurrentVersions: 50 } });
  assert.equal((await worker.run(Date.now() + 3 * day)).expired, 1200 - 51);
  assert.equal(await count(versioned), 51);
  await lifecycle(versioned, { Expiration: { ExpiredObjectDeleteMarker: true } });

  // A delete marker at the end of a page stands alone only if the next page does not continue its key.
  for (const [name, remaining] of [['lonely', false], ['covering', true]]) {
    const bucket = await s3.bucket();
    await s3.run('PutBucketVersioning', { Bucket: bucket, VersioningConfiguration: { Status: 'Enabled' } });
    await Promise.all(Array.from({ length: 999 }, (_, index) => put(bucket, `a/${number(index)}`)));
    if (remaining) await put(bucket, 'b');
    await s3.store.deleteObject({ bucket, key: 'b', owner });
    await put(bucket, 'c');
    await lifecycle(bucket, { Expiration: { ExpiredObjectDeleteMarker: true } });
    assert.equal((await worker.run()).expired, remaining ? 0 : 1, name);
  }

  // Many uploads, a lot of them for one key.
  const uploads = await s3.bucket();
  await Promise.all(Array.from({ length: 1500 }, (_, index) => s3.store.createUpload({ bucket: uploads, key: index < 1200 ? 'same' : `z${number(index)}`, owner, initiator: owner })));
  await lifecycle(uploads, { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 } });
  assert.equal((await worker.run(Date.now() + 3 * day)).abortedUploads, 1500);
  assert.deepEqual((await s3.store.listUploads({ bucket: uploads, limit: 10 })).entries, []);
  assert.deepEqual((await s3.store.verify()).damaged, []);
  await worker.stop();
});

test('lifecycle rules that are taken back have no effect any more, also during a run', async () => {
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  const later = Date.now() + 3 * day;
  for (const [when, action] of [['getBucket', 'object'], ['listVersions', 'object'], ['listUploads', 'upload'], ['listBuckets', 'upload']]) {
    const Bucket = await s3.bucket();
    if (action === 'object') await s3.put(Bucket, 'precious', 'x');
    else await s3.store.createUpload({ bucket: Bucket, key: 'precious', owner, initiator: owner });
    await lifecycle(Bucket, action === 'object' ? { Expiration: { Days: 1 } } : { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 } });
    let changed = false;
    // The owner changes the bucket right after the worker has looked at something.
    const store = new Proxy(s3.store, { get: (target, name) => name === when ? async (input) => {
      const result = await target[name](input);
      if (!changed && [Bucket, undefined].includes(input.bucket ?? (typeof input === 'string' ? input : undefined))) {
        changed = true;
        await s3.run('DeleteBucketLifecycle', { Bucket });
      }
      return result;
    } : typeof target[name] === 'function' ? target[name].bind(target) : target[name] });
    const worker = new LifecycleWorker({ store, onError: (error) => { throw error; } });
    await worker.run(later);
    await worker.stop();
    assert.ok(changed);
    assert.equal(action === 'object' ? (await keys(Bucket)).length : (await s3.store.listUploads({ bucket: Bucket, limit: 10 })).entries.length, 1, when);
  }
});

test('changes of lifecycle rules count at once, not after a page', async () => {
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  for (const [method, rule] of [['updateObject', { Transitions: [{ Days: 1, StorageClass: 'GLACIER' }] }], ['abortUpload', { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 } }]]) {
    const Bucket = await s3.bucket();
    for (let index = 0; index < 5; index++) {
      await s3.put(Bucket, `${index}`, 'x');
      await s3.store.createUpload({ bucket: Bucket, key: `${index}`, owner, initiator: owner });
    }
    await lifecycle(Bucket, rule);
    let done = 0;
    const store = new Proxy(s3.store, { get: (target, name) => name === method ? async (input, ...rest) => {
      const result = await target[name](input, ...rest);
      if (input.bucket === Bucket && ++done === 2) await s3.run('DeleteBucketLifecycle', { Bucket });
      return result;
    } : typeof target[name] === 'function' ? target[name].bind(target) : target[name] });
    const worker = new LifecycleWorker({ store, onError: (error) => { throw error; } });
    await worker.run(Date.now() + 3 * day);
    await worker.stop();
    assert.equal(done, 2, method);
  }
});

test('lifecycle rules can wait very long, but not longer than times can be written', async () => {
  const Bucket = await s3.bucket();
  await lifecycle(Bucket, { Expiration: { Days: 2 ** 31 - 1 }, AbortIncompleteMultipartUpload: { DaysAfterInitiation: 2 ** 31 - 1 } });
  await s3.put(Bucket, 'a', 'x');
  assert.match((await s3.run('HeadObject', { Bucket, Key: 'a' })).Expiration, /^expiry-date="Sat, 13 Sep 275760 00:00:00 GMT"/u);
  await assert.rejects(lifecycle(Bucket, { Expiration: { Days: 2 ** 31 } }), fails(400, 'InvalidArgument'));
  await assert.rejects(lifecycle(Bucket, { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1e10 } }), fails(400, 'InvalidArgument'));
});

test('the lifecycle worker runs on its own', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a');
  await lifecycle(Bucket, { Expiration: { Days: 1 } });
  const worker = new LifecycleWorker({ store: s3.store, intervalMs: 20, dayMs: 10 });
  worker.start();
  await eventually(async () => assert.deepEqual(await keys(Bucket), []));
  await worker.stop();
});

/** A webhook that remembers what it got, and can be told to fail. */
async function webhook(t) {
  const hook = { requests: [], fail: false };
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; }).on('end', () => {
      if (!hook.fail) hook.requests.push({ headers: request.headers, records: JSON.parse(body).Records });
      response.writeHead(hook.fail ? 500 : 204).end();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  return Object.assign(hook, { url: `http://127.0.0.1:${server.address().port}/hook`, records: () => hook.requests.flatMap(({ records }) => records) });
}
const waiting = () => s3.store.documents('event ' + queue);
const notify = (Bucket, Events, FilterRules = []) => s3.run('PutBucketNotificationConfiguration', { Bucket, NotificationConfiguration: {
  QueueConfigurations: [{ Id: 'mine', QueueArn: queue, Events, Filter: { Key: { FilterRules } } }] } });

test('sends events to webhooks in order', async (t) => {
  const hook = await webhook(t);
  const dispatcher = new EventDispatcher({ store: s3.store, region: 'us-east-1', targets: { [queue]: { url: hook.url, headers: { authorization: 'Bearer x' } } } });
  t.after(() => dispatcher.stop());
  assert.ok(dispatcher.has(queue) && !dispatcher.has('arn:aws:sns:us-east-1:1:x'));
  dispatcher.start();
  listen(t, { onEvent: () => dispatcher.wake() });
  const Bucket = await s3.bucket();
  await notify(Bucket, ['s3:ObjectCreated:*', 's3:ObjectRemoved:Delete'], [{ Name: 'prefix', Value: 'in/' }, { Name: 'suffix', Value: '.txt' }]);
  const { ETag } = await s3.put(Bucket, 'in/a b.txt', 'four');
  await s3.put(Bucket, 'in/b.jpg');
  await s3.run('CopyObject', { Bucket, Key: 'in/c.txt', CopySource: `${Bucket}/in/b.jpg` });
  await s3.run('DeleteObject', { Bucket, Key: 'in/c.txt' });
  await eventually(() => assert.equal(hook.records().length, 3));
  const [first] = hook.records();
  assert.deepEqual(hook.records().map(({ eventName }) => eventName), ['ObjectCreated:Put', 'ObjectCreated:Copy', 'ObjectRemoved:Delete']);
  assert.deepEqual([first.eventSource, first.awsRegion, first.s3.configurationId, first.s3.bucket.name, first.s3.object.key, first.s3.object.size, `"${first.s3.object.eTag}"`], ['aws:s3', 'us-east-1', 'mine', Bucket, 'in/a+b.txt', 4, ETag]);
  assert.equal(first.userIdentity.principalId, users.owner.account);
  assert.equal(hook.requests[0].headers.authorization, 'Bearer x');
  const order = hook.records().map(({ s3: { object } }) => object.sequencer);
  assert.deepEqual(order, [...order].sort());
  await eventually(() => assert.equal(waiting().length, 0));
});

test('keeps events until the webhook takes them, also over a restart', async (t) => {
  const hook = await webhook(t);
  hook.fail = true;
  const errors = [];
  const options = { store: s3.store, region: 'us-east-1', targets: { [queue]: { url: hook.url } }, onError: (error) => errors.push(error.message) };
  const first = new EventDispatcher(options);
  first.start();
  listen(t, { onEvent: () => first.wake() });
  const Bucket = await s3.bucket();
  await notify(Bucket, ['s3:ObjectCreated:Put']);
  for (let index = 0; index < 5; index++) await s3.put(Bucket, `key ${index}`);
  await eventually(() => assert.equal(errors.length, 1));
  assert.match(errors[0], /did not accept events/u);
  await first.stop();
  assert.equal(waiting().length, 5);
  hook.fail = false;
  const second = new EventDispatcher(options);
  second.start();
  await eventually(() => assert.deepEqual(hook.records().map(({ s3: { object } }) => object.key), [0, 1, 2, 3, 4].map((index) => `key+${index}`)));
  await second.stop();
  assert.throws(() => new EventDispatcher({ ...options, targets: { nonsense: { url: hook.url } } }), /not an ARN/u);
  assert.throws(() => new EventDispatcher({ ...options, targets: { [queue]: { url: 'ftp://x' } } }), /HTTP URL/u);
});

test('records an event for every kind of change, and none for changes that did not happen', async (t) => {
  const Bucket = await s3.bucket({ ObjectLockEnabledForBucket: true });
  await notify(Bucket, ['s3:ObjectCreated:*', 's3:ObjectRemoved:*', 's3:ObjectTagging:*', 's3:ObjectAcl:Put', 's3:ObjectRestore:*', 's3:LifecycleExpiration:*', 's3:LifecycleTransition']);
  await s3.run('PutBucketOwnershipControls', { Bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'ObjectWriter' }] } });
  const { VersionId } = await s3.put(Bucket, 'a', 'four', { StorageClass: 'GLACIER' });
  await assert.rejects(s3.put(Bucket, 'a', 'five', { IfNoneMatch: '*' }), fails(412, 'PreconditionFailed'));
  await s3.run('PutObjectTagging', { Bucket, Key: 'a', Tagging: { TagSet: [{ Key: 'k', Value: 'v' }] } });
  await s3.run('DeleteObjectTagging', { Bucket, Key: 'a' });
  await s3.run('PutObjectAcl', { Bucket, Key: 'a', ACL: 'private' });
  await s3.run('RestoreObject', { Bucket, Key: 'a', RestoreRequest: { Days: 1 } });
  await s3.run('PutObjectLegalHold', { Bucket, Key: 'a', LegalHold: { Status: 'ON' } });
  await assert.rejects(s3.run('DeleteObject', { Bucket, Key: 'a', VersionId }), fails(403, 'AccessDenied'));
  await s3.run('PutObjectLegalHold', { Bucket, Key: 'a', LegalHold: { Status: 'OFF' } });
  await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'a' }, { Key: 'a', VersionId }, { Key: 'a', VersionId: 'none' }] } });
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'b' });
  const { ETag } = await s3.run('UploadPart', { Bucket, Key: 'b', UploadId, PartNumber: 1, Body: 'part' });
  for (let time = 0; time < 2; time++) await s3.run('CompleteMultipartUpload', { Bucket, Key: 'b', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag }] } });
  await lifecycle(Bucket, { Filter: { Prefix: 'b' }, Transitions: [{ Days: 1, StorageClass: 'GLACIER' }], Expiration: { Days: 40 } });
  const worker = new LifecycleWorker({ store: s3.store, eventTargets: new Set([queue]), onError: (error) => { throw error; } });
  await worker.run(Date.now() + 3 * day);
  await worker.run(Date.now() + 45 * day);
  const events = waiting().map(({ value }) => JSON.parse(value));
  assert.deepEqual(events.map(({ name, key }) => `${name} ${key}`), [
    'ObjectCreated:Put a', 'ObjectTagging:Put a', 'ObjectTagging:Delete a', 'ObjectAcl:Put a', 'ObjectRestore:Post a', 'ObjectRestore:Completed a',
    'ObjectRemoved:DeleteMarkerCreated a', 'ObjectRemoved:Delete a', 'ObjectCreated:CompleteMultipartUpload b', 'LifecycleTransition b', 'LifecycleExpiration:DeleteMarkerCreated b',
  ]);
  assert.deepEqual([events[0].versionId, events[7].versionId, events[0].size, events[0].bucketOwner === s3.accounts.byId(users.owner.account).canonicalId], [VersionId, VersionId, 4, true]);

  // Of two dispatchers one sends, and the other one takes over.
  const hook = await webhook(t);
  const make = () => new EventDispatcher({ store: s3.store, region: 'us-east-1', targets: { [queue]: { url: hook.url } }, intervalMs: 20 });
  const [first, second] = [make(), make()];
  first.start();
  second.start();
  t.after(() => Promise.all([first.stop(), second.stop()]));
  await eventually(() => assert.equal(waiting().length, 0));
  assert.equal(hook.records().length, events.length);
  await first.stop();
  await s3.put(Bucket, 'c');
  await eventually(() => assert.equal(hook.records().length, events.length + 1));
});

test('delivers access logs that name everything but secrets', async (t) => {
  const [Bucket, logs, sealed] = [await s3.bucket(), await s3.bucket(), await s3.bucket()];
  const writer = new AccessLogWriter({ store: s3.store, region: 'us-east-1', accounts: s3.accounts, keyProvider, onError: (error) => { throw error; } });
  listen(t, { onRequest: (record) => writer.record(record) });
  const enable = async (target, more = {}) => {
    await s3.run('PutBucketPolicy', { Bucket: target, Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${target}/*` }] }) });
    await s3.run('PutBucketLogging', { Bucket, BucketLoggingStatus: { LoggingEnabled: { TargetBucket: target, TargetPrefix: 'logs/', ...more } } });
  };
  await enable(logs);
  await s3.raw('PUT', `/${Bucket}/a%20b`, { body: 'four', headers: { 'user-agent': 'say "hi"', referer: 'here' } });
  await s3.raw('GET', `/${Bucket}/missing`);
  await s3.raw('GET', `/${Bucket}/a%20b?X-Amz-Security-Token=secret`);
  await s3.run('CopyObject', { Bucket, Key: 'copy', CopySource: `${Bucket}/a%20b` });
  await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'copy' }] } });
  await writer.flush();
  const [log] = await keys(logs);
  assert.match(log, /^logs\/\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d-[0-9A-F]{16}$/u);
  const lines = (await s3.get(logs, log)).bytes.toString().trimEnd().split('\n');
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  const put = lines.find((line) => line.includes('REST.PUT.OBJECT '));
  assert.match(put, new RegExp(`^${owner} ${Bucket} \\[\\d\\d/\\w{3}/\\d{4}:\\d\\d:\\d\\d:\\d\\d \\+0000\\] 127\\.0\\.0\\.1 ${owner} [0-9A-F]{16} REST\\.PUT\\.OBJECT a%2520b "PUT /${Bucket}/a%20b HTTP/1\\.1" 200 - - 4 \\d+ \\d+ "here" "say \\\\x22hi\\\\x22" - \\S+ SigV4 - AuthHeader 127\\.0\\.0\\.1:\\d+ - - -$`, 'u'));
  assert.ok(lines.some((line) => / REST\.GET\.OBJECT missing "GET \/\S+ HTTP\/1\.1" 404 NoSuchKey /u.test(line)));
  assert.ok(lines.some((line) => / a%2520b "GET \/\S+Token=REDACTED HTTP\/1\.1" 40\d Invalid\w+ /u.test(line) && line.startsWith(owner)), lines.join('\n'));
  for (const name of ['REST.COPY.OBJECT ', 'REST.COPY.OBJECT_GET a%2520b', 'REST.POST.MULTI_OBJECT_DELETE ', 'BATCH.DELETE.OBJECT copy']) assert.ok(lines.some((line) => line.includes(name)), name);

  // Changing the target delivers what was collected for the old one, and the target's encryption applies.
  await s3.run('PutBucketEncryption', { Bucket: sealed, ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] } });
  await s3.raw('GET', `/${Bucket}/one`);
  await enable(sealed, { TargetObjectKeyFormat: { PartitionedPrefix: { PartitionDateSource: 'EventTime' } } });
  await s3.raw('GET', `/${Bucket}/two`);
  await writer.stop();
  assert.equal((await keys(logs)).length, 2);
  const [partitioned] = await keys(sealed);
  assert.match(partitioned, new RegExp(`^logs/${users.owner.account}/us-east-1/${Bucket}/\\d{4}/\\d\\d/\\d\\d/\\d{4}-`, 'u'));
  assert.equal((await s3.get(sealed, partitioned)).ServerSideEncryption, 'AES256');
  await s3.run('DeleteBucketPolicy', { Bucket: sealed });
  await s3.raw('GET', `/${Bucket}/three`);
  await writer.flush();
  assert.equal((await keys(sealed)).length, 1);
});

test('nobody can write lines of their own into the access log', () => {
  const line = (more) => accessLogLine({ operation: 'DeleteObjects', method: 'POST', target: '/', startedAt: 0, durationMs: 1, turnaroundMs: 1, status: 200, requestId: 'ID', hostId: 'HOST', ...more });
  const usual = line({ versionId: 'v' }).split(' ').length;
  for (const versionId of ['v\n0000 forged', 'v forged', 'v\u2028x', 'v"x', 'v\ud800']) {
    const text = line({ versionId });
    assert.match(text, /^[\x20-\x7e]+\n?$/u);
    assert.equal(text.split(' ').length, usual, text);
  }
});

test('names every kind of operation in the access log', () => {
  const line = (operation, method) => accessLogLine({ operation, method, target: '/', startedAt: 0, durationMs: 1, turnaroundMs: 1, status: 200, requestId: 'ID', hostId: 'HOST' }).split(' ')[7];
  assert.deepEqual([line('GetBucketVersioning', 'GET'), line('PutBucketPolicy', 'PUT'), line('GetObjectTagging', 'GET'), line('ListBucketMetricsConfigurations', 'GET'), line('UploadPart', 'PUT')],
    ['REST.GET.VERSIONING', 'REST.PUT.POLICY', 'REST.GET.OBJECT_TAGGING', 'REST.GET.METRICS', 'REST.PUT.PART']);
});

test('renders metrics for Prometheus', async (t) => {
  const metrics = new Metrics();
  listen(t, { onRequest: (record) => metrics.record(record) });
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'four');
  await s3.raw('GET', `/${Bucket}/a`);
  await s3.raw('GET', `/${Bucket}/missing`);
  const text = await metrics.render(s3.store);
  assert.match(text, /^s3_requests_total\{operation="GetObject",status="200"\} 1$/mu);
  assert.match(text, /^s3_requests_total\{operation="GetObject",status="404",code="NoSuchKey"\} 1$/mu);
  assert.match(text, /^s3_request_duration_seconds_bucket\{operation="GetObject",le="\+Inf"\} 2$/mu);
  assert.match(text, new RegExp(`^s3_bucket_objects\\{bucket="${Bucket}"\\} 1$`, 'mu'));
  assert.match(text, new RegExp(`^s3_bucket_bytes\\{bucket="${Bucket}"\\} 4$`, 'mu'));
  assert.ok(text.split('\n').every((line) => line === '' || line.startsWith('#') || /^[a-z0-9_]+(?:\{[^}]*\})? [\d.e+-]+$/u.test(line)));
});
