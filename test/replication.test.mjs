import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer, request as httpRequest } from 'node:http';
import { after, before, describe, test } from 'node:test';
import { LifecycleWorker, LocalKeyProvider, Replicator } from '../dist/index.js';
import { createChecksum } from '../dist/protocol/checksums.js';
import { errorCode, eventually, fails, startServer, tick, users } from './support/server.mjs';

const arn = (bucket) => `arn:aws:s3:::${bucket}`;
const rule = (destination, more = {}) => ({
  ID: 'everything', Priority: 1, Status: 'Enabled', Filter: { Prefix: '' }, DeleteMarkerReplication: { Status: 'Enabled' }, Destination: { Bucket: arn(destination) }, ...more,
});
const role = 'arn:aws:iam::111111111111:role/replication';

/** Starts a server that can replicate. The targets may be named later, when the other servers run. */
async function startSite(options = {}, { user = 'owner', ...more } = {}) {
  const site = { errors: [] };
  const late = { has: (name, owner) => site.replicator?.has(name, owner) ?? false, check: (name) => site.replicator.check(name) };
  const server = await startServer({ replicationTargets: late, onEvent: () => site.replicator?.wake(), ...options }, more);
  return Object.assign(site, server, {
    errors: server.errors,
    /** Starts sending to other sites, given by the ARNs of their buckets. */
    replicateTo(targets, settings = {}) {
      const { accessKeyId, secretAccessKey } = users[user];
      site.replicator = new Replicator({
        store: server.store, intervalMs: 50, retryMs: 100, onError: (error) => server.errors.push(error), ...(options.keyProvider ? { keyProvider: options.keyProvider } : {}),
        targets: Object.fromEntries(Object.entries(targets).map(([name, target]) => [name, { endpoint: target.endpoint ?? target, accessKeyId, secretAccessKey }])), ...settings,
      });
      site.replicator.start();
    },
    async versioned(input = {}) {
      const bucket = await server.bucket(input);
      await server.run('PutBucketVersioning', { Bucket: bucket, VersioningConfiguration: { Status: 'Enabled' } });
      return bucket;
    },
    replicate: (Bucket, ...rules) => server.run('PutBucketReplication', { Bucket, ReplicationConfiguration: { Role: role, Rules: rules } }),
    /** Everything that a bucket holds, as far as two servers should agree on it. */
    async contents(Bucket) {
      const { Versions = [], DeleteMarkers = [] } = await server.run('ListObjectVersions', { Bucket });
      const describeVersion = ({ Key, VersionId, IsLatest, LastModified, ETag, Size }) => [Key, VersionId, IsLatest, LastModified.getTime(), ETag, Size].join(' ');
      return [...Versions.map(describeVersion), ...DeleteMarkers.map(describeVersion)].sort();
    },
    async status(Bucket, Key, VersionId) { return (await server.run('HeadObject', { Bucket, Key, VersionId })).ReplicationStatus; },
    async stopSite() { await site.replicator?.stop(); await server.stop(); },
  });
}

async function sites(t, first = {}, second = {}) {
  const [one, two] = [await startSite(first), await startSite(second)];
  t.after(async () => { await one.stopSite(); await two.stopSite(); });
  return [one, two];
}

/** What the README tells to allow the access key of a target. */
const replicatorActions = [
  's3:GetObjectVersion', 's3:PutObject', 's3:PutObjectTagging', 's3:PutObjectVersionTagging', 's3:PutObjectRetention', 's3:PutObjectLegalHold', 's3:BypassGovernanceRetention',
  's3:DeleteObject', 's3:AbortMultipartUpload', 's3:ReplicateObject', 's3:ReplicateDelete', 's3:ReplicateTags',
];
const replicatorPolicy = (bucket, resources = [`${arn(bucket)}/*`], actions = replicatorActions, ...more) => {
  const Principal = { AWS: 'arn:aws:iam::111111111111:user/nobody' };
  return JSON.stringify({ Version: '2012-10-17', Statement: [
    { Effect: 'Allow', Principal, Action: actions, Resource: resources }, { Effect: 'Allow', Principal, Action: 's3:GetBucketVersioning', Resource: arn(bucket) }, ...more,
  ] });
};

/**
 * Stands between two servers. It calls the function with each request, and once more with the answer. When
 * that returns something true, the request is not forwarded, or the answer not given.
 */
async function gateway(t, { endpoint }, intervene) {
  const sockets = new Set();
  const gate = createServer(async (request, response) => {
    if (await intervene({ request, response })) return;
    const forward = httpRequest(endpoint + request.url, { method: request.method, headers: request.headers }, async (answer) => {
      if (await intervene({ request, response, answer })) { answer.resume(); return; }
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
    });
    forward.on('error', () => request.destroy());
    request.pipe(forward);
  });
  gate.on('connection', (socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
  gate.listen(0, '127.0.0.1');
  await once(gate, 'listening');
  const disconnect = () => { for (const socket of sockets) socket.destroy(); };
  t.after(() => { gate.close(); disconnect(); });
  return { endpoint: `http://127.0.0.1:${gate.address().port}`, disconnect };
}

const settled = (site) => eventually(() => {
  for (const { waiting, refused, searching } of site.replicator.progress()) assert.deepEqual([waiting, refused, searching], [0, 0, false], site.errors[0]?.cause?.message);
});

async function same(one, first, two, second) {
  await eventually(async () => assert.deepEqual(await one.contents(first), await two.contents(second)));
}

test('replicas are the same as the versions that they come from', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  one.replicateTo({ [arn(target)]: two });
  await one.replicate(source, rule(target));

  const first = await one.put(source, 'a b/ü+.txt', 'first', {
    ContentType: 'text/plain', CacheControl: 'no-store', ContentLanguage: 'de', Metadata: { colour: 'blue' }, Tagging: 'a=1&b=x%20y', StorageClass: 'STANDARD_IA',
  });
  const second = await one.put(source, 'a b/ü+.txt', 'second');
  const removed = await one.run('DeleteObject', { Bucket: source, Key: 'gone' });
  await one.put(source, 'empty', '');
  await settled(one);
  await same(one, source, two, target);
  assert.deepEqual(one.errors, []);

  const replica = await two.get(target, 'a b/ü+.txt', { VersionId: first.VersionId });
  assert.equal(replica.bytes.toString(), 'first');
  assert.deepEqual([replica.ContentType, replica.CacheControl, replica.ContentLanguage, replica.Metadata, replica.StorageClass, replica.TagCount],
    ['text/plain', 'no-store', 'de', { colour: 'blue' }, 'STANDARD_IA', 2]);
  assert.deepEqual((await two.run('GetObjectTagging', { Bucket: target, Key: 'a b/ü+.txt', VersionId: first.VersionId })).TagSet,
    [{ Key: 'a', Value: '1' }, { Key: 'b', Value: 'x y' }]);
  assert.equal((await two.get(target, 'a b/ü+.txt')).bytes.toString(), 'second');
  assert.equal(await one.status(source, 'a b/ü+.txt'), 'COMPLETED');
  assert.equal(await two.status(target, 'a b/ü+.txt'), 'REPLICA');

  // Deleting a version for good stays the decision of each server.
  await one.run('DeleteObject', { Bucket: source, Key: 'a b/ü+.txt', VersionId: second.VersionId });
  await one.run('DeleteObject', { Bucket: source, Key: 'gone', VersionId: removed.VersionId });
  await one.put(source, 'last', 'x');
  await settled(one);
  assert.equal((await two.get(target, 'a b/ü+.txt')).bytes.toString(), 'second');
});

test('multipart objects keep their parts, entity tags and checksums', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  one.replicateTo({ [arn(target)]: two });
  await one.replicate(source, rule(target));
  const pieces = [randomBytes(5 * 1024 ** 2), randomBytes(6 * 1024 ** 2), randomBytes(5 * 1024 ** 2 + 1), randomBytes(5 * 1024 ** 2), randomBytes(5 * 1024 ** 2), randomBytes(77)];
  for (const settings of [{}, { ChecksumAlgorithm: 'SHA256' }, { ChecksumAlgorithm: 'CRC32C', ChecksumType: 'FULL_OBJECT' }]) {
    const Key = JSON.stringify(settings);
    const { UploadId } = await one.run('CreateMultipartUpload', { Bucket: source, Key, Metadata: { kind: 'large' }, Tagging: 'size=large', ...settings });
    const Parts = [];
    for (const [index, Body] of pieces.entries()) {
      // Numbers may have gaps.
      const PartNumber = index * 3 + 1;
      const { ETag, ChecksumSHA256, ChecksumCRC32C } = await one.run('UploadPart', { Bucket: source, Key, UploadId, PartNumber, Body, ChecksumAlgorithm: settings.ChecksumAlgorithm });
      Parts.push({ PartNumber, ETag, ChecksumSHA256, ChecksumCRC32C });
    }
    await one.run('CompleteMultipartUpload', { Bucket: source, Key, UploadId, MultipartUpload: { Parts } });
    await settled(one);
    assert.deepEqual(one.errors, []);
    const describeObject = async (site, Bucket) => {
      const attributes = await site.run('GetObjectAttributes', { Bucket, Key, ObjectAttributes: ['Checksum', 'ObjectParts', 'ETag', 'ObjectSize'], MaxParts: 100 });
      const { ChecksumMode: _mode, ...head } = await site.run('HeadObject', { Bucket, Key, ChecksumMode: 'ENABLED' });
      return JSON.stringify({ ...attributes, ...head, $metadata: undefined, ReplicationStatus: undefined });
    };
    assert.equal(await describeObject(two, target), await describeObject(one, source));
    const { bytes, Metadata } = await two.get(target, Key);
    assert.equal(createHash('md5').update(bytes).digest('hex'), createHash('md5').update(Buffer.concat(pieces)).digest('hex'));
    assert.deepEqual(Metadata, { kind: 'large' });
  }
  assert.deepEqual((await two.run('ListMultipartUploads', { Bucket: target })).Uploads ?? [], []);
});

test('two servers that take writes for the same keys agree in the end', async (t) => {
  const [one, two] = await sites(t);
  const [left, right] = [await one.versioned(), await two.versioned()];
  one.replicateTo({ [arn(right)]: two });
  two.replicateTo({ [arn(left)]: one });
  const modifications = { SourceSelectionCriteria: { ReplicaModifications: { Status: 'Enabled' } } };
  await one.replicate(left, rule(right, modifications));
  await two.replicate(right, rule(left, modifications));
  const work = async (site, bucket, name) => {
    for (let round = 0; round < 60; round += 1) {
      const Key = `key-${round % 4}`;
      if (round % 7 === 6) await site.run('DeleteObject', { Bucket: bucket, Key });
      else await site.put(bucket, Key, `${name}-${round}`);
    }
  };
  await Promise.all([work(one, left, 'left'), work(one, left, 'left-too'), work(two, right, 'right'), work(two, right, 'right-too')]);
  await settled(one);
  await settled(two);
  await same(one, left, two, right);
  const contents = await one.contents(left);
  // Every write is there once, so nothing went back and forth.
  assert.equal(contents.length, 240);
  assert.deepEqual([one.errors, two.errors], [[], []]);

  // Tags of the same version, changed on both sides: the later change counts on both.
  const { VersionId } = await one.put(left, 'tagged', 'x');
  await settled(one);
  const tag = (site, bucket, Value) => site.run('PutObjectTagging', { Bucket: bucket, Key: 'tagged', Tagging: { TagSet: [{ Key: 'side', Value }] } });
  const tags = async (site, bucket) => (await site.run('GetObjectTagging', { Bucket: bucket, Key: 'tagged' })).TagSet.map((item) => item.Value).join();
  await tag(two, right, 'right');
  await eventually(async () => assert.equal(await tags(one, left), 'right'));
  await tick(5);
  await Promise.all([tag(one, left, 'early'), tag(two, right, 'early-too')]);
  await tick(5);
  await tag(one, left, 'late');
  await eventually(async () => assert.deepEqual([await tags(one, left), await tags(two, right)], ['late', 'late']));
  await settled(one);
  await settled(two);
  assert.deepEqual([await tags(one, left), await tags(two, right)], ['late', 'late']);
  await two.run('DeleteObjectTagging', { Bucket: right, Key: 'tagged' });
  await eventually(async () => assert.equal(await tags(one, left), ''));
  assert.equal(await two.status(right, 'tagged', VersionId), 'REPLICA');

  // A version that its own server has deleted does not come back through a change of the replica.
  await one.run('DeleteObject', { Bucket: left, Key: 'tagged', VersionId });
  await tag(two, right, 'orphan');
  await settled(two);
  await assert.rejects(one.run('HeadObject', { Bucket: left, Key: 'tagged', VersionId }), fails(404));
});

test('rules select versions by prefix, tags and priority', async (t) => {
  const [one, two] = await sites(t);
  const source = await one.versioned();
  const [logs, tagged, rest] = [await two.versioned(), await two.versioned(), await two.versioned()];
  one.replicateTo({ [arn('*')]: two });
  await one.replicate(source,
    rule(logs, { ID: 'logs', Priority: 1, Filter: { Prefix: 'logs/' }, DeleteMarkerReplication: { Status: 'Disabled' } }),
    rule(tagged, { ID: 'tagged', Priority: 2, Filter: { And: { Prefix: 'data/', Tags: [{ Key: 'keep', Value: 'yes' }] } }, DeleteMarkerReplication: { Status: 'Disabled' } }),
    rule(logs, { ID: 'cold', Priority: 3, Filter: { Prefix: 'logs/cold/' }, Destination: { Bucket: arn(logs), StorageClass: 'GLACIER_IR' } }),
    rule(rest, { ID: 'off', Priority: 4, Status: 'Disabled' }));
  await one.put(source, 'logs/1', 'x');
  await one.put(source, 'logs/cold/1', 'x');
  await one.put(source, 'data/1', 'x', { Tagging: 'keep=yes' });
  await one.put(source, 'data/2', 'x', { Tagging: 'keep=no' });
  await one.put(source, 'other', 'x');
  await one.run('DeleteObject', { Bucket: source, Key: 'logs/1' });
  await one.run('DeleteObject', { Bucket: source, Key: 'logs/cold/1' });
  await settled(one);
  const keys = async (bucket) => (await two.contents(bucket)).map((line) => line.split(' ')[0]);
  assert.deepEqual([await keys(logs), await keys(tagged), await keys(rest)], [['logs/1', 'logs/cold/1', 'logs/cold/1'], ['data/1'], []]);
  const { Versions } = await two.run('ListObjectVersions', { Bucket: logs, Prefix: 'logs/cold/' });
  assert.equal(Versions[0].StorageClass, 'GLACIER_IR');
  assert.equal(await one.status(source, 'data/2'), undefined);
  // Without the rules, nothing goes anywhere.
  await one.run('DeleteBucketReplication', { Bucket: source });
  await one.put(source, 'logs/2', 'x');
  await settled(one);
  assert.equal((await keys(logs)).length, 3);
  await assert.rejects(one.run('GetBucketReplication', { Bucket: source }), fails(404, 'ReplicationConfigurationNotFoundError'));
});

test('changes wait while the destination is away', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let open = true;
  const gate = await gateway(t, two, ({ request }) => { if (!open) request.destroy(); return !open; });
  one.replicateTo({ [arn(target)]: gate });
  await one.replicate(source, rule(target));
  await one.put(source, 'before', 'x');
  await settled(one);
  open = false;
  gate.disconnect();
  for (let index = 0; index < 20; index += 1) await one.put(source, `key-${index % 5}`, randomBytes(index === 7 ? 3_000_000 : 1000));
  assert.equal(await one.status(source, 'key-1'), 'PENDING');
  await eventually(() => assert.match(String(one.errors.at(-1)?.message), /Replication to .* waits/u));
  const [{ waiting, lagMs }] = one.replicator.progress();
  assert.equal(waiting, 20);
  assert.ok(lagMs > 0);
  // Another process may continue later. The queue is in the store.
  await one.replicator.stop();
  open = true;
  one.replicateTo({ [arn(target)]: gate });
  await settled(one);
  await same(one, source, two, target);
});

test('an object that takes long does not hold up the others after a failure', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let release;
  const released = new Promise((resolve) => { release = resolve; });
  let broken = 0;
  const gate = await gateway(t, two, async ({ request, answer }) => {
    if (answer || request.method !== 'PUT') return false;
    if (request.url.includes('slow')) await released;
    if (request.url.includes('broken') && ++broken === 1) { request.destroy(); return true; }
    return false;
  });
  one.replicateTo({ [arn(target)]: gate }, { concurrency: 2 });
  await one.replicate(source, rule(target));
  await one.put(source, 'slow', 'x');
  await one.put(source, 'broken', 'x');
  await one.put(source, 'other', 'x');
  await eventually(async () => assert.equal((await two.contents(target)).length, 2));
  // The source takes a version off its queue once it has read the answer.
  await eventually(() => assert.equal(one.replicator.progress()[0].waiting, 1));
  release();
  await settled(one);
  await same(one, source, two, target);
  // A break that a new attempt repairs is nothing to report.
  assert.deepEqual(one.errors, []);
});

test('a multipart upload survives broken connections, and is cleaned up when it fails', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  const seen = { parts: 0, uploads: 0, completions: 0, aborted: 0 };
  const gate = await gateway(t, two, ({ request, response, answer }) => {
    if (answer) return false;
    if (request.url.includes('partNumber=') && ++seen.parts === 2) { request.destroy(); return true; }
    if (request.method === 'DELETE') seen.aborted += 1;
    if (request.url.includes('uploads=')) seen.uploads += 1;
    // S3 can answer with status 200 and still fail.
    if (request.method === 'POST' && request.url.includes('uploadId=') && ++seen.completions === 1) {
      request.resume();
      response.end('<?xml version="1.0"?><Error><Code>InternalError</Code><Message>We encountered an internal error.</Message></Error>');
      return true;
    }
    return false;
  });
  one.replicateTo({ [arn(target)]: gate });
  await one.replicate(source, rule(target));
  const { UploadId } = await one.run('CreateMultipartUpload', { Bucket: source, Key: 'large' });
  const Parts = [];
  for (const [index, size] of [5 * 1024 ** 2, 5 * 1024 ** 2, 10].entries()) {
    Parts.push({ PartNumber: index + 1, ETag: (await one.run('UploadPart', { Bucket: source, Key: 'large', UploadId, PartNumber: index + 1, Body: randomBytes(size) })).ETag });
  }
  await one.run('CompleteMultipartUpload', { Bucket: source, Key: 'large', UploadId, MultipartUpload: { Parts } });
  await settled(one);
  await same(one, source, two, target);
  // The first upload took four requests for its three parts, and ended with the failure. The second one went through.
  assert.deepEqual(seen, { parts: 7, uploads: 2, completions: 2, aborted: 1 });
  assert.deepEqual((await two.run('ListMultipartUploads', { Bucket: target })).Uploads ?? [], []);
});

test('a version that is refused does not hold up the others, and is tried again', async (t) => {
  const one = await startSite({}, { user: 'nobody' });
  const two = await startSite();
  t.after(async () => { await one.stopSite(); await two.stopSite(); });
  const [source, target] = [await one.versioned(), await two.versioned()];
  const allow = (...resources) => two.run('PutBucketPolicy', { Bucket: target, Policy: replicatorPolicy(target, resources) });
  await allow(`${arn(target)}/open/*`);
  one.replicateTo({ [arn(target)]: two });
  await one.replicate(source, rule(target));
  await one.put(source, 'closed/1', 'x');
  await one.put(source, 'open/1', 'x', { Tagging: 'a=1' });
  await one.run('DeleteObject', { Bucket: source, Key: 'open/2' });
  await eventually(async () => assert.equal(await one.status(source, 'closed/1'), 'FAILED'));
  await eventually(async () => assert.equal(await one.status(source, 'open/1'), 'COMPLETED'));
  assert.match(one.errors[0].message, /did not accept "closed\/1"/u);
  assert.equal(one.errors[0].cause.code, 'AccessDenied');
  await allow(`${arn(target)}/*`);
  await settled(one);
  await same(one, source, two, target);
  assert.equal(await one.status(source, 'closed/1'), 'COMPLETED');
});

test('versions that seem to be a problem of the destination do not hold up the others', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let refuse = true;
  const answers = [[403, 'SignatureDoesNotMatch'], [503, 'SlowDown'], [500, 'InternalError'], [404, 'NoSuchBucket']];
  const gate = await gateway(t, two, ({ request, response, answer }) => {
    if (answer || !refuse || !request.url.includes('bad')) return false;
    const [code, name] = answers[Number(/bad-(\d+)/u.exec(request.url)[1]) % answers.length];
    request.resume();
    response.writeHead(code).end(request.method === 'HEAD' ? undefined : `<?xml version="1.0"?><Error><Code>${name}</Code><Message>No.</Message></Error>`);
    return true;
  });
  // More of them than there are slots.
  for (let index = 0; index < 40; index++) await one.put(source, `bad-${index}`, 'x');
  await one.put(source, 'good', 'x');
  one.replicateTo({ [arn(target)]: gate });
  await one.replicate(source, rule(target, { ExistingObjectReplication: { Status: 'Enabled' } }));
  await one.put(source, 'bad-1', 'y');
  await one.put(source, 'new', 'x');
  await eventually(async () => { for (const key of ['good', 'new']) assert.equal(await one.status(source, key), 'COMPLETED'); }, 15_000);
  await eventually(async () => assert.equal(await one.status(source, 'bad-0'), 'FAILED'), 15_000);
  refuse = false;
  await eventually(async () => assert.deepEqual(await one.contents(source), await two.contents(target)), 30_000);
  await settled(one);
});

test('many versions of one object do not hold up the others', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let release;
  const released = new Promise((resolve) => { release = resolve; });
  const gate = await gateway(t, two, async ({ request, answer }) => { if (!answer && request.url.includes('hot')) await released; return false; });
  one.replicateTo({ [arn(target)]: gate });
  await one.replicate(source, rule(target));
  await Promise.all(Array.from({ length: 1100 }, () => one.put(source, 'hot', 'x')));
  await one.put(source, 'other', 'x');
  await eventually(async () => assert.equal(await one.status(source, 'other'), 'COMPLETED'));
  release();
  await eventually(async () => assert.equal(one.replicator.progress()[0].waiting, 0), 30_000);
  await same(one, source, two, target);
});

test('an upload that is under way when the service stops does not stay at the destination', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let parts = 0;
  // The destination takes the parts, but never answers.
  const gate = await gateway(t, two, ({ request, answer }) => { if (request.url.includes('partNumber=') && !answer) parts += 1; return answer && request.url.includes('partNumber='); });
  one.replicateTo({ [arn(target)]: gate });
  await one.replicate(source, rule(target));
  const { UploadId } = await one.run('CreateMultipartUpload', { Bucket: source, Key: 'large' });
  const { ETag } = await one.run('UploadPart', { Bucket: source, Key: 'large', UploadId, PartNumber: 1, Body: 'x' });
  await one.run('CompleteMultipartUpload', { Bucket: source, Key: 'large', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag }] } });
  await eventually(() => assert.equal(parts, 1));
  await one.replicator.stop();
  assert.deepEqual((await two.run('ListMultipartUploads', { Bucket: target })).Uploads ?? [], []);
});

test('versions from before the rule follow, and a new machine gets everything', async (t) => {
  const [one, two] = await sites(t);
  const [source, target, spare] = [await one.bucket(), await two.versioned(), await two.versioned()];
  await one.put(source, 'old', 'from before versioning');
  await one.run('PutBucketVersioning', { Bucket: source, VersioningConfiguration: { Status: 'Enabled' } });
  for (let index = 0; index < 1205; index += 1) await one.store.deleteObject({ bucket: source, key: 'many', owner: 'x' });
  for (const body of ['1', '2', '3']) await one.put(source, 'old', body);
  one.replicateTo({ [arn(target)]: two, [arn(spare)]: two });
  await one.replicate(source, rule(target));
  await one.put(source, 'new', 'x');
  await settled(one);
  assert.equal((await two.contents(target)).length, 1);
  await one.replicate(source, rule(target, { ExistingObjectReplication: { Status: 'Enabled' } }));
  await settled(one);
  const bodies = async (bucket) => {
    const { Versions } = await two.run('ListObjectVersions', { Bucket: bucket, Prefix: 'old' });
    return Promise.all(Versions.map(async ({ VersionId }) => (await two.get(bucket, 'old', { VersionId })).bytes.toString()));
  };
  assert.deepEqual(await bodies(target), ['3', '2', '1', 'from before versioning']);
  const count = async (bucket) => { let total = 0; for (let marker = {}; marker;) {
    const page = await two.store.listVersions({ bucket, limit: 1000, ...marker });
    total += page.entries.length;
    const last = page.entries.at(-1)?.item;
    marker = page.truncated ? { keyMarker: last.key, versionIdMarker: last.versionId } : undefined;
  } return total; };
  assert.equal(await count(target), 1210);

  // The machine is lost, and so are the replicas. Another one takes its place, which this server cannot know.
  for (const key of ['new', 'old']) {
    const { Versions } = await two.run('ListObjectVersions', { Bucket: target, Prefix: key });
    for (const { VersionId } of Versions) await two.run('DeleteObject', { Bucket: target, Key: key, VersionId });
  }
  assert.equal(await count(target), 1205);
  assert.deepEqual(await one.store.replicateAgain(source, arn('unknown')), []);
  assert.deepEqual(await one.store.replicateAgain(source), [arn(target)]);
  await settled(one);
  assert.equal(await count(target), 1210);
  assert.deepEqual(await bodies(target), ['3', '2', '1', 'from before versioning']);

  // The replacement of the first server gets what the second one knows, replicas included.
  two.replicateTo({ [arn(source)]: one });
  const again = await one.versioned();
  two.replicator.stop();
  two.replicateTo({ [arn(again)]: one });
  await two.replicate(target, rule(again, { ExistingObjectReplication: { Status: 'Enabled' } }));
  await settled(two);
  assert.equal((await one.contents(again)).length, 0);
  await two.store.replicateAgain(target);
  await settled(two);
  await eventually(async () => assert.equal((await one.store.bucketUsage(again)).objects, 5));
  assert.equal((await one.get(again, 'old')).bytes.toString(), '3');
  assert.equal(await one.status(again, 'old'), 'REPLICA');
  assert.deepEqual([one.errors, two.errors], [[], []]);
});

test('locks and encryption go along', async (t) => {
  const keys = () => new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64'), local: randomBytes(32).toString('base64') });
  const [one, two] = [await startSite({ keyProvider: keys() }, { user: 'nobody' }), await startSite({ keyProvider: keys() })];
  t.after(async () => { await one.stopSite(); await two.stopSite(); });
  const [source, target] = [await one.bucket({ ObjectLockEnabledForBucket: true }), await two.bucket({ ObjectLockEnabledForBucket: true })];
  await two.run('PutBucketPolicy', { Bucket: target, Policy: replicatorPolicy(target) });
  one.replicateTo({ [arn(target)]: two });
  await one.replicate(source, rule(target));
  const until = new Date(Date.now() + 3_600_000);
  await one.put(source, 'locked', 'secret', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: until, ObjectLockLegalHoldStatus: 'ON', ServerSideEncryption: 'AES256' });
  await one.put(source, 'kms', 'secret', { ServerSideEncryption: 'aws:kms', SSEKMSKeyId: 'local' });
  await one.put(source, 'customer', 'secret', { SSECustomerAlgorithm: 'AES256', SSECustomerKey: 'k'.repeat(32) }).catch(() => {});
  await settled(one);
  const replica = await two.get(target, 'locked');
  assert.deepEqual([replica.bytes.toString(), replica.ServerSideEncryption, replica.ObjectLockMode, replica.ObjectLockRetainUntilDate.getTime(), replica.ObjectLockLegalHoldStatus],
    ['secret', 'AES256', 'GOVERNANCE', until.getTime(), 'ON']);
  // Objects under a KMS key stay unless a rule names a key for the replicas.
  assert.equal(await one.status(source, 'kms'), undefined);
  await assert.rejects(two.run('HeadObject', { Bucket: target, Key: 'kms' }), fails(404));

  await one.run('PutObjectLegalHold', { Bucket: source, Key: 'locked', LegalHold: { Status: 'OFF' } });
  const sooner = new Date(Date.now() + 60_000);
  await one.run('PutObjectRetention', { Bucket: source, Key: 'locked', Retention: { Mode: 'GOVERNANCE', RetainUntilDate: sooner }, BypassGovernanceRetention: true });
  await settled(one);
  const changed = await two.run('HeadObject', { Bucket: target, Key: 'locked' });
  assert.deepEqual([changed.ObjectLockLegalHoldStatus, changed.ObjectLockRetainUntilDate.getTime()], ['OFF', sooner.getTime()]);
  await one.run('PutObjectRetention', { Bucket: source, Key: 'locked', Retention: {}, BypassGovernanceRetention: true });
  await settled(one);
  assert.equal((await two.run('HeadObject', { Bucket: target, Key: 'locked' })).ObjectLockMode, undefined);
  await one.run('PutObjectTagging', { Bucket: source, Key: 'locked', Tagging: { TagSet: [{ Key: 'a', Value: 'b' }] } });
  await one.run('DeleteObject', { Bucket: source, Key: 'locked' });
  await settled(one);
  const versions = async (site, bucket) => (await site.contents(bucket)).filter((line) => line.startsWith('locked '));
  assert.deepEqual([await versions(two, target), (await versions(two, target)).length], [await versions(one, source), 2]);

  await one.replicate(source, rule(target, {
    SourceSelectionCriteria: { SseKmsEncryptedObjects: { Status: 'Enabled' } }, Destination: { Bucket: arn(target), EncryptionConfiguration: { ReplicaKmsKeyID: 'local' } },
  }));
  await one.put(source, 'kms', 'secret too', { ServerSideEncryption: 'aws:kms', SSEKMSKeyId: 'local' });
  await settled(one);
  const encrypted = await two.get(target, 'kms');
  assert.deepEqual([encrypted.bytes.toString(), encrypted.ServerSideEncryption, encrypted.SSEKMSKeyId], ['secret too', 'aws:kms', 'local']);
  assert.deepEqual(one.errors, []);
});

test('other S3 servers can be destinations too', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  const seen = [];
  // A server that does not know about s3-platform.
  const stranger = await gateway(t, two, ({ request, answer }) => {
    if (answer) delete answer.headers['x-s3-platform-replicas'];
    else seen.push(...Object.keys(request.headers).filter((name) => name.startsWith('x-s3-platform')).map((name) => `${request.method} ${name}`));
  });
  await one.put(source, 'early', '0');
  one.replicateTo({ [arn(target)]: stranger });
  await one.replicate(source, rule(target));
  const versions = [];
  for (const body of ['1', '2', '3']) versions.push((await one.put(source, 'key', body, { Tagging: `n=${body}` })).VersionId);
  await one.put(source, 'early', '1');
  await one.run('PutObjectTagging', { Bucket: source, Key: 'key', VersionId: versions[0], Tagging: { TagSet: [{ Key: 'n', Value: 'first' }] } });
  await one.run('DeleteObject', { Bucket: source, Key: 'marked' });
  await settled(one);
  assert.deepEqual(one.errors, []);
  const { Versions, DeleteMarkers } = await two.run('ListObjectVersions', { Bucket: target });
  const found = await Promise.all(Versions.filter(({ Key }) => Key === 'key').map(async ({ VersionId }) => [
    (await two.get(target, 'key', { VersionId })).bytes.toString(), (await two.run('GetObjectTagging', { Bucket: target, Key: 'key', VersionId })).TagSet[0].Value]));
  // The order is the same, while the version IDs are not.
  assert.deepEqual(found, [['3', '3'], ['2', '2'], ['1', 'first']]);
  assert.equal(DeleteMarkers[0].Key, 'marked');
  assert.ok(!Versions.some(({ VersionId }) => versions.includes(VersionId)));
  assert.deepEqual([...new Set(seen)], ['PUT x-s3-platform-replica-changed']);

  // An older version would become the current one there, so it stays here.
  await one.replicate(source, rule(target, { ExistingObjectReplication: { Status: 'Enabled' } }));
  await eventually(() => assert.match(String(one.errors[0]?.cause?.message), /already has a newer version/u));
  assert.equal((await two.get(target, 'early')).bytes.toString(), '1');
});

test('a server that does not know a checksum gets the data anyway, with its MD5 digest', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  const digests = [];
  const older = await gateway(t, two, ({ request, response, answer }) => {
    if (answer) return void delete answer.headers['x-s3-platform-replicas'];
    if (request.headers['x-amz-checksum-algorithm'] === 'XXHASH3') return response.writeHead(400).end('<Error><Code>InvalidArgument</Code></Error>');
    if (request.headers['content-length'] === '1000') digests.push([request.headers['content-md5'], request.headers['x-amz-checksum-xxhash3'] !== undefined]);
  });
  one.replicateTo({ [arn(target)]: older });
  await one.replicate(source, rule(target));
  const body = randomBytes(1000);
  const checksum = createChecksum('xxhash3');
  checksum.update(body);
  const ChecksumXXHASH3 = checksum.digest().toString('base64');
  const { ETag } = await one.put(source, 'small', body, { ChecksumXXHASH3 });
  const { UploadId } = await one.run('CreateMultipartUpload', { Bucket: source, Key: 'parts', ChecksumAlgorithm: 'XXHASH3' });
  const part = await one.run('UploadPart', { Bucket: source, Key: 'parts', UploadId, PartNumber: 1, Body: body, ChecksumXXHASH3 });
  await one.run('CompleteMultipartUpload', { Bucket: source, Key: 'parts', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: part.ETag, ChecksumXXHASH3 }] } });
  await settled(one);
  assert.deepEqual(one.errors, []);
  assert.deepEqual(digests, [true, false].map((sent) => [createHash('md5').update(body).digest('base64'), sent]));
  for (const [Key, tag] of [['small', ETag], ['parts', (await one.run('HeadObject', { Bucket: source, Key: 'parts' })).ETag]]) {
    // The SDK cannot read it, because it does not know the checksum either.
    const copy = await two.raw('GET', `/${target}/${Key}`);
    assert.deepEqual([copy.bytes.equals(body), copy.headers.etag], [true, tag]);
  }
});

test('only a checksum that the destination refuses is left out', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  let answer; let refusals = 0;
  const sent = [];
  const strict = await gateway(t, two, ({ request: { method, url, headers }, response, answer: reply }) => {
    if (reply) return;
    const checksums = Object.keys(headers).filter((name) => /^x-amz-checksum-(?!type)/u.test(name));
    const upload = method === 'PUT' || method === 'POST' && url.includes('uploads');
    if (!upload) return;
    sent.push(checksums);
    if (!checksums.length || answer.once && refusals > 0) return;
    refusals += 1;
    response.writeHead(answer.status, { connection: 'close' }).end(`<Error><Code>${answer.code}</Code></Error>`);
    return true;
  });
  one.replicateTo({ [arn(target)]: strict });
  await one.replicate(source, rule(target));
  const body = randomBytes(1000);
  const upload = async (Key) => {
    const { UploadId } = await one.run('CreateMultipartUpload', { Bucket: source, Key, ChecksumAlgorithm: 'SHA256' });
    const { ETag, ChecksumSHA256 } = await one.run('UploadPart', { Bucket: source, Key, UploadId, PartNumber: 1, Body: body, ChecksumAlgorithm: 'SHA256' });
    await one.run('CompleteMultipartUpload', { Bucket: source, Key, UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag, ChecksumSHA256 }] } });
  };
  const checksum = async (site, Bucket, Key) => (await site.run('HeadObject', { Bucket, Key, ChecksumMode: 'ENABLED' })).ChecksumSHA256;
  const writes = { small: (Key) => one.put(source, Key, body, { ChecksumAlgorithm: 'SHA256' }), parts: upload };
  for (const [kind, write] of Object.entries(writes)) {
    for (const [status, code] of [[400, 'InvalidRequest'], [400, 'InvalidArgument'], [501, 'NotImplemented']]) {
      [answer, sent.length] = [{ status, code }, 0];
      const Key = `${kind}-${code}`;
      await write(Key);
      await settled(one);
      assert.ok((await two.get(target, Key)).bytes.equals(body));
      assert.equal(await checksum(two, target, Key), undefined);
      // The first request is refused, and none after it names a checksum.
      assert.deepEqual(sent.map((names) => names.length), kind === 'small' ? [1, 0] : [1, 0, 0]);
    }
    // Anything else that goes wrong is no reason to do without it.
    [answer, refusals] = [{ status: 400, code: 'RequestTimeout', once: true }, 0];
    await write(kind);
    await eventually(async () => assert.ok(await checksum(two, target, kind)));
    assert.equal(await checksum(two, target, kind), await checksum(one, source, kind));
    assert.equal(refusals, 1);
  }
});

describe('replication settings', () => {
  let site; let bucket; let target;
  before(async () => {
    site = await startSite();
    [bucket, target] = [await site.versioned(), await site.versioned()];
    site.replicateTo({ [arn(target)]: site, [arn('unreachable')]: 'http://127.0.0.1:1', 'arn:aws:s3:::other-*': site });
  });
  after(() => site.stopSite());

  test('are stored and given back as they were', async () => {
    const full = rule(target, {
      Filter: { And: { Prefix: 'a', Tags: [{ Key: 'x', Value: '1' }, { Key: 'y', Value: '2' }] } }, DeleteMarkerReplication: { Status: 'Disabled' }, ExistingObjectReplication: { Status: 'Disabled' },
      SourceSelectionCriteria: { ReplicaModifications: { Status: 'Enabled' }, SseKmsEncryptedObjects: { Status: 'Enabled' } },
      Destination: { Bucket: arn(target), Account: '111111111111', StorageClass: 'STANDARD_IA', AccessControlTranslation: { Owner: 'Destination' }, EncryptionConfiguration: { ReplicaKmsKeyID: 'k' },
        Metrics: { Status: 'Enabled', EventThreshold: { Minutes: 15 } } },
    });
    for (const rules of [[full, rule(target, { ID: 'second', Priority: 2 })], [{ ID: 'old form', Prefix: 'logs/', Status: 'Enabled', Destination: { Bucket: arn(target) } }]]) {
      await site.replicate(bucket, ...rules);
      assert.deepEqual((await site.run('GetBucketReplication', { Bucket: bucket })).ReplicationConfiguration, { Role: role, Rules: rules });
    }
    // Rules without a name get one.
    const { ID: _id, ...unnamed } = rule(target);
    await site.replicate(bucket, unnamed);
    assert.match((await site.run('GetBucketReplication', { Bucket: bucket })).ReplicationConfiguration.Rules[0].ID, /^rule-1-/u);
  });

  test('are checked', async () => {
    const { Filter: _filter, Priority: _priority, DeleteMarkerReplication: _markers, ...old } = rule(target);
    const wrong = [
      ['InvalidRequest', rule('missing')], ['InvalidRequest', rule('unreachable')], ['InvalidRequest', rule('other-missing')],
      ['InvalidArgument', rule(target, { Destination: { Bucket: target } })], ['MalformedXML', rule(target, { Status: 'On' })],
      ['InvalidRequest', rule(target, { Priority: undefined })], ['InvalidRequest', rule(target, { DeleteMarkerReplication: undefined })],
      ['InvalidRequest', rule(target, { Filter: { Tag: { Key: 'a', Value: 'b' } } })], ['InvalidRequest', { ...old, Prefix: '', Priority: 3 }], ['MalformedXML', old],
      ['InvalidArgument', rule(target), rule(target, { Priority: 2 })], ['InvalidArgument', rule(target), rule(target, { ID: 'other' })],
      ['InvalidRequest', rule(target), { ...old, ID: 'other', Prefix: '' }], ['InvalidArgument', rule(target, { ID: 'x'.repeat(256) })],
      ['NotImplemented', rule(target, { Destination: { Bucket: arn(target), ReplicationTime: { Status: 'Enabled', Time: { Minutes: 15 } } } })],
      ['MalformedXML', rule(target, { Destination: { Bucket: arn(target), StorageClass: 'WARM' } })], ['MalformedXML', rule(target, { Destination: undefined })],
      ['MalformedXML', rule(target, { Destination: { Bucket: arn(target), AccessControlTranslation: { Owner: 'Destination' } } })],
      ['InvalidRequest', rule(target, { SourceSelectionCriteria: { SseKmsEncryptedObjects: { Status: 'Enabled' } } })],
      ['InvalidRequest', rule(target, { Destination: { Bucket: arn(target), EncryptionConfiguration: { ReplicaKmsKeyID: 'k' } } })], ['MalformedXML'],
    ];
    for (const [code, ...rules] of wrong) await assert.rejects(site.replicate(bucket, ...rules), (error) => error.name === code || assert.fail(`${error.name} instead of ${code} for ${JSON.stringify(rules)}`));
    assert.match(site.errors.at(-1).message, /unreachable cannot be used/u);
    const plain = await site.bucket();
    await assert.rejects(site.replicate(plain, rule(target)), fails(400, 'InvalidRequest'));
    await assert.rejects(site.run('PutBucketReplication', { Bucket: bucket, ReplicationConfiguration: { Role: role, Rules: [rule(target)] } }, 'reader'), fails(403));
    // A destination has to keep versions, and so does the source for as long as it has rules.
    const unversioned = `other-${plain}`;
    await site.run('CreateBucket', { Bucket: unversioned });
    await assert.rejects(site.replicate(bucket, rule(unversioned)), /versioning enabled/u);
    await assert.rejects(site.run('PutBucketVersioning', { Bucket: bucket, VersioningConfiguration: { Status: 'Suspended' } }), fails(409, 'InvalidBucketState'));
  });

  test('only name destinations that the account may use', async () => {
    const { owner } = await site.store.getBucket(bucket);
    const { accessKeyId, secretAccessKey } = users.owner;
    const before = site.replicator;
    try {
      for (const [accounts, allowed] of [[['someone'], false], [['someone', owner], true]]) {
        site.replicateTo({ [arn(target)]: site });
        await site.replicator.stop();
        site.replicator = new Replicator({ store: site.store, targets: { [arn(target)]: { endpoint: site.endpoint, accessKeyId, secretAccessKey, accounts } } });
        if (allowed) await site.replicate(bucket, rule(target));
        else await assert.rejects(site.replicate(bucket, rule(target)), fails(400, 'InvalidRequest'));
      }
      // The list also holds for rules from before it.
      const errors = [];
      site.replicator = new Replicator({ store: site.store, intervalMs: 20, onError: (error) => errors.push(error), targets: { [arn(target)]: { endpoint: site.endpoint, accessKeyId, secretAccessKey, accounts: [] } } });
      site.replicator.start();
      await site.put(bucket, 'secret', 'x');
      await eventually(() => assert.match(errors[0]?.cause?.message ?? '', /may not use this destination/u));
      assert.deepEqual(await site.contents(target), []);
      await site.replicator.stop();
    } finally { site.replicator = before; }
  });

  test('need targets that make sense', () => {
    const { store } = site;
    const key = { accessKeyId: 'a', secretAccessKey: 'b' };
    for (const targets of [
      { data: { endpoint: 'http://localhost', ...key } }, { [arn('data')]: { endpoint: 'localhost:9000', ...key } }, { [arn('data')]: { endpoint: 'http://localhost/path', ...key } },
      { [arn('*')]: { endpoint: 'http://localhost', bucket: 'one', ...key } }, { [arn('data')]: { endpoint: 'http://localhost' } },
    ]) assert.throws(() => new Replicator({ store, targets }), TypeError);
    assert.throws(() => new Replicator({ store, targets: {}, concurrency: 0 }), TypeError);
    const replicator = new Replicator({ store, targets: { [arn('a*')]: { endpoint: 'http://localhost', ...key }, [arn('abc')]: { endpoint: 'http://localhost', bucket: 'xyz', ...key } } });
    assert.deepEqual(['abc', 'abd', 'b', 'a/b', '*'].map((name) => replicator.has(arn(name))), [true, true, false, false, false]);
  });
});

test('only a signed request with the permission can bring a replica', async (t) => {
  const site = await startSite();
  t.after(() => site.stopSite());
  const bucket = await site.versioned();
  const newest = await site.put(bucket, 'key', 'now');
  const versionId = (at, ending = 'a'.repeat(18)) => (at * 1000).toString(16).padStart(14, '0') + ending;
  const yesterday = Date.now() - 86_400_000;
  const identity = (at = yesterday, id = versionId(at)) => ({ 'x-s3-platform-replica-version': id, 'x-s3-platform-replica-modified': String(at) });
  const put = (headers, more = {}) => site.raw('PUT', `/${bucket}/key`, { headers, body: 'then', ...more });

  // It takes its place in the past, also when it comes twice.
  for (let round = 0; round < 2; round += 1) {
    const response = await put(identity());
    assert.deepEqual([response.status, response.headers['x-amz-version-id']], [200, versionId(yesterday)]);
  }
  const listed = await site.run('ListObjectVersions', { Bucket: bucket });
  assert.deepEqual(listed.Versions.map(({ VersionId, IsLatest }) => [VersionId, IsLatest]), [[newest.VersionId, true], [versionId(yesterday), false]]);
  assert.equal(listed.Versions[1].LastModified.getTime(), Math.floor(yesterday / 1000) * 1000 + yesterday % 1000);
  assert.equal((await site.get(bucket, 'key')).bytes.toString(), 'now');
  assert.equal((await site.store.verify()).orphans.length, 0);

  // The same goes for a delete marker, which hides only what is older.
  const marker = await site.raw('DELETE', `/${bucket}/key`, { headers: identity(yesterday + 1000) });
  assert.deepEqual([marker.status, marker.headers['x-amz-version-id'], marker.headers['x-amz-delete-marker']], [204, versionId(yesterday + 1000), 'true']);
  assert.equal((await site.get(bucket, 'key')).bytes.toString(), 'now');

  // Two servers can give out the same number. Both then have the same version on top, whichever came first.
  const soon = Date.now() + 60_000;
  for (const [key, order] of [['x', ['b', 'c', 'd']], ['y', ['d', 'c', 'b']], ['z', ['c', 'd', 'b']]]) {
    for (const letter of order) assert.equal((await site.raw('PUT', `/${bucket}/${key}`, { headers: identity(soon, versionId(soon, letter.repeat(18))), body: letter })).status, 200);
    assert.equal((await site.get(bucket, key)).bytes.toString(), 'd');
    for (const letter of order) assert.equal((await site.get(bucket, key, { VersionId: versionId(soon, letter.repeat(18)) })).bytes.toString(), letter);
    const seen = [];
    for (let marker = {}; marker;) {
      const page = await site.run('ListObjectVersions', { Bucket: bucket, Prefix: key, MaxKeys: 1, ...marker });
      seen.push(...page.Versions.map(({ VersionId }) => VersionId.at(-1)));
      marker = page.IsTruncated && { KeyMarker: page.NextKeyMarker, VersionIdMarker: page.NextVersionIdMarker };
    }
    assert.deepEqual([seen[0], [...seen].sort().join('')], ['d', 'bcd']);
  }

  const refused = async (response, status, code) => { const { status: actual, text } = await response; assert.deepEqual([actual, errorCode(text)], [status, code]); };
  await refused(put(identity(Date.now() + 2 * 86_400_000)), 400, 'InvalidArgument');
  await refused(put({ ...identity(), 'x-s3-platform-replica-version': 'short' }), 400, 'InvalidArgument');
  await refused(put({ ...identity(), 'x-s3-platform-replica-modified': '-1' }), 400, 'InvalidArgument');
  await refused(put(identity(), { user: 'reader' }), 403, 'AccessDenied');
  await refused(put(identity(), { user: null }), 400, 'InvalidRequest');
  // Somebody on the way could have added a header that is not signed.
  const { sign } = await import('./support/signer.mjs');
  const host = new URL(site.endpoint).host;
  const { headers } = sign({ method: 'PUT', path: `/${bucket}/key`, headers: { host }, body: 'then', credentials: users.owner });
  await refused(site.raw('PUT', `/${bucket}/key`, { headers: { ...headers, ...identity() }, body: 'then', user: null }), 403, 'AccessDenied');
  const plain = await site.bucket();
  await refused(site.raw('PUT', `/${plain}/key`, { headers: identity(), body: 'x' }), 409, 'InvalidBucketState');

  // It takes both the permission to bring replicas and the one for the same call without them.
  const nobody = { user: 'nobody' };
  const allow = (...actions) => site.run('PutBucketPolicy', { Bucket: bucket, Policy: replicatorPolicy(bucket, undefined, actions) });
  const marker2 = () => site.raw('DELETE', `/${bucket}/key`, { headers: identity(yesterday - 5000), ...nobody });
  const start = () => site.raw('POST', `/${bucket}/key?uploads=`, { headers: identity(yesterday - 3000), ...nobody });
  for (const actions of [['s3:ReplicateObject', 's3:ReplicateDelete'], ['s3:PutObject', 's3:DeleteObject'], ['s3:ReplicateObject', 's3:DeleteObject'], ['s3:PutObject', 's3:ReplicateDelete']]) {
    await allow(...actions);
    for (const request of [() => put(identity(yesterday - 1000), nobody), marker2, start]) await refused(request(), 403, 'AccessDenied');
  }
  await allow('s3:PutObject', 's3:DeleteObject', 's3:PutObjectTagging', 's3:ReplicateObject', 's3:ReplicateDelete');
  assert.equal((await put(identity(yesterday - 1000), nobody)).status, 200);
  assert.equal((await marker2()).status, 204);
  await refused(put({ ...identity(yesterday - 2000), 'x-amz-tagging': 'a=1' }, nobody), 403, 'AccessDenied');
  await site.run('PutBucketOwnershipControls', { Bucket: bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'ObjectWriter' }] } });
  const shared = { ...identity(yesterday - 2000), 'x-amz-acl': 'bucket-owner-read' };
  await refused(put(shared, nobody), 403, 'AccessDenied');
  assert.equal((await put(shared)).status, 200);
  const own = /<UploadId>(.*?)<\/UploadId>/u.exec((await start()).text)[1];
  assert.equal((await site.raw('PUT', `/${bucket}/key?partNumber=1&uploadId=${own}`, { body: 'x', ...nobody })).status, 200);
});

test('replicas do not get around a denial or a lock', async (t) => {
  const site = await startSite();
  t.after(() => site.stopSite());
  const bucket = await site.bucket({ ObjectLockEnabledForBucket: true });
  const until = new Date(Date.now() + 3_600_000);
  const locked = await site.put(bucket, 'key', 'x', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: until, ObjectLockLegalHoldStatus: 'ON' });
  const deny = (...Action) => site.run('PutBucketPolicy', { Bucket: bucket, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [
    { Effect: 'Deny', Principal: { AWS: 'arn:aws:iam::111111111111:user/admin' }, Action, Resource: `${arn(bucket)}/*` }] }) });
  const at = Date.now();
  const identity = { 'x-s3-platform-replica-version': (at * 1000).toString(16).padStart(14, '0') + 'a'.repeat(18), 'x-s3-platform-replica-modified': String(at) };
  const change = (query, body) => site.raw('PUT', `/${bucket}/key?${query}&versionId=${locked.VersionId}`, { user: 'admin', body, headers: { 'x-s3-platform-replica-changed': String(Date.now()) } });
  const changes = {
    retention: () => change('retention=', '<Retention/>'), hold: () => change('legal-hold=', '<LegalHold><Status>OFF</Status></LegalHold>'),
    tags: () => change('tagging=', '<Tagging><TagSet/></Tagging>'), put: () => site.raw('PUT', `/${bucket}/new`, { user: 'admin', body: 'x', headers: identity }),
    marker: () => site.raw('DELETE', `/${bucket}/new`, { user: 'admin', headers: identity }), upload: () => site.raw('POST', `/${bucket}/new?uploads=`, { user: 'admin', headers: identity }),
  };
  // This user may do everything else, and with that s3:ReplicateObject and the like.
  for (const [action, ...names] of [
    ['s3:BypassGovernanceRetention', 'retention'], ['s3:PutObjectRetention', 'retention'], ['s3:PutObjectLegalHold', 'hold'], ['s3:PutObjectVersionTagging', 'tags'], ['s3:PutObject', 'put', 'upload'],
    ['s3:DeleteObject', 'marker'], ['s3:ReplicateObject', 'retention', 'hold', 'put', 'upload'], ['s3:ReplicateTags', 'tags'], ['s3:ReplicateDelete', 'marker'],
  ]) {
    await deny(action);
    for (const name of names) assert.equal((await changes[name]()).status, 403, `${name} without ${action}`);
  }
  const { ObjectLockMode, ObjectLockLegalHoldStatus } = await site.run('HeadObject', { Bucket: bucket, Key: 'key' });
  assert.deepEqual([ObjectLockMode, ObjectLockLegalHoldStatus], ['GOVERNANCE', 'ON']);
  await site.run('DeleteBucketPolicy', { Bucket: bucket });
  for (const [name, send] of Object.entries(changes)) assert.ok((await send()).status < 300, name);
});

test('lifecycle rules leave alone what still has to be replicated', async (t) => {
  const [one, two] = await sites(t);
  const [source, target] = [await one.versioned(), await two.versioned()];
  one.replicateTo({ [arn(target)]: two });
  await one.replicate(source, rule(target));
  await one.put(source, 'done', 'x');
  await settled(one);
  await one.replicator.stop();
  await one.put(source, 'waiting', 'x');
  await one.run('PutBucketLifecycleConfiguration', { Bucket: source, LifecycleConfiguration: { Rules: [{ ID: 'all', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: 1 } }] } });
  const worker = new LifecycleWorker({ store: one.store, dayMs: 1 });
  await tick(20);
  assert.equal((await worker.run()).expired, 1);
  one.replicateTo({ [arn(target)]: two });
  await settled(one);
  assert.equal((await worker.run()).expired, 1);
  await one.put(source, 'end', 'x');
  await settled(one);
  // Each server applies its own rules, so the markers that they create are not replicated.
  assert.deepEqual((await two.contents(target)).map((line) => line.split(' ')[0]), ['done', 'end', 'waiting']);
});

test('nothing is left behind when a bucket or its destination is gone', async (t) => {
  const [one, two] = await sites(t);
  const [source, target, unknown] = [await one.versioned(), await two.versioned(), await one.versioned()];
  one.replicateTo({ [arn(target)]: two, [arn('elsewhere')]: two });
  await one.replicate(source, rule(target, { ExistingObjectReplication: { Status: 'Enabled' } }));
  await one.replicator.stop();
  const { VersionId } = await one.put(source, 'a', 'x');
  await one.run('PutObjectTagging', { Bucket: source, Key: 'a', Tagging: { TagSet: [{ Key: 'a', Value: 'b' }] } });
  await one.run('DeleteObject', { Bucket: source, Key: 'a', VersionId });
  await one.run('DeleteBucket', { Bucket: source });
  await one.store.updateBucket(unknown, { configuration: { replication: { role: '', rules: [{ id: 'x', enabled: true, filter: {}, filterStyle: 'filter', destination: { bucket: arn('forgotten') }, deleteMarkers: true }] } } });
  await one.put(unknown, 'a', 'x');
  one.replicateTo({ [arn(target)]: two });
  await eventually(() => assert.equal(one.replicator.progress().find((item) => item.target === arn(target))?.waiting ?? 0, 0));
  assert.deepEqual(await two.contents(target), []);
  assert.match(one.errors[0].message, /wait for arn:aws:s3:::forgotten, which is not among the replication targets/u);
  assert.equal(one.errors.length, 1);
});
