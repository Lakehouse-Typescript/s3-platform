// What one client does must not get in the way of the others.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import { zstdCompressSync } from 'node:zlib';
import { runInThread, limitQueryThreads } from '../dist/select/query-threads.js';
import { startServer, tick } from './support/server.mjs';

let s3, Bucket;
before(async () => { s3 = await startServer(); Bucket = await s3.bucket(); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const fails = (run, code, message = /./u) => assert.rejects(run, (error) => {
  assert.equal(error.name, code, error.message);
  assert.match(error.message, message);
  return true;
});

test('CORS rules and preflight requests have a limit', async () => {
  await s3.put(Bucket, 'a', 'x');
  const configure = (count) => {
    const body = `<CORSConfiguration><CORSRule><AllowedMethod>GET</AllowedMethod><AllowedOrigin>*</AllowedOrigin>${Array.from({ length: count }, (_, index) => `<AllowedHeader>*q${index}</AllowedHeader>`).join('')}<AllowedHeader>x*</AllowedHeader></CORSRule></CORSConfiguration>`;
    return s3.raw('PUT', `/${Bucket}?cors`, { body, headers: { 'content-md5': createHash('md5').update(body).digest('base64') } });
  };
  assert.equal((await configure(1700)).status, 200);
  assert.match((await configure(2000)).text, /MaxMessageLengthExceeded/u);
  const ask = (names) => s3.raw('OPTIONS', `/${Bucket}/a`, { user: null, headers: { origin: 'https://x.test', 'access-control-request-method': 'GET', 'access-control-request-headers': names.join(',') } });
  assert.equal((await ask(Array.from({ length: 100 }, (_, index) => `x${index}`))).status, 200);
  assert.equal((await ask(Array.from({ length: 101 }, (_, index) => `x${index}`))).status, 400);
  // The same name counts once.
  assert.equal((await ask(Array(5000).fill('X-One'))).headers['access-control-allow-headers'], 'x-one');
  assert.equal((await ask(['y'])).status, 403);
});

test('a copy source means the same however it is written', async () => {
  const [source, target] = [await s3.bucket(), await s3.bucket()];
  for (const key of ['secret/x', 'open/x']) await s3.put(source, key, 'text');
  for (const pattern of [`${source}/secret/*`, `/${source}/secret/*`]) {
    await s3.run('PutBucketPolicy', { Bucket: target, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [{
      Effect: 'Deny', Principal: { AWS: 'arn:aws:iam::111111111111:user/admin' }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${target}/*`, Condition: { StringLike: { 's3:x-amz-copy-source': pattern } },
    }] }) });
    for (const name of [`${source}/secret/x`, `/${source}/secret/x`, `${source}/%73ecret/x`, `%2F${source}%2Fsecret%2Fx`]) await fails(() => s3.run('CopyObject', { Bucket: target, Key: 'copy', CopySource: name }, 'admin'), 'AccessDenied');
    await s3.run('CopyObject', { Bucket: target, Key: 'copy', CopySource: `/${source}/open/x` }, 'admin');
  }
});

test('nobody can set an access control list without the permission', async () => {
  const bucket = await s3.bucket();
  await s3.run('PutPublicAccessBlock', { Bucket: bucket, PublicAccessBlockConfiguration: {} });
  await s3.run('PutBucketOwnershipControls', { Bucket: bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'ObjectWriter' }] } });
  const statement = (Effect, Action) => ({ Effect, Principal: '*', Action, Resource: `arn:aws:s3:::${bucket}/*` });
  const allow = (...Statement) => s3.run('PutBucketPolicy', { Bucket: bucket, Policy: JSON.stringify({ Version: '2012-10-17', Statement }) });
  const put = (acl) => s3.raw('PUT', `/${bucket}/drop`, { user: null, body: 'x', headers: acl ? { 'x-amz-acl': acl } : {} }).then(({ status }) => status);
  await allow(statement('Allow', 's3:PutObject'));
  assert.deepEqual([await put(), await put('public-read')], [200, 403]);
  await allow(statement('Allow', ['s3:PutObject', 's3:PutObjectAcl']));
  assert.equal(await put('bucket-owner-full-control'), 200);
  // Whoever may write because of a list may also write one, but not against a policy.
  await s3.run('DeleteBucketPolicy', { Bucket: bucket });
  await s3.run('PutBucketAcl', { Bucket: bucket, ACL: 'public-read-write' });
  assert.equal(await put('public-read'), 200);
  await allow(statement('Deny', 's3:PutObjectAcl'));
  assert.deepEqual([await put(), await put('public-read')], [200, 403]);
});

const replica = (bucket, key, versionId, body = 'x') => s3.raw('PUT', `/${bucket}/${key}`, { body, user: 'owner', headers: { 'x-s3-platform-replica-version': versionId, 'x-s3-platform-replica-modified': String(Date.now()) } });
const idAt = (time, ending) => (time * 1000).toString(16).padStart(14, '0') + ending.toString(16).padStart(18, '0');

test('a replica from a clock that is ahead moves only its own history', async () => {
  const [mine, theirs] = [await s3.bucket(), await s3.bucket()];
  for (const bucket of [mine, theirs]) await s3.run('PutBucketVersioning', { Bucket: bucket, VersioningConfiguration: { Status: 'Enabled' } });
  const ahead = Date.now() + 10 * 60_000;
  assert.equal((await replica(mine, 'k', idAt(Date.now() + 20 * 60_000, 1))).status, 400);
  assert.equal((await replica(mine, 'k', idAt(ahead, 1))).status, 200);
  const { VersionId } = await s3.put(mine, 'k', 'later');
  assert.ok(VersionId > idAt(ahead, 1));
  assert.ok((await s3.put(theirs, 'k', 'now')).VersionId < idAt(Date.now() + 1000, 0));
});

test('many replicas with the same time cannot hide a version', async () => {
  const bucket = await s3.bucket();
  await s3.run('PutBucketVersioning', { Bucket: bucket, VersioningConfiguration: { Status: 'Enabled' } });
  const time = Date.now();
  assert.equal((await replica(bucket, 'k', idAt(time, 5000), 'precious')).status, 200);
  const results = [];
  for (let start = 0; start < 1010; start += 101) results.push(...await Promise.all(Array.from({ length: 101 }, (_, index) => replica(bucket, 'k', idAt(time, start + index + 1)))));
  assert.equal(results.filter(({ status }) => status === 200).length, 999);
  assert.ok(results.every(({ status, text }) => status === 200 || /InvalidArgument/u.test(text)));
  assert.equal((await replica(bucket, 'k', idAt(time, 6000))).status, 400);
  assert.equal((await s3.get(bucket, 'k', { VersionId: idAt(time, 5000) })).bytes.toString(), 'precious');
});

// Parquet files that are small, but not for whoever reads them

function varint(value) {
  const bytes = [];
  for (; value > 127; value = Math.floor(value / 128)) bytes.push(value % 128 + 128);
  return Buffer.from([...bytes, value]);
}
const [number, long, text, list, struct] = [
  (value) => [5, varint(value * 2)], (value) => [6, varint(value * 2)], (value) => [8, Buffer.concat([varint(value.length), Buffer.from(value)])],
  (type, items) => [9, Buffer.concat([Buffer.from([0xf0 | type]), varint(items.length), ...items])], (fields) => [12, fields],
];
/** A structure of the Thrift compact protocol, from pairs of field numbers and values. */
function fields(...entries) {
  let last = 0;
  return Buffer.concat([...entries.map(([id, [type, bytes]]) => { const head = Buffer.from([(id - last) * 16 + type]); last = id; return Buffer.concat([head, bytes]); }), Buffer.from([0])]);
}
function parquet(data, columns, { rows = 1, physical = 6 } = {}) {
  const schema = [fields([4, text('root')], [5, number(columns.length)]), ...columns.map((_, index) => fields([1, number(physical)], [3, number(0)], [4, text(`c${index}`)]))];
  const chunks = columns.map(({ start = 4, length, codec = 0, values = 1 }) => fields([2, long(4)], [3, struct(fields(
    [1, number(physical)], [2, list(5, [])], [3, list(8, [])], [4, number(codec)], [5, long(values)], [6, long(0)], [7, long(length)], [9, long(start)],
  ))]));
  const footer = fields([1, number(1)], [2, list(12, schema)], [3, long(rows)], [4, list(12, [fields([1, list(12, chunks)], [2, long(0)], [3, long(rows)])])]);
  const size = Buffer.alloc(4);
  size.writeUInt32LE(footer.length);
  return Buffer.concat([Buffer.from('PAR1'), data, footer, size, Buffer.from('PAR1')]);
}
const page = (body, { size = body.length, values = 1, encoding = 0 } = {}) => Buffer.concat([
  fields([1, number(0)], [2, number(size)], [3, number(body.length)], [5, struct(fields([1, number(values)], [2, number(encoding)], [3, number(3)], [4, number(3)]))]), body,
]);
/** One number, and then another one again and again, stored as the differences between them. */
function deltas(first, second, count) {
  const zigzag = (value) => varint(value < 0 ? value * -2 - 1 : value * 2);
  const least = Math.min(0, second - first);
  const block = Buffer.alloc(128 * 4);
  for (let index = 0; index < 128; index += 1) block.writeUInt32LE((index ? 0 : second - first) - least, index * 4);
  return Buffer.concat([varint(128), varint(4), varint(count), zigzag(first), zigzag(least), Buffer.alloc(4, 32), block, Buffer.alloc(5 * ((count - 1) / 128 - 1))]);
}
async function query(data, Expression = 'SELECT * FROM S3Object', input = { Parquet: {} }) {
  await s3.put(Bucket, 'query', data);
  const { Payload } = await s3.run('SelectObjectContent', { Bucket, Key: 'query', Expression, ExpressionType: 'SQL', InputSerialization: input, OutputSerialization: { JSON: {} } });
  let result = '';
  for await (const { Records } of Payload) if (Records) result += Buffer.from(Records.Payload).toString();
  return result;
}

test('a small file cannot take a lot of memory', async () => {
  const value = Buffer.concat([Buffer.from([2, 0, 0, 0]), Buffer.from('hi')]);
  const good = page(value);
  assert.equal(await query(parquet(good, [{ length: good.length }])), '{"c0":"hi"}\n');
  const before = process.memoryUsage().rss;
  // Many columns that lie at the same place.
  const large = Buffer.alloc(8 * 1024 ** 2);
  await fails(() => query(parquet(large, Array(500).fill({ length: large.length }))), 'OverMaxRecordSize');
  // Pages that grow when they are unpacked.
  const unpacked = Buffer.alloc(200 * 1024 ** 2);
  unpacked.writeUInt32LE(unpacked.length - 4);
  const bomb = page(zstdCompressSync(unpacked), { size: unpacked.length });
  await fails(() => query(parquet(bomb, Array(10).fill({ length: bomb.length, codec: 6 }))), 'OverMaxRecordSize');
  // Metadata that is nothing but empty structures.
  const footer = Buffer.concat([Buffer.from([0x19, 0xfc]), varint(20_000_000), Buffer.alloc(20_000_001)]);
  const size = Buffer.alloc(4);
  size.writeUInt32LE(footer.length);
  await fails(() => query(Buffer.concat([Buffer.from('PAR1'), footer, size, Buffer.from('PAR1')])), 'ParquetParsingError', /too many values/u);
  // Texts that begin like the one before: a long one, and then nothing but copies.
  const [length, count] = [1_000_000, 128 * 40 + 1];
  const texts = page(Buffer.concat([deltas(0, length, count), deltas(length, 0, count), Buffer.alloc(length, 'x')]), { values: count, encoding: 7 });
  const copies = parquet(texts, [{ length: texts.length, values: count }], { rows: count });
  await fails(() => query(copies), 'OverMaxRecordSize');
  // A text that is added to itself many times.
  await fails(() => query('x'.repeat(500_000) + '\n', `SELECT CHAR_LENGTH(${Array(125).fill('_1').join('||')}) FROM S3Object`, { CSV: {} }), 'OverMaxRecordSize');
  assert.ok(process.memoryUsage().rss - before < 1600 * 1024 ** 2);
});

test('accounts take turns with their queries', async () => {
  limitQueryThreads(1, 100);
  const request = {
    expression: 'SELECT * FROM S3Object', compression: 'none', progress: false, input: { format: 'csv', header: 'none', csv: { field: ',', record: '\n', quote: '"', escape: '"', comment: '#', quotedRecords: false } },
    output: { format: 'csv', always: false, field: ',', record: '\n', quote: '"', escape: '"' },
  };
  const finished = [];
  /** A query over a file that comes slowly. */
  const start = (account, delay, name = account) => runInThread({
    account, request, signal: new AbortController().signal, progress: { scanned: 0, processed: 0, returned: 0 }, output: async () => {},
    source: { size: 100, async *read() { for (let piece = 0; piece < 10; piece += 1) { await tick(delay); yield Buffer.from('a,b,c,d,e\n'); } } },
  }).then(() => { finished.push(name); }, (error) => { finished.push(`${name} ${error.code}`); });
  await Promise.all([start('one', 5, 'first'), start('one', 5, 'second'), start('one', 5, 'third'), start('two', 5)]);
  assert.deepEqual(finished.splice(0), ['first', 'two', 'second', 'third']);
  // A query that takes very long makes room for somebody else, but not for more of the same account.
  await Promise.all([start('one', 60, 'long'), start('one', 5)]);
  assert.deepEqual(finished.splice(0), ['long', 'one']);
  await Promise.all([start('one', 1000, 'long'), start('two', 5)]);
  assert.deepEqual(finished.splice(0), ['long Busy', 'two']);
  const crowd = Array.from({ length: 110 }, () => start('one', 0));
  await tick(0);
  assert.equal(finished.filter((name) => name === 'one Busy').length, 9);
  await Promise.all([...crowd, start('two', 0)]);
  assert.ok(finished.includes('two'));
});
