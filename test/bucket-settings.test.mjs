import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { gunzipSync } from 'node:zlib';
import { InventoryWorker, LocalKeyProvider, Metrics } from '../dist/index.js';
import { errorCode, fails, startServer, users } from './support/server.mjs';

const keyProvider = new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64'), reports: randomBytes(32).toString('base64') });
const day = 86_400_000;
let s3;
before(async () => { s3 = await startServer({ keyProvider }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const arn = (bucket) => 'arn:aws:s3:::' + bucket;
const inventoryOf = (target, more = {}, destination = {}) => ({
  Destination: { S3BucketDestination: { Bucket: arn(target), Format: 'CSV', Prefix: 'reports', ...destination } },
  IsEnabled: true, IncludedObjectVersions: 'Current', Schedule: { Frequency: 'Daily' }, ...more,
});
const putInventory = (Bucket, Id, configuration, user) => s3.run('PutBucketInventoryConfiguration', { Bucket, Id, InventoryConfiguration: { Id, ...configuration } }, user);
const accept = (target, source, Condition = {}) => s3.run('PutBucketPolicy', { Bucket: target, Policy: JSON.stringify({ Statement: [{
  Effect: 'Allow', Principal: { Service: 's3.amazonaws.com' }, Action: 's3:PutObject', Resource: arn(target) + '/*',
  Condition: { ArnLike: { 'aws:SourceArn': arn(source) }, StringEquals: { 'aws:SourceAccount': users.owner.account, 's3:x-amz-acl': 'bucket-owner-full-control', ...Condition } },
}] }) });
const worker = (more = {}) => new InventoryWorker({ store: s3.store, region: 'us-east-1', accounts: s3.accounts, keyProvider, onError: (error) => { throw error; }, ...more });
const read = async (Bucket, manifest) => {
  const text = (await s3.get(Bucket, manifest)).bytes.toString();
  assert.equal((await s3.get(Bucket, manifest.replace('.json', '.checksum'))).bytes.toString(), createHash('md5').update(text).digest('hex'));
  const description = JSON.parse(text);
  const files = await Promise.all(description.files.map(async ({ key, size, MD5checksum }) => {
    const { bytes } = await s3.get(Bucket, key);
    assert.deepEqual([bytes.length, createHash('md5').update(bytes).digest('hex')], [size, MD5checksum]);
    return bytes;
  }));
  return { description, files };
};
const rowsOf = (bytes) => gunzipSync(bytes).toString().trimEnd().split('\n').filter(Boolean).map((line) => line.slice(1, -1).split('","'));

test('keeps inventory configurations by their ID', async () => {
  const [Bucket, target] = [await s3.bucket(), await s3.bucket()];
  const full = {
    ...inventoryOf(target, { IncludedObjectVersions: 'All', Schedule: { Frequency: 'Weekly' }, Filter: { Prefix: 'data/' }, OptionalFields: ['Size', 'ETag'] },
      { AccountId: users.owner.account, Encryption: { SSEKMS: { KeyId: 'reports' } } }),
  };
  await putInventory(Bucket, 'full', full);
  assert.deepEqual((await s3.run('GetBucketInventoryConfiguration', { Bucket, Id: 'full' })).InventoryConfiguration, { Id: 'full', ...full });
  await putInventory(Bucket, 'plain', inventoryOf(target, { IsEnabled: false }, { Encryption: { SSES3: {} } }));
  const { InventoryConfigurationList: list, IsTruncated } = await s3.run('ListBucketInventoryConfigurations', { Bucket });
  assert.deepEqual([list.map(({ Id }) => Id), IsTruncated, list[1].IsEnabled, list[1].Destination.S3BucketDestination.Encryption], [['full', 'plain'], false, false, { SSES3: {} }]);
  await s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'full' });
  await assert.rejects(s3.run('GetBucketInventoryConfiguration', { Bucket, Id: 'full' }), fails(404, 'NoSuchConfiguration'));
  await assert.rejects(s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'full' }), fails(404, 'NoSuchConfiguration'));
  await assert.rejects(s3.run('ListBucketInventoryConfigurations', { Bucket }, 'nobody'), fails(403, 'AccessDenied'));
  await assert.rejects(putInventory(Bucket, 'x', inventoryOf(target), 'nobody'), fails(403, 'AccessDenied'));
});

test('refuses inventories that it could not write', async () => {
  const [Bucket, target] = [await s3.bucket(), await s3.bucket()];
  const refuse = (status, code, configuration, Id = 'x') => assert.rejects(putInventory(Bucket, Id, configuration), fails(status, code));
  await refuse(400, 'InvalidS3DestinationBucket', inventoryOf('there-is-no-such-bucket'));
  await refuse(400, 'InvalidS3DestinationBucket', inventoryOf(target, {}, { Bucket: target }));
  await refuse(400, 'InvalidS3DestinationBucket', inventoryOf(target, {}, { AccountId: '999999999999' }));
  await refuse(400, 'InvalidArgument', inventoryOf(target, {}, { Prefix: 'x'.repeat(513) }));
  await refuse(501, 'NotImplemented', inventoryOf(target, {}, { Format: 'ORC' }));
  await refuse(501, 'NotImplemented', inventoryOf(target, { OptionalFields: ['ObjectLockEventHoldStatus'] }));
  await refuse(400, 'MalformedXML', inventoryOf(target, { OptionalFields: ['Colour'] }));
  await refuse(400, 'MalformedXML', inventoryOf(target, { Schedule: { Frequency: 'Hourly' } }));
  await refuse(400, 'MalformedXML', inventoryOf(target, { Schedule: undefined }));
  await refuse(400, 'MalformedXML', inventoryOf(target, { IsEnabled: undefined }));
  await refuse(400, 'InvalidArgument', inventoryOf(target), 'not an id');
  await assert.rejects(s3.run('PutBucketInventoryConfiguration', { Bucket, Id: 'a', InventoryConfiguration: { Id: 'b', ...inventoryOf(target) } }), fails(400, 'InvalidArgument'));
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}?inventory`, { body: '<InventoryConfiguration/>' })).text), 'InvalidArgument');
  const both = `<InventoryConfiguration><Id>x</Id><IsEnabled>true</IsEnabled><IncludedObjectVersions>All</IncludedObjectVersions><Schedule><Frequency>Daily</Frequency></Schedule><Destination><S3BucketDestination><Bucket>${arn(target)}</Bucket><Format>CSV</Format><Encryption/></S3BucketDestination></Destination></InventoryConfiguration>`;
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}?inventory&id=x`, { body: both })).text), 'MalformedXML');
});

test('pages through many configurations, and has a limit for them', async () => {
  const Bucket = await s3.bucket();
  const ids = Array.from({ length: 1000 }, (_, index) => `id-${String(index).padStart(4, '0')}`);
  await s3.store.updateBucket(Bucket, { configuration: Object.fromEntries(ids.map((id) => ['metrics/' + id, {}])) });
  const found = [];
  let ContinuationToken;
  do {
    const page = await s3.run('ListBucketMetricsConfigurations', { Bucket, ContinuationToken });
    assert.equal(page.MetricsConfigurationList.length, 100);
    found.push(...page.MetricsConfigurationList.map(({ Id }) => Id));
    ContinuationToken = page.NextContinuationToken;
    assert.equal(page.IsTruncated, ContinuationToken !== undefined);
  } while (ContinuationToken);
  assert.deepEqual(found, ids);
  await assert.rejects(s3.run('ListBucketMetricsConfigurations', { Bucket, ContinuationToken: '!' }), fails(400, 'InvalidArgument'));
  await assert.rejects(s3.run('PutBucketMetricsConfiguration', { Bucket, Id: 'more', MetricsConfiguration: { Id: 'more' } }), fails(400, 'TooManyConfigurations'));
  await s3.run('PutBucketMetricsConfiguration', { Bucket, Id: ids[0], MetricsConfiguration: { Id: ids[0], Filter: { Prefix: 'a' } } });
});

test('writes an inventory with every version and field', async () => {
  const [Bucket, target] = [await s3.bucket({ ObjectLockEnabledForBucket: true }), await s3.bucket()];
  await accept(target, Bucket);
  await s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules: [{ ID: 'all', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: 10 } }] } });
  const plain = await s3.put(Bucket, 'dir/a "b", c+ü', 'four', { StorageClass: 'INTELLIGENT_TIERING', ChecksumAlgorithm: 'SHA256' });
  const until = new Date(Date.now() + 5 * day);
  await s3.put(Bucket, 'locked', 'x', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: until, ObjectLockLegalHoldStatus: 'ON', ServerSideEncryption: 'aws:kms', BucketKeyEnabled: true });
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'parts', ServerSideEncryption: 'AES256' });
  const { ETag } = await s3.run('UploadPart', { Bucket, Key: 'parts', UploadId, PartNumber: 1, Body: 'part' });
  await s3.run('CompleteMultipartUpload', { Bucket, Key: 'parts', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag }] } });
  const marker = await s3.run('DeleteObject', { Bucket, Key: 'dir/a "b", c+ü' });
  const fields = ['Size', 'LastModifiedDate', 'ETag', 'StorageClass', 'IsMultipartUploaded', 'ReplicationStatus', 'EncryptionStatus', 'ObjectLockRetainUntilDate', 'ObjectLockMode',
    'ObjectLockLegalHoldStatus', 'IntelligentTieringAccessTier', 'BucketKeyStatus', 'ChecksumAlgorithm', 'ObjectAccessControlList', 'ObjectOwner', 'LifecycleExpirationDate'];
  await putInventory(Bucket, 'everything', inventoryOf(target, { IncludedObjectVersions: 'All', OptionalFields: [...fields].reverse() }));
  const now = Date.now();
  const [report] = (await worker().run(now)).filter(({ bucket }) => bucket === Bucket);
  assert.match(report.manifest, new RegExp(`^reports/${Bucket}/everything/\\d{4}-\\d\\d-\\d\\dT\\d\\d-\\d\\dZ/manifest\\.json$`, 'u'));
  assert.deepEqual([report.rows, report.files], [4, 1]);
  const { description, files: [file] } = await read(target, report.manifest);
  assert.deepEqual([description.sourceBucket, description.destinationBucket, description.version, description.creationTimestamp, description.fileFormat], [Bucket, arn(target), '2016-11-30', String(now), 'CSV']);
  assert.equal(description.fileSchema, ['Bucket', 'Key', 'VersionId', 'IsLatest', 'IsDeleteMarker', ...fields].join(', '));
  const rows = rowsOf(file).map((row) => Object.fromEntries(description.fileSchema.split(', ').map((name, index) => [name, row[index]])));
  const [deleted, old, locked, parts] = rows;
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  assert.deepEqual({ ...deleted, LastModifiedDate: '' }, {
    ...Object.fromEntries(fields.map((name) => [name, ''])), Bucket, Key: 'dir/a%20%22b%22%2C%20c%2B%C3%BC', VersionId: marker.VersionId, IsLatest: 'true', IsDeleteMarker: 'true', ObjectOwner: owner,
  });
  assert.match(old.LastModifiedDate, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u);
  assert.deepEqual([old.VersionId, old.IsLatest, old.Size, old.ETag, old.StorageClass, old.IntelligentTieringAccessTier, old.IsMultipartUploaded, old.EncryptionStatus, old.ChecksumAlgorithm, old.LifecycleExpirationDate, old.BucketKeyStatus],
    [plain.VersionId, 'false', '4', plain.ETag.replaceAll('"', ''), 'INTELLIGENT_TIERING', 'FREQUENT', 'false', 'NOT-SSE', 'SHA256', '', '']);
  assert.deepEqual([locked.ObjectLockMode, locked.ObjectLockLegalHoldStatus, locked.ObjectLockRetainUntilDate, locked.EncryptionStatus, locked.BucketKeyStatus, old.ObjectLockLegalHoldStatus],
    ['GOVERNANCE', 'On', until.toISOString(), 'SSE-KMS', 'ENABLED', 'Off']);
  assert.deepEqual([parts.IsMultipartUploaded, parts.EncryptionStatus, parts.LifecycleExpirationDate.slice(10)], ['true', 'SSE-S3', 'T00:00:00.000Z']);
  assert.deepEqual(JSON.parse(Buffer.from(old.ObjectAccessControlList, 'base64')), { version: '2022-11-10', status: 'AVAILABLE', grants: [{ canonicalId: owner, type: 'CanonicalUser', permission: 'FULL_CONTROL' }] });
  const { Contents } = await s3.run('ListObjectsV2', { Bucket: target, Prefix: `reports/${Bucket}/everything/hive/` });
  assert.match(Contents[0].Key, /\/hive\/dt=\d{4}-\d\d-\d\d-\d\d-\d\d\/symlink\.txt$/u);
  assert.equal((await s3.get(target, Contents[0].Key)).bytes.toString(), `s3://${target}/${description.files[0].key}\n`);
});

test('writes inventories when they are due', async () => {
  const [Bucket, target] = [await s3.bucket(), await s3.bucket()];
  const inventory = worker();
  const written = async (at) => (await inventory.run(at)).filter(({ bucket }) => bucket === Bucket).map(({ id }) => id);
  const wednesday = Date.UTC(2030, 0, 2, 12);
  await accept(target, Bucket);
  await putInventory(Bucket, 'daily', inventoryOf(target));
  await putInventory(Bucket, 'weekly', inventoryOf(target, { Schedule: { Frequency: 'Weekly' } }));
  await putInventory(Bucket, 'off', inventoryOf(target, { IsEnabled: false }));
  assert.deepEqual(await written(wednesday), ['daily', 'weekly']);
  assert.deepEqual(await written(wednesday + day / 2 - 1), []);
  assert.deepEqual(await written(wednesday + day / 2), ['daily']);
  // Another worker knows what the first one did.
  assert.deepEqual((await worker().run(wednesday + day / 2 + 1)).filter(({ bucket }) => bucket === Bucket), []);
  assert.deepEqual(await written(Date.UTC(2030, 0, 5, 23, 59)), ['daily']);
  assert.deepEqual(await written(Date.UTC(2030, 0, 6)), ['daily', 'weekly']);
  // A change does not wait for the next day, and neither does a new configuration with an old name.
  await putInventory(Bucket, 'daily', inventoryOf(target, { OptionalFields: ['Size'] }));
  assert.deepEqual(await written(Date.UTC(2030, 0, 6, 1)), ['daily']);
  await s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'weekly' });
  assert.deepEqual(await written(Date.UTC(2030, 0, 6, 2)), []);
  await putInventory(Bucket, 'weekly', inventoryOf(target, { Schedule: { Frequency: 'Weekly' } }));
  assert.deepEqual(await written(Date.UTC(2030, 0, 6, 3)), ['weekly']);
  // While another process has the job, this one leaves it alone.
  const claim = s3.store.claim('inventory');
  assert.deepEqual(await written(Date.UTC(2030, 0, 9)), []);
  claim.release();
  await s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'daily' });
  await s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'weekly' });
});

test('writes inventories only where the owner of the destination allows it', async () => {
  const [Bucket, target] = [await s3.bucket(), await s3.bucket()];
  const errors = [];
  const inventory = worker({ onError: (error) => errors.push(error) });
  const written = async (at) => (await inventory.run(at)).filter(({ bucket }) => bucket === Bucket).length;
  await putInventory(Bucket, 'x', inventoryOf(target, {}, { Encryption: { SSEKMS: { KeyId: 'reports' } } }));
  // The same refusal is only told once, also when time goes on.
  const now = Date.now();
  assert.deepEqual([await written(now), await written(now + 60_000), await written(now + day), errors.length], [0, 0, 0, 1]);
  assert.match(String(errors[0].cause), /AccessDenied|does not allow s3\.amazonaws\.com/u);
  await accept(target, 'another-bucket');
  assert.equal(await written(), 0);
  await accept(target, Bucket, { 's3:x-amz-server-side-encryption': 'AES256' });
  assert.equal(await written(), 0);
  assert.deepEqual((await s3.run('ListObjectsV2', { Bucket: target })).KeyCount, 0);
  await accept(target, Bucket, { 's3:x-amz-server-side-encryption': 'aws:kms', 's3:x-amz-server-side-encryption-aws-kms-key-id': 'reports' });
  await s3.run('PutBucketVersioning', { Bucket: target, VersioningConfiguration: { Status: 'Enabled' } });
  await s3.run('PutObjectLockConfiguration', { Bucket: target, ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 3 } } } });
  assert.equal(await written(), 1);
  const { Contents } = await s3.run('ListObjectsV2', { Bucket: target });
  assert.equal(Contents.length, 4);
  for (const { Key } of Contents) {
    const { ServerSideEncryption, SSEKMSKeyId, ObjectLockMode } = await s3.run('HeadObject', { Bucket: target, Key });
    assert.deepEqual([ServerSideEncryption, SSEKMSKeyId, ObjectLockMode], ['aws:kms', 'reports', 'GOVERNANCE']);
  }
  // Nothing stays behind of a report that cannot be finished, however often it is tried.
  const half = await s3.bucket();
  const policy = (Resource) => s3.run('PutBucketPolicy', { Bucket: half, Policy: JSON.stringify({ Statement: [
    { Effect: 'Allow', Principal: { Service: 's3.amazonaws.com' }, Action: 's3:PutObject', Resource: arn(half) + '/*' }, { Effect: 'Deny', Principal: '*', Action: 's3:PutObject', Resource }] }) });
  await putInventory(Bucket, 'x', inventoryOf(half));
  for (const part of ['data', 'hive', '*manifest.json', '*manifest.checksum']) {
    await policy(`${arn(half)}/*/${part}*`);
    assert.equal(await written(), 0, part);
  }
  await policy(arn(half) + '/none');
  const failing = { __proto__: s3.store, putObject: (input, body) => input.key.endsWith('manifest.json') ? Promise.reject(new Error('disk full')) : s3.store.putObject(input, body) };
  errors.length = 0;
  assert.deepEqual((await worker({ store: failing, onError: (error) => errors.push(error) }).run()).filter(({ bucket }) => bucket === Bucket), []);
  assert.match(String(errors[0].cause), /disk full/u);
  assert.equal((await s3.run('ListObjectVersions', { Bucket: half })).Versions, undefined);
  // A destination that is gone.
  const lost = await s3.bucket();
  await putInventory(Bucket, 'x', inventoryOf(lost));
  await s3.run('DeleteBucket', { Bucket: lost });
  errors.length = 0;
  assert.equal(await written(), 0);
  assert.match(String(errors[0].cause), /does not exist/u);
  await s3.run('DeleteBucketInventoryConfiguration', { Bucket, Id: 'x' });
});

test('splits large inventories into files, as CSV and as Parquet', async () => {
  const [Bucket, target] = [await s3.bucket(), await s3.bucket()];
  await accept(target, Bucket);
  const keys = Array.from({ length: 2300 }, (_, index) => `data/${String(index).padStart(5, '0')}`);
  for (let start = 0; start < keys.length; start += 100) await Promise.all(keys.slice(start, start + 100).map((key) => s3.put(Bucket, key, key)));
  await s3.put(Bucket, 'other', 'x');
  await putInventory(Bucket, 'csv', inventoryOf(target, { Filter: { Prefix: 'data/' }, OptionalFields: ['Size'] }, { Prefix: undefined }));
  await putInventory(Bucket, 'none', inventoryOf(target, { Filter: { Prefix: 'nothing/' } }));
  await putInventory(Bucket, 'parquet', inventoryOf(target, { Filter: { Prefix: 'data/' }, IncludedObjectVersions: 'All', OptionalFields: ['Size', 'LastModifiedDate'] }, { Format: 'Parquet' }));
  const reports = (await worker({ rowsPerFile: 1000 }).run()).filter(({ bucket }) => bucket === Bucket);
  assert.deepEqual(reports.map(({ id, files, rows }) => [id, files, rows]), [['csv', 3, 2300], ['none', 1, 0], ['parquet', 3, 2300]]);
  assert.ok(reports[0].manifest.startsWith(Bucket + '/csv/'));
  const csv = await read(target, reports[0].manifest);
  assert.deepEqual(csv.files.flatMap(rowsOf), keys.map((key) => [Bucket, key, '10']));
  assert.deepEqual((await read(target, reports[1].manifest)).files.flatMap(rowsOf), []);
  const parquet = await read(target, reports[2].manifest);
  assert.equal(parquet.description.fileSchema, 'message s3.inventory { required binary bucket (UTF8); required binary key (UTF8); optional binary version_id (UTF8); optional boolean is_latest; optional boolean is_delete_marker; optional int64 size; optional int64 last_modified_date (TIMESTAMP_MILLIS); }');
  for (const bytes of parquet.files) {
    assert.deepEqual([bytes.subarray(0, 4).toString(), bytes.subarray(-4).toString()], ['PAR1', 'PAR1']);
    assert.ok(bytes.readUInt32LE(bytes.length - 8) < bytes.length);
  }
});

test('counts the requests that a metrics configuration selects', async () => {
  const Bucket = await s3.bucket();
  const put = (Id, Filter) => s3.run('PutBucketMetricsConfiguration', { Bucket, Id, MetricsConfiguration: { Id, ...(Filter ? { Filter } : {}) } });
  const filters = { all: undefined, prefix: { Prefix: 'a/' }, tag: { Tag: { Key: 'unit', Value: 'x' } }, both: { And: { Prefix: 'a/', Tags: [{ Key: 'unit', Value: 'x' }] } } };
  for (const [id, filter] of Object.entries(filters)) {
    await put(id, filter);
    assert.deepEqual((await s3.run('GetBucketMetricsConfiguration', { Bucket, Id: id })).MetricsConfiguration, { Id: id, ...(filter ? { Filter: filter } : {}) });
  }
  await assert.rejects(put('point', { AccessPointArn: 'arn:aws:s3:us-east-1:111111111111:accesspoint/a' }), fails(501, 'NotImplemented'));
  await assert.rejects(put('one', { And: { Prefix: 'a' } }), fails(400, 'MalformedXML'));
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}?metrics&id=e`, { body: '<MetricsConfiguration><Id>e</Id><Filter/></MetricsConfiguration>' })).text), 'MalformedXML');
  const start = s3.records.length;
  await s3.put(Bucket, 'a/tagged', 'four', { Tagging: 'unit=x' });
  await s3.put(Bucket, 'a/plain', 'four');
  await s3.get(Bucket, 'a/tagged');
  await s3.run('HeadObject', { Bucket, Key: 'a/tagged' });
  await assert.rejects(s3.get(Bucket, 'b/missing'), fails(404));
  await s3.run('ListObjectsV2', { Bucket });
  await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'a/plain' }] } });
  await s3.run('GetBucketVersioning', { Bucket });
  const records = s3.records.slice(start);
  assert.deepEqual(records.map(({ metricsFilters = [] }) => metricsFilters.join()), ['all,both,prefix,tag', 'all,prefix', 'all,both,prefix,tag', 'all,both,prefix,tag', 'all', 'all', 'all', '']);
  const halves = [new Metrics(), new Metrics()];
  records.forEach((record, index) => halves[index % 2].record(record));
  halves[0].record({ ...records[0], status: 503 });
  const text = await Metrics.merge(halves.map((metrics) => structuredClone(metrics.snapshot()))).render();
  const value = (name, filter, more = '') => Number(new RegExp(`^${name}\\{bucket="${Bucket}",filter="${filter}"${more}\\} (\\S+)$`, 'mu').exec(text)?.[1]);
  assert.deepEqual(['Put', 'Get', 'Head', 'List', 'Delete'].map((type) => value('s3_filter_requests_total', 'all', `,type="${type}"`)), [3, 2, 1, 1, 1]);
  assert.deepEqual([value('s3_filter_errors_total', 'all', ',class="4xx"'), value('s3_filter_errors_total', 'all', ',class="5xx"')], [1, 1]);
  assert.deepEqual([value('s3_filter_sent_bytes_total', 'tag'), value('s3_filter_duration_seconds_count', 'tag')], [4, 4]);
  assert.ok(value('s3_filter_duration_seconds_sum', 'tag') >= value('s3_filter_first_byte_seconds_sum', 'tag'));
  // There is an end to what users can make the server remember.
  const metrics = new Metrics();
  for (let index = 0; index < 10_050; index += 1) metrics.record({ ...records[0], metricsFilters: ['f' + index] });
  assert.equal(metrics.snapshot().filters.length, 10_000);
  await s3.run('DeleteBucketMetricsConfiguration', { Bucket, Id: 'all' });
  assert.equal((await s3.run('ListBucketMetricsConfigurations', { Bucket })).MetricsConfigurationList.length, 3);
});

const control = (method, bucket, { body = '', query = '', account = users.owner.account, user = 'owner' } = {}) =>
  s3.raw(method, `/v20180820/tags/${encodeURIComponent(arn(bucket))}${query}`, { body, user, headers: { 'x-amz-account-id': account } });
const tagDocument = (tags) => `<TagResourceRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/"><Tags>${Object.entries(tags).map(([key, value]) => `<Tag><Key>${key}</Key><Value>${value}</Value></Tag>`).join('')}</Tags></TagResourceRequest>`;

test('decides by the tags of a bucket once that is turned on', async () => {
  const Bucket = await s3.bucket();
  const abac = (Status) => s3.run('PutBucketAbac', { Bucket, AbacStatus: { Status } });
  await s3.put(Bucket, 'a', 'x');
  await s3.run('PutBucketTagging', { Bucket, Tagging: { TagSet: [{ Key: 'Unit', Value: 'blue' }] } });
  const allow = (key) => s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::222222222222:root' }, Action: ['s3:GetObject', 's3:ListBucket'],
    Resource: [arn(Bucket), arn(Bucket) + '/*'], Condition: { StringEquals: { [key]: 'blue' } } }] }) });
  const readable = async () => [(await s3.raw('GET', `/${Bucket}/a`, { user: 'other' })).status, (await s3.raw('GET', `/${Bucket}`, { user: 'other' })).status];
  assert.equal((await s3.run('GetBucketAbac', { Bucket })).AbacStatus.Status, 'Disabled');
  for (const key of ['aws:ResourceTag/Unit', 's3:BucketTag/Unit']) {
    await allow(key);
    await abac('Disabled');
    assert.deepEqual(await readable(), [403, 403], key);
    await abac('Enabled');
    assert.equal((await s3.run('GetBucketAbac', { Bucket })).AbacStatus.Status, 'Enabled');
    assert.deepEqual(await readable(), [200, 200], key);
  }
  await assert.rejects(s3.run('PutBucketTagging', { Bucket, Tagging: { TagSet: [] } }), fails(400, 'BadRequest'));
  await assert.rejects(s3.run('DeleteBucketTagging', { Bucket }), fails(400, 'BadRequest'));
  await assert.rejects(s3.run('PutBucketAbac', { Bucket, AbacStatus: { Status: 'Maybe' } }), fails(400, 'MalformedXML'));
  await assert.rejects(s3.run('PutBucketAbac', { Bucket, AbacStatus: { Status: 'Disabled' } }, 'nobody'), fails(403, 'AccessDenied'));
  assert.equal((await control('POST', Bucket, { body: tagDocument({ Unit: 'red' }) })).status, 204);
  assert.deepEqual(await readable(), [403, 403]);
  assert.deepEqual((await s3.run('GetBucketTagging', { Bucket })).TagSet, [{ Key: 'Unit', Value: 'red' }]);
});

test('changes the tags of a bucket one by one', async () => {
  const Bucket = await s3.bucket();
  await Promise.all(Array.from({ length: 8 }, async (_, index) => assert.equal((await control('POST', Bucket, { body: tagDocument({ ['k' + index]: index, same: index }) })).status, 204)));
  const list = async (more) => { const { status, text } = await control('GET', Bucket, more); return [status, [...text.matchAll(/<Key>(.*?)<\/Key>/gu)].map(([, key]) => key).join()]; };
  assert.deepEqual(await list(), [200, 'k0,k1,k2,k3,k4,k5,k6,k7,same']);
  assert.equal((await control('DELETE', Bucket, { query: '?tagKeys=k1&tagKeys=k2&tagKeys=none' })).status, 204);
  assert.deepEqual(await list(), [200, 'k0,k3,k4,k5,k6,k7,same']);
  const refused = async (status, code, method, bucket, more) => {
    const answer = await control(method, bucket, more);
    assert.deepEqual([answer.status, errorCode(answer.text), answer.text.includes('<ErrorResponse')], [status, code, true]);
  };
  await refused(403, 'AccessDenied', 'GET', Bucket, { user: 'nobody' });
  await refused(403, 'AccessDenied', 'GET', Bucket, { user: null });
  await refused(403, 'AccessDenied', 'POST', Bucket, { user: 'other', account: users.other.account, body: tagDocument({ a: 'b' }) });
  await refused(403, 'AccessDenied', 'GET', Bucket, { account: users.other.account });
  await refused(404, 'NoSuchBucket', 'GET', 'there-is-no-such-bucket');
  await refused(400, 'InvalidRequest', 'GET', 'bucket/key');
  await refused(405, 'MethodNotAllowed', 'PUT', Bucket);
  await refused(400, 'InvalidTag', 'POST', Bucket, { body: tagDocument({ 'aws:x': 'b' }) });
  await refused(400, 'InvalidTag', 'POST', Bucket, { body: tagDocument(Object.fromEntries(Array.from({ length: 45 }, (_, index) => ['n' + index, 'x']))) });
  await refused(400, 'MalformedXML', 'POST', Bucket, { body: '<TagResourceRequest/>' });
  assert.equal((await control('DELETE', Bucket, { query: '?' + ['k0', 'k3', 'k4', 'k5', 'k6', 'k7', 'same'].map((key) => 'tagKeys=' + key).join('&') })).status, 204);
  await assert.rejects(s3.run('GetBucketTagging', { Bucket }), fails(404, 'NoSuchTagSet'));
  await assert.rejects(s3.store.updateBucket(Bucket, { ifRevision: 1 }), { code: 'ConditionalRequestConflict' });
});

test('a bucket can be without acceleration, but not with it', async () => {
  const Bucket = await s3.bucket();
  const put = (Status) => s3.run('PutBucketAccelerateConfiguration', { Bucket, AccelerateConfiguration: { Status } });
  assert.equal((await s3.run('GetBucketAccelerateConfiguration', { Bucket })).Status, undefined);
  await put('Suspended');
  assert.equal((await s3.run('GetBucketAccelerateConfiguration', { Bucket })).Status, 'Suspended');
  await assert.rejects(put('Enabled'), fails(501, 'NotImplemented'));
  await assert.rejects(put('Fast'), fails(400, 'MalformedXML'));
});
