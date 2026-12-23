import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { createAccount, LocalKeyProvider } from '../dist/index.js';
import { errorCode, fails, startServer, users } from './support/server.mjs';

const keyProvider = new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64'), 'my-key': randomBytes(32).toString('base64') });
const target = 'arn:aws:sqs:us-east-1:111111111111:queue';
let s3;
before(async () => { s3 = await startServer({ keyProvider, eventTargets: new Set([target]) }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const malformed = fails(400, 'MalformedXML');
const invalid = fails(400, 'InvalidArgument');
const body = (result) => { const { $metadata: _metadata, ...rest } = result; return rest; };

test('new buckets are private and follow the naming rules', async () => {
  const Bucket = await s3.bucket();
  const owner = s3.accounts.byId(users.owner.account).canonicalId;
  assert.deepEqual((await s3.run('GetBucketOwnershipControls', { Bucket })).OwnershipControls.Rules, [{ ObjectOwnership: 'BucketOwnerEnforced' }]);
  assert.deepEqual(Object.values((await s3.run('GetPublicAccessBlock', { Bucket })).PublicAccessBlockConfiguration), [true, true, true, true]);
  assert.equal((await s3.run('HeadBucket', { Bucket })).BucketRegion, 'us-east-1');
  assert.equal((await s3.run('GetBucketLocation', { Bucket })).LocationConstraint, undefined);
  const listed = (await s3.run('ListBuckets')).Buckets.find(({ Name }) => Name === Bucket);
  assert.deepEqual([listed.BucketRegion, listed.CreationDate instanceof Date], ['us-east-1', true]);
  assert.equal((await s3.run('ListBuckets')).Owner.ID, owner);
  // Creating your own bucket again succeeds in us-east-1. Somebody else's name is taken.
  await s3.run('CreateBucket', { Bucket });
  await assert.rejects(s3.run('CreateBucket', { Bucket }, 'other'), fails(409, 'BucketAlreadyExists'));
  for (const name of ['ab', 'Upper-case', 'under_score', '-start', 'end-', 'a..b', '192.168.0.1', 'x'.repeat(64), 'xn--a', 'a-s3alias']) {
    assert.equal(errorCode((await s3.raw('PUT', '/' + name)).text), 'InvalidBucketName', name);
  }
  for (const [input, status, code] of [
    [{ CreateBucketConfiguration: { LocationConstraint: 'eu-west-3' } }, 400, 'IllegalLocationConstraintException'], [{ ACL: 'public-read' }, 400, 'InvalidBucketAclWithObjectOwnership'],
    [{ ObjectOwnership: 'Nobody' }, 400, 'InvalidArgument'], [{ ACL: 'public-read', ObjectOwnership: 'ObjectWriter' }, 400, 'InvalidBucketAclWithBlockPublicAccessError'],
  ]) await assert.rejects(s3.bucket(input), fails(status, code), JSON.stringify(input));
  assert.equal(errorCode((await s3.raw('PUT', '/lock-header-test', { headers: { 'x-amz-bucket-object-lock-enabled': 'maybe' } })).text), 'InvalidArgument');
  assert.equal(errorCode((await s3.raw('PUT', '/directory-test', { body: '<CreateBucketConfiguration><Bucket><Type>Directory</Type></Bucket></CreateBucketConfiguration>' })).text), 'NotImplemented');
  const tagged = await s3.bucket({ CreateBucketConfiguration: { Tags: [{ Key: 'team', Value: 'data' }] } });
  assert.deepEqual((await s3.run('GetBucketTagging', { Bucket: tagged })).TagSet, [{ Key: 'team', Value: 'data' }]);
});

test('lists buckets page by page and by prefix', async (t) => {
  const own = await startServer({ region: 'eu-west-1' }, {});
  t.after(() => own.stop());
  const region = { region: 'eu-west-1' };
  for (const name of ['b-one', 'b-three', 'b-two', 'c-four']) {
    assert.equal((await own.raw('PUT', '/' + name, { ...region, body: '<CreateBucketConfiguration><LocationConstraint>eu-west-1</LocationConstraint></CreateBucketConfiguration>' })).status, 200);
  }
  const names = (text) => [...text.matchAll(/<Name>([^<]*)/gu)].map(([, name]) => name);
  const first = (await own.raw('GET', '/?max-buckets=2&prefix=b-', region)).text;
  assert.deepEqual(names(first), ['b-one', 'b-three']);
  const token = /<ContinuationToken>([^<]*)/u.exec(first)[1];
  const second = (await own.raw('GET', `/?continuation-token=${token}&max-buckets=2&prefix=b-`, region)).text;
  assert.deepEqual(names(second), ['b-two']);
  assert.ok(!second.includes('ContinuationToken'));
  assert.deepEqual(names((await own.raw('GET', '/?bucket-region=us-east-1', region)).text), []);
  assert.equal(errorCode((await own.raw('GET', '/?max-buckets=0', region)).text), 'InvalidArgument');
  assert.match((await own.raw('GET', '/b-one?location', region)).text, />eu-west-1<\/LocationConstraint>/u);
  assert.equal(errorCode((await own.raw('PUT', '/b-one', region)).text), 'BucketAlreadyOwnedByYou');
});

test('a bucket has to be empty before it can be deleted', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a');
  await assert.rejects(s3.run('DeleteBucket', { Bucket }), fails(409, 'BucketNotEmpty'));
  await s3.run('DeleteObject', { Bucket, Key: 'a' });
  await s3.run('CreateMultipartUpload', { Bucket, Key: 'open' });
  await s3.run('DeleteBucket', { Bucket });
  await assert.rejects(s3.run('HeadBucket', { Bucket }), fails(404));
  await assert.rejects(s3.run('DeleteBucket', { Bucket }), fails(404, 'NoSuchBucket'));
});

test('stores tags, CORS rules, encryption and payment settings', async () => {
  const Bucket = await s3.bucket();
  const TagSet = [{ Key: 'a', Value: '1' }, { Key: 'b', Value: '' }];
  await assert.rejects(s3.run('GetBucketTagging', { Bucket }), fails(404, 'NoSuchTagSet'));
  await s3.run('PutBucketTagging', { Bucket, Tagging: { TagSet } });
  assert.deepEqual((await s3.run('GetBucketTagging', { Bucket })).TagSet, TagSet);
  await s3.run('DeleteBucketTagging', { Bucket });
  await assert.rejects(s3.run('GetBucketTagging', { Bucket }), fails(404, 'NoSuchTagSet'));
  await assert.rejects(s3.run('PutBucketTagging', { Bucket, Tagging: { TagSet: [TagSet[0], TagSet[0]] } }), fails(400, 'InvalidTag'));
  await assert.rejects(s3.run('PutBucketTagging', { Bucket, Tagging: { TagSet: [{ Key: 'aws:x', Value: '' }] } }), fails(400, 'InvalidTag'));

  const CORSRules = [{ ID: 'first', AllowedOrigins: ['https://*.example.test'], AllowedMethods: ['GET', 'PUT'], AllowedHeaders: ['x-amz-*'], ExposeHeaders: ['ETag'], MaxAgeSeconds: 60 }];
  await assert.rejects(s3.run('GetBucketCors', { Bucket }), fails(404, 'NoSuchCORSConfiguration'));
  await s3.run('PutBucketCors', { Bucket, CORSConfiguration: { CORSRules } });
  assert.deepEqual((await s3.run('GetBucketCors', { Bucket })).CORSRules, CORSRules);
  await s3.run('DeleteBucketCors', { Bucket });
  const cors = (rule) => s3.run('PutBucketCors', { Bucket, CORSConfiguration: { CORSRules: rule === undefined ? [] : [{ AllowedOrigins: ['*'], AllowedMethods: ['GET'], ...rule }] } });
  await assert.rejects(cors(), malformed);
  await assert.rejects(cors({ AllowedMethods: ['PATCH'] }), fails(400, 'InvalidRequest'));
  await assert.rejects(cors({ AllowedOrigins: ['*.*'] }), fails(400, 'InvalidRequest'));
  await assert.rejects(cors({ AllowedMethods: [] }), malformed);

  assert.equal((await s3.run('GetBucketRequestPayment', { Bucket })).Payer, 'BucketOwner');
  await s3.run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer: 'Requester' } });
  assert.equal((await s3.run('GetBucketRequestPayment', { Bucket })).Payer, 'Requester');
  await assert.rejects(s3.run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer: 'Nobody' } }), malformed);

  const encryption = (rule) => s3.run('PutBucketEncryption', { Bucket, ServerSideEncryptionConfiguration: { Rules: [rule] } });
  await assert.rejects(s3.run('GetBucketEncryption', { Bucket }), fails(404, 'ServerSideEncryptionConfigurationNotFoundError'));
  await encryption({ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'aws:kms', KMSMasterKeyID: 'my-key' }, BucketKeyEnabled: true });
  const [rule] = (await s3.run('GetBucketEncryption', { Bucket })).ServerSideEncryptionConfiguration.Rules;
  assert.deepEqual([rule.ApplyServerSideEncryptionByDefault, rule.BucketKeyEnabled], [{ SSEAlgorithm: 'aws:kms', KMSMasterKeyID: 'my-key' }, true]);
  await assert.rejects(encryption({ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'ROT13' } }), malformed);
  await assert.rejects(encryption({ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256', KMSMasterKeyID: 'my-key' } }), invalid);
  await s3.run('DeleteBucketEncryption', { Bucket });
});

test('stores websites, notifications and log settings', async () => {
  const Bucket = await s3.bucket();
  const WebsiteConfiguration = {
    IndexDocument: { Suffix: 'index.html' }, ErrorDocument: { Key: 'error.html' }, RoutingRules: [
      { Condition: { KeyPrefixEquals: 'old/', HttpErrorCodeReturnedEquals: '404' }, Redirect: { ReplaceKeyPrefixWith: 'new/', HttpRedirectCode: '302', Protocol: 'https', HostName: 'example.test' } },
      { Redirect: { ReplaceKeyWith: 'gone.html' } }],
  };
  const website = (value) => s3.run('PutBucketWebsite', { Bucket, WebsiteConfiguration: value });
  await assert.rejects(s3.run('GetBucketWebsite', { Bucket }), fails(404, 'NoSuchWebsiteConfiguration'));
  await website(WebsiteConfiguration);
  assert.deepEqual(body(await s3.run('GetBucketWebsite', { Bucket })), WebsiteConfiguration);
  await website({ RedirectAllRequestsTo: { HostName: 'example.test', Protocol: 'https' } });
  assert.deepEqual(body(await s3.run('GetBucketWebsite', { Bucket })), { RedirectAllRequestsTo: { HostName: 'example.test', Protocol: 'https' } });
  for (const [value, check] of [
    [{}, invalid], [{ IndexDocument: { Suffix: 'a/b' } }, invalid], [{ IndexDocument: { Suffix: 'i' }, RedirectAllRequestsTo: { HostName: 'x' } }, malformed],
    [{ RedirectAllRequestsTo: { HostName: 'x', Protocol: 'ftp' } }, fails(400, 'InvalidRequest')], [{ IndexDocument: { Suffix: 'i' }, RoutingRules: [{}] }, malformed],
    [{ IndexDocument: { Suffix: 'i' }, RoutingRules: [{ Redirect: { ReplaceKeyWith: 'a', ReplaceKeyPrefixWith: 'b' } }] }, fails(400, 'InvalidRequest')],
    [{ IndexDocument: { Suffix: 'i' }, RoutingRules: [{ Redirect: { HttpRedirectCode: '200' } }] }, fails(400, 'InvalidRequest')],
  ]) await assert.rejects(website(value), check, JSON.stringify(value));

  const notify = (rule) => s3.run('PutBucketNotificationConfiguration', { Bucket, NotificationConfiguration: rule ? { QueueConfigurations: [].concat(rule) } : {} });
  const rule = { Id: 'images', QueueArn: target, Events: ['s3:ObjectCreated:*'], Filter: { Key: { FilterRules: [{ Name: 'prefix', Value: 'in/' }, { Name: 'suffix', Value: '.jpg' }] } } };
  assert.deepEqual(body(await s3.run('GetBucketNotificationConfiguration', { Bucket })), {});
  await notify(rule);
  assert.deepEqual((await s3.run('GetBucketNotificationConfiguration', { Bucket })).QueueConfigurations, [rule]);
  for (const wrong of [
    { ...rule, QueueArn: 'arn:aws:sqs:us-east-1:1:unknown' }, { ...rule, Events: ['s3:Nothing:*'] }, [rule, rule],
    { ...rule, Filter: { Key: { FilterRules: [{ Name: 'middle', Value: 'x' }] } } }, { ...rule, Filter: { Key: { FilterRules: [{ Name: 'prefix', Value: 'x' }, { Name: 'Prefix', Value: 'y' }] } } },
  ]) await assert.rejects(notify(wrong), invalid, JSON.stringify(wrong));
  await assert.rejects(notify({ ...rule, Events: [] }), malformed);
  // Two rules must not apply to the same change.
  const filtered = (Id, Events, prefix, suffix) => ({ Id, QueueArn: target, Events, Filter: { Key: { FilterRules: [{ Name: 'prefix', Value: prefix }, { Name: 'suffix', Value: suffix }] } } });
  for (const [one, two] of [
    [filtered('1', ['s3:ObjectCreated:*'], 'a', '.jpg'), filtered('2', ['s3:ObjectCreated:Put'], 'ab', 'x.jpg')], [filtered('1', ['s3:ObjectCreated:Put'], 'a', ''), filtered('2', ['s3:ObjectCreated:*'], '', '')],
  ]) await assert.rejects(notify([one, two]), (error) => /ambiguously defined/u.test(error.message));
  await notify([filtered('1', ['s3:ObjectCreated:*'], 'a', '.jpg'), filtered('2', ['s3:ObjectCreated:*'], 'a', '.png'), filtered('3', ['s3:ObjectCreated:*'], 'b', '.jpg'), filtered('4', ['s3:ObjectRemoved:*'], 'a', '.jpg')]);
  const many = (count) => notify(Array.from({ length: count }, (_, index) => filtered(String(index), ['s3:ObjectCreated:*'], `${index}/`, '')));
  await many(100);
  await assert.rejects(many(101), /at most 100/u);
  await assert.rejects(s3.run('PutBucketNotificationConfiguration', { Bucket, NotificationConfiguration: { EventBridgeConfiguration: {} } }), fails(501, 'NotImplemented'));
  await notify();
  assert.deepEqual(body(await s3.run('GetBucketNotificationConfiguration', { Bucket })), {});

  const logs = await s3.bucket();
  const logging = (LoggingEnabled) => s3.run('PutBucketLogging', { Bucket, BucketLoggingStatus: LoggingEnabled ? { LoggingEnabled } : {} });
  const refused = fails(400, 'InvalidTargetBucketForLogging');
  await assert.rejects(logging({ TargetBucket: 'missing-target', TargetPrefix: '' }), refused);
  await assert.rejects(logging({ TargetBucket: logs, TargetPrefix: 'l/' }), refused);
  await assert.rejects(logging({ TargetBucket: await s3.bucket({}, 'other'), TargetPrefix: '' }), refused);
  await s3.run('PutBucketPolicy', { Bucket: logs, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [{
    Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${logs}/l/*`,
    Condition: { ArnLike: { 'aws:SourceArn': 'arn:aws:s3:::' + Bucket }, StringEquals: { 'aws:SourceAccount': users.owner.account } },
  }] }) });
  const settings = { TargetBucket: logs, TargetPrefix: 'l/', TargetObjectKeyFormat: { PartitionedPrefix: { PartitionDateSource: 'EventTime' } } };
  await logging(settings);
  assert.deepEqual((await s3.run('GetBucketLogging', { Bucket })).LoggingEnabled, settings);
  await assert.rejects(logging({ ...settings, TargetPrefix: 'other/' }), refused);
  await assert.rejects(logging({ ...settings, TargetGrants: [{ Permission: 'READ', Grantee: { Type: 'CanonicalUser', ID: 'x' } }] }), fails(400, 'AccessControlListNotSupported'));
  await assert.rejects(logging({ ...settings, TargetObjectKeyFormat: { PartitionedPrefix: { PartitionDateSource: 'Never' } } }), malformed);
  await logging({ TargetBucket: logs, TargetPrefix: 'l/', TargetObjectKeyFormat: { SimplePrefix: {} } });
  assert.ok((await s3.run('GetBucketLogging', { Bucket })).LoggingEnabled.TargetObjectKeyFormat.SimplePrefix !== undefined);
  await logging();
  assert.equal((await s3.run('GetBucketLogging', { Bucket })).LoggingEnabled, undefined);
});

test('stores lifecycle rules the way they were written', async () => {
  const Bucket = await s3.bucket();
  const put = (...Rules) => s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules } });
  const Rules = [
    { ID: 'all', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: 30 }, AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } },
    { ID: 'and', Status: 'Disabled', Filter: { And: { Prefix: 'a/', Tags: [{ Key: 't', Value: 'v' }], ObjectSizeGreaterThan: 10, ObjectSizeLessThan: 1000 } }, Transitions: [{ Days: 1, StorageClass: 'STANDARD_IA' }, { Date: new Date('2030-01-01T00:00:00Z'), StorageClass: 'GLACIER' }] },
    { ID: 'old', Status: 'Enabled', Filter: { Tag: { Key: 't', Value: 'v' } }, NoncurrentVersionExpiration: { NoncurrentDays: 3, NewerNoncurrentVersions: 2 }, NoncurrentVersionTransitions: [{ NoncurrentDays: 1, StorageClass: 'GLACIER_IR' }] },
    { ID: 'markers', Status: 'Enabled', Filter: { Prefix: 'm' }, Expiration: { ExpiredObjectDeleteMarker: true } },
    { ID: 'plain', Status: 'Enabled', Prefix: 'p', Expiration: { Date: new Date('2030-01-01T00:00:00Z') } },
  ];
  await assert.rejects(s3.run('GetBucketLifecycleConfiguration', { Bucket }), fails(404, 'NoSuchLifecycleConfiguration'));
  await put(...Rules);
  assert.deepEqual((await s3.run('GetBucketLifecycleConfiguration', { Bucket })).Rules, Rules);
  await s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules }, TransitionDefaultMinimumObjectSize: 'all_storage_classes_128K' });
  assert.equal((await s3.run('GetBucketLifecycleConfiguration', { Bucket })).TransitionDefaultMinimumObjectSize, 'all_storage_classes_128K');
  await assert.rejects(s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules }, TransitionDefaultMinimumObjectSize: 'tiny' }), fails(400));
  const base = { ID: 'x', Status: 'Enabled', Filter: { Prefix: '' } };
  for (const [rule, check] of [
    [{ ...base }, invalid], [{ ...base, Expiration: { Days: 0 } }, invalid], [{ ...base, Expiration: { Days: 1, Date: new Date(0) } }, malformed], [{ ...base, Expiration: { Date: new Date(1) } }, invalid],
    [{ ...base, Status: 'On', Expiration: { Days: 1 } }, malformed], [{ ID: 'x', Status: 'Enabled', Expiration: { Days: 1 } }, malformed], [{ ...base, Prefix: 'a', Expiration: { Days: 1 } }, malformed],
    [{ ...base, ID: 'x'.repeat(256), Expiration: { Days: 1 } }, invalid], [{ ...base, Transitions: [{ Days: 1, StorageClass: 'STANDARD' }] }, malformed], [{ ...base, NoncurrentVersionExpiration: { NoncurrentDays: 1, NewerNoncurrentVersions: 101 } }, invalid],
    [{ ...base, Filter: { Tag: { Key: 'a', Value: 'b' } }, AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 } }, invalid], [{ ...base, Filter: { ObjectSizeGreaterThan: 1 }, Expiration: { ExpiredObjectDeleteMarker: true } }, invalid],
    [{ ...base, Filter: { And: { ObjectSizeGreaterThan: 5, ObjectSizeLessThan: 5 } }, Expiration: { Days: 1 } }, invalid], [{ ...base, Expiration: { Days: 1, ExpiredObjectDeleteMarker: true } }, malformed],
  ]) await assert.rejects(put(rule), check, JSON.stringify(rule));
  await assert.rejects(put({ ...base, Expiration: { Days: 1 } }, { ...base, Expiration: { Days: 1 } }), invalid);
  await assert.rejects(put(), malformed);
  await s3.run('DeleteBucketLifecycle', { Bucket });
});

test('versioning and Object Lock depend on each other', async () => {
  const Bucket = await s3.bucket();
  const versioning = (Status, more) => s3.run('PutBucketVersioning', { Bucket, VersioningConfiguration: { Status, ...more } });
  assert.equal((await s3.run('GetBucketVersioning', { Bucket })).Status, undefined);
  const lock = (ObjectLockConfiguration) => s3.run('PutObjectLockConfiguration', { Bucket, ObjectLockConfiguration });
  await assert.rejects(s3.run('GetObjectLockConfiguration', { Bucket }), fails(404, 'ObjectLockConfigurationNotFoundError'));
  await assert.rejects(lock({ ObjectLockEnabled: 'Enabled' }), fails(409, 'InvalidBucketState'));
  await versioning('Enabled');
  await versioning('Suspended');
  assert.equal((await s3.run('GetBucketVersioning', { Bucket })).Status, 'Suspended');
  await versioning('Enabled');
  await assert.rejects(versioning('Off'), fails(400, 'IllegalVersioningConfigurationException'));
  await assert.rejects(versioning('Enabled', { MFADelete: 'Enabled' }), fails(501, 'NotImplemented'));
  await lock({ ObjectLockEnabled: 'Enabled' });
  await assert.rejects(versioning('Suspended'), fails(409, 'InvalidBucketState'));
  const Rule = { DefaultRetention: { Mode: 'GOVERNANCE', Days: 3 } };
  await lock({ ObjectLockEnabled: 'Enabled', Rule });
  assert.deepEqual((await s3.run('GetObjectLockConfiguration', { Bucket })).ObjectLockConfiguration, { ObjectLockEnabled: 'Enabled', Rule });
  const period = fails(400, 'InvalidRetentionPeriod');
  for (const [DefaultRetention, check] of [
    [{ Mode: 'GOVERNANCE' }, malformed], [{ Mode: 'GOVERNANCE', Days: 1, Years: 1 }, malformed], [{ Mode: 'NONE', Days: 1 }, malformed],
    [{ Mode: 'GOVERNANCE', Days: 0 }, period], [{ Mode: 'GOVERNANCE', Years: 101 }, period],
  ]) await assert.rejects(lock({ ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention } }), check, JSON.stringify(DefaultRetention));
  await assert.rejects(lock({}), malformed);
});

test('settings the server lacks read as unset and refuse changes', async () => {
  const Bucket = await s3.bucket();
  assert.equal((await s3.run('GetBucketAccelerateConfiguration', { Bucket })).Status, undefined);
  await assert.rejects(s3.run('GetBucketReplication', { Bucket }), fails(404, 'ReplicationConfigurationNotFoundError'));
  for (const name of ['Analytics', 'IntelligentTiering', 'Inventory', 'Metrics']) {
    assert.equal((await s3.run(`ListBucket${name}Configurations`, { Bucket })).IsTruncated, false, name);
    await assert.rejects(s3.run(`GetBucket${name}Configuration`, { Bucket, Id: 'x' }), fails(404, 'NoSuchConfiguration'), name);
  }
  for (const query of ['analytics', 'intelligent-tiering']) {
    assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}?${query}`)).text), 'NotImplemented', query);
  }
  assert.equal(errorCode((await s3.raw('PATCH', `/${Bucket}`)).text), 'MethodNotAllowed');
  assert.equal(errorCode((await s3.raw('POST', '/')).text), 'MethodNotAllowed');
});

test('settings are refused to callers without permission, and to servers without keys', async (t) => {
  const Bucket = await s3.bucket();
  const denied = fails(403, 'AccessDenied');
  for (const name of ['GetBucketCors', 'GetBucketTagging', 'GetBucketVersioning', 'GetBucketPolicy', 'GetBucketLogging', 'DeleteBucketWebsite', 'DeleteBucketLifecycle', 'DeleteBucketEncryption', 'GetBucketAccelerateConfiguration']) {
    await assert.rejects(s3.run(name, { Bucket }, 'reader'), denied, name);
  }
  const plain = await startServer({ defaultAccount: createAccount({ id: 'home' }) });
  t.after(() => plain.stop());
  const bucket = await plain.bucket();
  await assert.rejects(plain.run('PutBucketEncryption', { Bucket: bucket, ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] } }), fails(400, 'InvalidRequest'));
  await assert.rejects(plain.put(bucket, 'a', '', { ServerSideEncryption: 'AES256' }), fails(400, 'InvalidRequest'));
});

test('policies have a size limit', async () => {
  const Bucket = await s3.bucket();
  const Policy = JSON.stringify({ Statement: [{ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: Array(1000).fill(`arn:aws:s3:::${Bucket}/*`) }] });
  await assert.rejects(s3.run('PutBucketPolicy', { Bucket, Policy }), fails(400, 'PolicyTooLarge'));
});
