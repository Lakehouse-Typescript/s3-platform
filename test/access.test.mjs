import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { after, before, test } from 'node:test';
import { parsePolicy, rootPrincipal } from '../dist/index.js';
import { accounts, errorCode, fails, startServer, users } from './support/server.mjs';
import { encode, presign } from './support/signer.mjs';

let s3;
before(async () => { s3 = await startServer({ bucketDefaults: 'legacy' }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const denied = fails(403, 'AccessDenied');
const policy = (Bucket, ...Statement) => s3.run('PutBucketPolicy', {
  Bucket, Policy: JSON.stringify({ Version: '2012-10-17', Statement: Statement.map((item) => ({ Effect: 'Allow', Resource: `arn:aws:s3:::${Bucket}/*`, ...item })) }),
});
const arn = (user) => `arn:aws:iam::${users[user].account}:user/${users[user].user}`;
const canonicalId = (user) => s3.accounts.byId(users[user].account).canonicalId;

test('users of an account can do what their own policies allow', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'key');
  assert.equal((await s3.get(Bucket, 'key', {}, 'reader')).bytes.toString(), 'data');
  await s3.run('ListObjectsV2', { Bucket }, 'reader');
  await assert.rejects(s3.put(Bucket, 'key', 'x', {}, 'reader'), (error) => denied(error) && error.message.includes(`User: ${arn('reader')} is not authorized to perform: s3:PutObject`));
  for (const user of ['nobody', 'guest', 'other', 'weak']) await assert.rejects(s3.get(Bucket, 'key', {}, user), denied, user);
  await s3.put(Bucket, 'key', 'x', {}, 'admin');
  assert.equal((await s3.raw('GET', `/${Bucket}/key`, { user: null })).status, 403);
  await assert.rejects(s3.run('ListBuckets', {}, 'nobody'), denied);
  assert.ok((await s3.run('ListBuckets')).Buckets.some(({ Name }) => Name === Bucket));
  assert.ok(!(await s3.run('ListBuckets', {}, 'other')).Buckets.some(({ Name }) => Name === Bucket));
  assert.equal((await s3.raw('GET', '/', { user: null })).status, 403);
});

test('session policies limit a key, whoever it belongs to', async (t) => {
  const allow = (Action, Effect = 'Allow') => parsePolicy({ Version: '2012-10-17', Statement: [{ Effect, Action, Resource: '*' }] }, { kind: 'identity' });
  const session = { accessKeyId: 'SESSIONKEY', secretAccessKey: 'session-secret-key-1234567890' };
  let principal;
  const local = await startServer({ resolveCredential: (id) => id === session.accessKeyId ? { ...session, principal } : id === users.owner.accessKeyId ? { ...users.owner, principal: rootPrincipal(local.accounts.byId(users.owner.account)) } : undefined });
  t.after(() => local.stop());
  const Bucket = await local.bucket();
  await local.put(Bucket, 'key');
  const run = (name, input) => local.run(name, { Bucket, ...input }, session);
  const Policy = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: users.owner.account }, Action: 's3:*', Resource: [`arn:aws:s3:::${Bucket}`, `arn:aws:s3:::${Bucket}/*`] }] });
  const { UploadId } = await local.run('CreateMultipartUpload', { Bucket, Key: 'open' });
  const root = rootPrincipal(local.accounts.byId(users.owner.account));
  const user = { ...root, type: 'user', arn: `${root.arn.slice(0, -4)}user/someone`, policies: [allow('s3:*')] };
  for (const everyone of [root, user]) {
    principal = { ...everyone, sessionPolicies: [allow(['s3:GetObject', 's3:GetBucketPolicy'])] };
    for (const bucketPolicy of [false, true]) {
      // What the bucket allows does not widen a session either.
      if (bucketPolicy) await local.run('PutBucketPolicy', { Bucket, Policy });
      assert.equal((await run('GetObject', { Key: 'key' })).ContentLength, 4);
      for (const [name, input] of [['PutObject', { Key: 'key', Body: 'x' }], ['DeleteObject', { Key: 'key' }], ['ListObjectsV2'], ['ListBuckets', { Bucket: undefined }], ['PutBucketPolicy', { Policy }], ['DeleteBucketPolicy'], ['DeleteBucket'],
        ['ListParts', { Key: 'open', UploadId }], ['AbortMultipartUpload', { Key: 'open', UploadId }]]) await assert.rejects(run(name, input), denied, `${name} as ${everyone.type}`);
    }
    await local.run('DeleteBucketPolicy', { Bucket });
    principal = { ...everyone, sessionPolicies: [allow('s3:*'), allow('s3:PutObject', 'Deny')] };
    await run('GetObject', { Key: 'key' });
    await assert.rejects(run('PutObject', { Key: 'key', Body: 'x' }), denied);
    // A session never gets more than its owner has.
    principal = { ...everyone, type: 'user', policies: [allow('s3:GetObject')], sessionPolicies: [allow('s3:*')] };
    await run('GetObject', { Key: 'key' });
    await assert.rejects(run('PutObject', { Key: 'key', Body: 'x' }), denied);
  }
  assert.deepEqual(local.errors, []);
});

test('a bucket policy opens a bucket to people, accounts and everyone', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'shared/a', 'hello');
  await policy(Bucket, { Principal: { AWS: arn('nobody') }, Action: 's3:GetObject', Resource: `arn:aws:s3:::${Bucket}/shared/*` });
  assert.equal((await s3.get(Bucket, 'shared/a', {}, 'nobody')).bytes.toString(), 'hello');
  await assert.rejects(s3.get(Bucket, 'other', {}, 'nobody'), denied);
  // A grant to another account reaches those of its users whose own policies allow the call.
  for (const Principal of [{ AWS: users.guest.account }, { AWS: `arn:aws:iam::${users.guest.account}:root` }, { CanonicalUser: canonicalId('guest') }]) {
    await policy(Bucket, { Principal, Action: 's3:GetObject' });
    for (const user of ['other', 'guest']) assert.equal((await s3.get(Bucket, 'shared/a', {}, user)).bytes.toString(), 'hello');
    await assert.rejects(s3.get(Bucket, 'shared/a', {}, 'weak'), denied);
    await assert.rejects(s3.get(Bucket, 'shared/a', {}, 'nobody'), denied);
    await assert.rejects(s3.put(Bucket, 'shared/b', '', {}, 'guest'), denied);
  }
  await policy(Bucket, { Principal: '*', Action: 's3:GetObject' });
  assert.equal((await s3.raw('GET', `/${Bucket}/shared/a`, { user: null })).text, 'hello');
  await policy(Bucket, { Principal: '*', Action: 's3:*' }, { Effect: 'Deny', Principal: { AWS: arn('admin') }, Action: 's3:DeleteObject' });
  await assert.rejects(s3.run('DeleteObject', { Bucket, Key: 'shared/a' }, 'admin'), denied);
  // The account itself can always change the policy, so nobody locks themselves out.
  await policy(Bucket, { Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: [`arn:aws:s3:::${Bucket}`, `arn:aws:s3:::${Bucket}/*`] });
  await assert.rejects(s3.get(Bucket, 'shared/a'), denied);
  await s3.run('DeleteBucketPolicy', { Bucket });
  await s3.get(Bucket, 'shared/a');
  await assert.rejects(s3.run('GetBucketPolicy', { Bucket }), fails(404, 'NoSuchBucketPolicy'));
});

test('policy conditions see the request', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'red', 'r', { Tagging: 'color=red' });
  await s3.put(Bucket, 'blue', 'b', { Tagging: 'color=blue' });
  const only = (Condition, more = {}) => policy(Bucket, { Principal: '*', Action: 's3:GetObject', Condition, ...more });
  const status = async (key = 'red', headers = {}) => (await s3.raw('GET', `/${Bucket}/${key}`, { user: null, headers })).status;
  await only({ StringEquals: { 's3:ExistingObjectTag/color': 'red' } });
  assert.deepEqual([await status('red'), await status('blue')], [200, 403]);
  await only({ StringLike: { 'aws:Referer': 'https://example.test/*' } });
  assert.deepEqual([await status(), await status('red', { referer: 'https://example.test/page' })], [403, 200]);
  await only({ IpAddress: { 'aws:SourceIp': '127.0.0.0/8' }, Bool: { 'aws:SecureTransport': false }, StringEquals: { 'aws:RequestedRegion': 'us-east-1', 'aws:UserAgent': 'mine' } });
  assert.equal(await status('red', { 'user-agent': 'mine' }), 200);
  await only({ DateGreaterThan: { 'aws:CurrentTime': '2100-01-01T00:00:00Z' } });
  assert.equal(await status(), 403);
  await only({ StringEquals: { 'aws:ResourceAccount': users.owner.account, 'aws:PrincipalType': 'Anonymous' }, NumericGreaterThan: { 'aws:EpochTime': 1 } });
  assert.equal(await status(), 200);
  // Uploads have to bring the tags and the storage class that the policy asks for.
  await policy(Bucket, { Principal: { AWS: arn('nobody') }, Action: ['s3:PutObject', 's3:PutObjectTagging'],
    Condition: { StringEquals: { 's3:RequestObjectTag/team': 'data', 's3:x-amz-storage-class': 'STANDARD_IA' } } });
  await assert.rejects(s3.put(Bucket, 'x', '', {}, 'nobody'), denied);
  await assert.rejects(s3.put(Bucket, 'x', '', { Tagging: 'team=other', StorageClass: 'STANDARD_IA' }, 'nobody'), denied);
  await s3.put(Bucket, 'x', '', { Tagging: 'team=data', StorageClass: 'STANDARD_IA' }, 'nobody');
});

test('policies can tell what makes an object, and which version is meant', async () => {
  const Bucket = await s3.bucket();
  await s3.run('PutBucketVersioning', { Bucket, VersioningConfiguration: { Status: 'Enabled' } });
  const [older, newer] = [await s3.put(Bucket, 'key', '1'), await s3.put(Bucket, 'key', '2')];
  const allow = { Principal: { AWS: arn('nobody') }, Action: 's3:*' };
  // The usual way to ask for conditional writes, without refusing the calls that cannot have a condition.
  await policy(Bucket, allow, { Effect: 'Deny', Principal: '*', Action: 's3:PutObject', Condition: { Null: { 's3:if-none-match': true }, Bool: { 's3:ObjectCreationOperation': true } } });
  const as = (name, input) => s3.run(name, { Bucket, ...input }, 'nobody');
  await assert.rejects(as('PutObject', { Key: 'new', Body: '' }), denied);
  await assert.rejects(as('CopyObject', { Key: 'new', CopySource: `${Bucket}/key` }), denied);
  await as('PutObject', { Key: 'new', Body: '', IfNoneMatch: '*' });
  const { UploadId } = await as('CreateMultipartUpload', { Key: 'large' });
  const { ETag } = await as('UploadPart', { Key: 'large', UploadId, PartNumber: 1, Body: 'x' });
  await as('UploadPartCopy', { Key: 'large', UploadId, PartNumber: 2, CopySource: `${Bucket}/key` });
  const complete = { Key: 'large', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag }] } };
  await assert.rejects(as('CompleteMultipartUpload', complete), denied);
  await as('CompleteMultipartUpload', { ...complete, IfNoneMatch: '*' });

  await policy(Bucket, allow, { Effect: 'Deny', Principal: '*', Action: ['s3:GetObjectVersion', 's3:DeleteObjectVersion'], Condition: { StringEquals: { 's3:VersionId': older.VersionId } } });
  for (const [{ VersionId }, refused] of [[older, true], [newer, false]]) {
    const check = (promise) => refused ? assert.rejects(promise, denied) : promise;
    await check(as('GetObject', { Key: 'key', VersionId }));
    await check(as('CopyObject', { Key: 'copy', CopySource: `${Bucket}/key?versionId=${VersionId}` }));
    // The version in the address belongs to another call, and has nothing to do with the source.
    const mixed = await s3.raw('PUT', `/${Bucket}/copy?versionId=${newer.VersionId}`, { user: 'nobody', headers: { 'x-amz-copy-source': `${Bucket}/key?versionId=${VersionId}` } });
    assert.equal(mixed.status, refused ? 403 : 200, mixed.text);
    const { Errors = [], Deleted = [] } = await as('DeleteObjects', { Delete: { Objects: [{ Key: 'key', VersionId }] } });
    assert.deepEqual([Errors.map(({ Code }) => Code), Deleted.length], refused ? [['AccessDenied'], 0] : [[], 1]);
    await check(as('DeleteObject', { Key: 'key', VersionId }));
  }
  await policy(Bucket, allow, { Effect: 'Deny', Principal: '*', Action: 's3:GetObject', Condition: { Bool: { 'aws:ViaAWSService': false } } });
  await assert.rejects(as('GetObject', { Key: 'new' }), denied);
});

test('a copy needs the permission for the tags of the version that it names', async () => {
  const Bucket = await s3.bucket();
  await s3.run('PutBucketVersioning', { Bucket, VersioningConfiguration: { Status: 'Enabled' } });
  const { VersionId } = await s3.put(Bucket, 'key', '', { Tagging: 'a=1' });
  const allow = { Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111111111111:user/nobody' }, Action: 's3:*' };
  const copy = (version = '') => s3.run('CopyObject', { Bucket, Key: 'copy', CopySource: `${Bucket}/key${version}` }, 'nobody');
  await policy(Bucket, allow, { Effect: 'Deny', Principal: '*', Action: 's3:GetObjectVersionTagging' });
  await copy();
  await assert.rejects(copy('?versionId=' + VersionId), denied);
  await policy(Bucket, allow, { Effect: 'Deny', Principal: '*', Action: 's3:GetObjectTagging' });
  await copy('?versionId=' + VersionId);
  await assert.rejects(copy(), denied);
});

test('only the account of the owner can work with a bucket policy', async () => {
  const Bucket = await s3.bucket();
  const Policy = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:*', Resource: `arn:aws:s3:::${Bucket}` }] });
  await s3.run('PutBucketPolicy', { Bucket, Policy });
  for (const [name, input] of [['GetBucketPolicy'], ['PutBucketPolicy', { Policy }], ['DeleteBucketPolicy']]) {
    for (const user of ['other', 'guest']) await assert.rejects(s3.run(name, { Bucket, ...input }, user), fails(405, 'MethodNotAllowed'), `${name} as ${user}`);
    await s3.run(name, { Bucket, ...input }, 'nobody');
  }
  await assert.rejects(s3.run('GetBucketPolicy', { Bucket }, 'other'), denied);
});

test('access control lists grant to accounts, groups and email addresses', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'private');
  await s3.put(Bucket, 'public', 'open', { ACL: 'public-read' });
  assert.equal((await s3.raw('GET', `/${Bucket}/public`, { user: null })).text, 'open');
  assert.equal((await s3.raw('GET', `/${Bucket}/private`, { user: null })).status, 403);
  await s3.run('PutObjectAcl', { Bucket, Key: 'private', GrantRead: `id="${canonicalId('other')}", emailAddress="${accounts[1].email}"` });
  await s3.get(Bucket, 'private', {}, 'other');
  await assert.rejects(s3.get(Bucket, 'private', {}, 'weak'), denied);
  assert.equal(s3.records.at(-1).aclRequired, undefined);
  await s3.run('PutObjectAcl', { Bucket, Key: 'private', ACL: 'authenticated-read' });
  await s3.get(Bucket, 'private', {}, 'guest');
  assert.equal((await s3.raw('GET', `/${Bucket}/private`, { user: null })).status, 403);
  const { Owner, Grants } = await s3.run('GetObjectAcl', { Bucket, Key: 'private' });
  assert.deepEqual([Owner.ID, Owner.DisplayName, Grants.length], [canonicalId('owner'), 'First', 2]);
  await s3.run('PutObjectAcl', { Bucket, Key: 'private', AccessControlPolicy: { Owner, Grants: [...Grants, { Grantee: { Type: 'AmazonCustomerByEmail', EmailAddress: accounts[1].email }, Permission: 'WRITE_ACP' }] } });
  await s3.run('PutObjectAcl', { Bucket, Key: 'private', ACL: 'private' }, 'other');
  await assert.rejects(s3.get(Bucket, 'private', {}, 'other'), denied);

  // Whoever writes to somebody else's bucket owns the object, and has to share it with the bucket owner.
  await s3.run('PutBucketAcl', { Bucket, ACL: 'public-read-write' });
  await s3.put(Bucket, 'theirs', 'x', {}, 'other');
  await assert.rejects(s3.get(Bucket, 'theirs'), denied);
  await s3.put(Bucket, 'theirs', 'x', { ACL: 'bucket-owner-full-control' }, 'other');
  await s3.get(Bucket, 'theirs');
  assert.equal((await s3.raw('PUT', `/${Bucket}/anonymous`, { user: null, body: 'x' })).status, 200);
  assert.equal((await s3.raw('GET', `/${Bucket}`, { user: null })).status, 200);
  await s3.run('PutBucketOwnershipControls', { Bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'BucketOwnerPreferred' }] } });
  await s3.put(Bucket, 'given', 'x', { ACL: 'bucket-owner-full-control' }, 'other');
  assert.equal((await s3.run('GetObjectAcl', { Bucket, Key: 'given' })).Owner.ID, canonicalId('owner'));

  for (const [input, status, code] of [
    [{ ACL: 'open' }, 400, 'InvalidArgument'], [{ GrantRead: 'nobody' }, 400, 'InvalidArgument'], [{ GrantRead: 'id=unknown' }, 400, 'InvalidArgument'],
    [{ GrantRead: 'uri=http://example.test' }, 400, 'InvalidArgument'], [{ GrantRead: 'emailAddress=nobody@example.test' }, 400, 'UnresolvableGrantByEmailAddress'],
    [{ ACL: 'private', GrantRead: `id=${canonicalId('other')}` }, 400, 'InvalidRequest'],
  ]) await assert.rejects(s3.run('PutBucketAcl', { Bucket, ...input }), fails(status, code), JSON.stringify(input));
  for (const [body, code] of [
    ['<AccessControlPolicy/>', 'MalformedACLError'], ['<AccessControlPolicy><Owner><ID>x</ID></Owner><AccessControlList/></AccessControlPolicy>', 'AccessDenied'],
    [`<AccessControlPolicy><Owner><ID>${canonicalId('owner')}</ID></Owner></AccessControlPolicy>`, 'MalformedACLError'],
    [`<AccessControlPolicy><Owner><ID>${canonicalId('owner')}</ID></Owner><AccessControlList><Grant><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`, 'MalformedACLError'],
    ['', 'MissingSecurityHeader'],
  ]) {
    assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}?acl`, { body })).text), code, body);
    assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/public?acl`, { body })).text), code, body);
  }
});

test('ownership controls and the public access block switch lists and policies off', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'open', 'x', { ACL: 'public-read' });
  const anonymous = async () => (await s3.raw('GET', `/${Bucket}/open`, { user: null })).status;
  const block = (settings) => s3.run('PutPublicAccessBlock', { Bucket, PublicAccessBlockConfiguration: settings });
  assert.equal(await anonymous(), 200);
  await block({ IgnorePublicAcls: true });
  assert.equal(await anonymous(), 403);
  await block({ BlockPublicAcls: true });
  assert.equal(await anonymous(), 200);
  await assert.rejects(s3.put(Bucket, 'more', 'x', { ACL: 'public-read' }), denied);
  await assert.rejects(s3.run('PutBucketAcl', { Bucket, ACL: 'public-read' }), denied);
  const open = { Principal: '*', Action: 's3:GetObject' };
  await policy(Bucket, open);
  assert.equal((await s3.run('GetBucketPolicyStatus', { Bucket })).PolicyStatus.IsPublic, true);
  await block({ RestrictPublicBuckets: true });
  assert.equal((await s3.run('GetBucketPolicyStatus', { Bucket })).PolicyStatus.IsPublic, false);
  await s3.run('PutObjectAcl', { Bucket, Key: 'open', ACL: 'private' });
  assert.equal(await anonymous(), 403);
  await block({ BlockPublicPolicy: true });
  await assert.rejects(policy(Bucket, open), denied);
  assert.equal((await s3.run('GetPublicAccessBlock', { Bucket })).PublicAccessBlockConfiguration.BlockPublicPolicy, true);
  await s3.run('DeletePublicAccessBlock', { Bucket });
  await assert.rejects(s3.run('GetPublicAccessBlock', { Bucket }), fails(404, 'NoSuchPublicAccessBlockConfiguration'));

  await s3.run('DeleteBucketPolicy', { Bucket });
  await s3.run('PutObjectAcl', { Bucket, Key: 'open', ACL: 'public-read' });
  const enforced = { OwnershipControls: { Rules: [{ ObjectOwnership: 'BucketOwnerEnforced' }] } };
  await s3.run('PutBucketAcl', { Bucket, ACL: 'public-read' });
  await assert.rejects(s3.run('PutBucketOwnershipControls', { Bucket, ...enforced }), fails(400, 'InvalidBucketAclWithObjectOwnership'));
  await s3.run('PutBucketAcl', { Bucket, ACL: 'private' });
  await s3.run('PutBucketOwnershipControls', { Bucket, ...enforced });
  assert.equal(await anonymous(), 403);
  assert.equal((await s3.run('GetObjectAcl', { Bucket, Key: 'open' })).Grants.length, 1);
  assert.equal((await s3.run('GetBucketAcl', { Bucket })).Grants.length, 1);
  const unsupported = fails(400, 'AccessControlListNotSupported');
  await assert.rejects(s3.put(Bucket, 'more', 'x', { ACL: 'public-read' }), unsupported);
  await assert.rejects(s3.run('PutObjectAcl', { Bucket, Key: 'open', ACL: 'private' }), unsupported);
  await assert.rejects(s3.run('PutBucketAcl', { Bucket, ACL: 'private' }), unsupported);
  await s3.put(Bucket, 'more', 'x', { ACL: 'bucket-owner-full-control' });
  await s3.run('DeleteBucketOwnershipControls', { Bucket });
  assert.equal(await anonymous(), 200);
  await assert.rejects(s3.run('GetBucketOwnershipControls', { Bucket }), fails(404, 'OwnershipControlsNotFoundError'));
  await assert.rejects(s3.run('PutBucketOwnershipControls', { Bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'Nobody' }] } }), fails(400, 'MalformedXML'));
});

test('missing objects look forbidden to callers who may not list the bucket', async () => {
  const Bucket = await s3.bucket();
  await policy(Bucket, { Principal: { AWS: arn('nobody') }, Action: 's3:GetObject' });
  await assert.rejects(s3.get(Bucket, 'missing', {}, 'nobody'), denied);
  await assert.rejects(s3.get(Bucket, 'missing', {}, 'reader'), fails(404, 'NoSuchKey'));
  await assert.rejects(s3.run('HeadObject', { Bucket, Key: 'missing' }), fails(404));
  await assert.rejects(s3.get('no-such-bucket-anywhere', 'x'), fails(404, 'NoSuchBucket'));
});

test('the expected bucket owner has to match', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'x', { ExpectedBucketOwner: users.owner.account });
  await assert.rejects(s3.put(Bucket, 'a', 'x', { ExpectedBucketOwner: users.other.account }), denied);
  const copy = (ExpectedSourceBucketOwner) => s3.run('CopyObject', { Bucket, Key: 'b', CopySource: `${Bucket}/a`, ExpectedSourceBucketOwner });
  await copy(users.owner.account);
  await assert.rejects(copy(users.other.account), denied);
});

test('presigned URLs work for exactly what was signed', async () => {
  const Bucket = await s3.bucket();
  const host = `127.0.0.1:${s3.port}`;
  const url = (method, key, options = {}) => presign({ method, path: `/${Bucket}/${encodeURIComponent(key)}`, host, credentials: users.owner, ...options });
  const send = (method, path, options = {}) => s3.raw(method, path, { user: null, ...options });
  assert.equal((await send('PUT', url('PUT', 'a b+c', { query: { 'x-amz-meta-note': 'yes', 'x-amz-acl': 'public-read' } }), { body: 'body' })).status, 200);
  const read = await send('GET', url('GET', 'a b+c', { query: { 'response-content-type': 'text/plain', 'response-content-disposition': 'attachment' } }));
  assert.deepEqual([read.text, read.headers['content-type'], read.headers['content-disposition'], read.headers['x-amz-meta-note']], ['body', 'text/plain', 'attachment', 'yes']);
  assert.equal((await send('GET', `/${Bucket}/a%20b%2Bc`)).status, 200);
  assert.equal(errorCode((await send('GET', url('GET', 'a', { now: Date.now() - 120_000 }))).text), 'AccessDenied');
  assert.equal(errorCode((await send('GET', url('GET', 'a') + '&x-amz-acl=public-read')).text), 'SignatureDoesNotMatch');
  assert.equal(errorCode((await send('GET', url('PUT', 'a'))).text), 'SignatureDoesNotMatch');
  assert.equal(errorCode((await send('GET', `/${Bucket}/a%20b%2Bc?response-content-type=text/html`)).text), 'InvalidRequest');
  // The logs show what was asked for, but nothing that would let their reader repeat it.
  const record = s3.records.find(({ target }) => target.includes('response-content-type=text%2Fplain'));
  assert.match(record.target, /X-Amz-Signature=REDACTED$/u);
  assert.equal(record.authenticationType, 'REST-QUERY-STRING');
});

test('a V2 presigned URL cannot be extended with unsigned options', async () => {
  const Bucket = await s3.bucket();
  const expires = Math.floor(Date.now() / 1000) + 60;
  const url = (method, key, options = {}, extra = '') => {
    const names = Object.keys(options).sort();
    const text = [method, '', '', expires, names.map((name) => `${name}:${options[name]}\n`).join('') + `/${Bucket}/${key}`].join('\n');
    const signature = createHmac('sha1', users.owner.secretAccessKey).update(text).digest('base64');
    return `/${Bucket}/${key}?AWSAccessKeyId=OWNERKEY&Expires=${expires}&Signature=${encode(signature)}${names.map((name) => `&${name}=${encode(options[name])}`).join('')}${extra}`;
  };
  const send = (method, path, options = {}) => s3.raw(method, path, { user: null, ...options });
  assert.equal((await send('PUT', url('PUT', 'a'), { body: 'x' })).status, 200);
  assert.equal((await send('PUT', url('PUT', 'b', { 'x-amz-acl': 'public-read', 'x-amz-meta-note': 'yes' }), { body: 'x' })).status, 200);
  assert.equal((await send('GET', `/${Bucket}/b`)).headers['x-amz-meta-note'], 'yes');
  for (const extra of ['&x-amz-acl=public-read', '&X-Amz-Meta-Note=no', '&x-amz-storage-class=GLACIER', '&acl', '&intelligent-tiering']) {
    assert.equal(errorCode((await send('PUT', url('PUT', 'a', {}, extra), { body: 'x' })).text), 'SignatureDoesNotMatch', extra);
  }
  assert.equal(errorCode((await send('PUT', url('PUT', 'c', { 'x-amz-acl': 'private' }, '&x-amz-acl=public-read'), { body: 'x' })).text), 'InvalidRequest');
});

test('Signature Version 2 is accepted where the server allows it', async (t) => {
  const date = new Date().toUTCString();
  const sign = (text) => createHmac('sha1', users.owner.secretAccessKey).update(text).digest('base64');
  const expires = Math.floor(Date.now() / 1000) + 60;
  const header = { headers: { date, authorization: `AWS OWNERKEY:${sign(`GET\n\n\n${date}\n/`)}` } };
  const link = `/?AWSAccessKeyId=OWNERKEY&Expires=${expires}&Signature=${encode(sign(`GET\n\n\n${expires}\n/`))}`;
  for (const [signatureV2, forHeader, forLink] of [[undefined, 400, 200], ['links', 400, 200], ['all', 200, 200], ['none', 400, 400]]) {
    const server = await startServer({ signatureV2 });
    t.after(() => server.stop());
    assert.equal((await server.raw('GET', '/', { user: null, ...header })).status, forHeader, `header with ${signatureV2}`);
    assert.equal((await server.raw('GET', link, { user: null })).status, forLink, `link with ${signatureV2}`);
  }
});

test('the authorize option has the last word', async (t) => {
  const asked = [];
  const strict = await startServer({ authorize: (request) => { asked.push(request); return request.action !== 's3:DeleteObject'; } });
  t.after(() => strict.stop());
  const Bucket = await strict.bucket();
  await strict.put(Bucket, 'a');
  await strict.run('ListObjectsV2', { Bucket, Prefix: 'team/' });
  await assert.rejects(strict.run('DeleteObject', { Bucket, Key: 'a' }), denied);
  assert.deepEqual(asked.map(({ action }) => action), ['s3:CreateBucket', 's3:PutObject', 's3:ListBucket', 's3:DeleteObject']);
  assert.deepEqual([asked[2].prefix, asked[3].key, asked[3].accessKeyId, asked[3].principal.type], ['team/', 'a', 'OWNERKEY', 'root']);
});
