import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createStaticAuthenticator } from '../dist/index.js';
import { errorCode, fails, startServer, users } from './support/server.mjs';

const allow = (Action, Resource, more = {}) => ({ Effect: 'Allow', Action, Resource, ...more });
const document = (...Statement) => ({ Version: '2012-10-17', Statement });
const arn = (account, name) => `arn:aws:iam::${account}:role/${name}`;
const first = users.owner.account;
const roles = [
  { name: 'tables', account: first, grants: [{ bucket: 'lakehouse', actions: ['*'] }], maxSessionSeconds: 7200 },
  // Trusts one user directly, and one user of another account who has to name the external ID.
  {
    name: 'named', account: first, policy: document(allow('s3:GetObject', '*')), trust: document(
      { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${first}:user/nobody` }, Action: 'sts:AssumeRole' },
      { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${users.other.account}:root` }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'sts:ExternalId': 'known' } } },
      { Effect: 'Deny', Principal: '*', Action: 'sts:AssumeRole', Condition: { StringLike: { 'sts:RoleSessionName': 'bad*' } } },
    ),
  },
  // Wants to know whom a session acts for, and lets its sessions hand that on.
  {
    name: 'audited', account: first,
    policy: document(
      allow('s3:GetObject', 'arn:aws:s3:::lakehouse/*', { Condition: { StringEquals: { 'aws:SourceIdentity': 'ana@example.com' } } }), allow(['sts:AssumeRole', 'sts:SetSourceIdentity'], '*'),
    ),
    trust: document({
      Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${first}:root` }, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'], Condition: { StringLike: { 'sts:SourceIdentity': '*@example.com' } },
    }),
  },
  { name: 'onward', account: first, policy: document(allow('s3:GetObject', '*')), trust: document({ Effect: 'Allow', Principal: { AWS: arn(first, 'audited') }, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'] }) },
];
const keys = [
  { accessKeyId: 'CATALOGKEY', secretAccessKey: 'catalog-secret-key-123456', account: first, user: 'catalog', policy: document(allow('sts:AssumeRole', arn(first, 'tables'))) },
  { accessKeyId: 'VENDORKEY', secretAccessKey: 'vendor-secret-key-1234567', account: first, user: 'vendor', policy: document(allow(['s3:GetObject', 'sts:GetFederationToken'], '*')) },
];
const [catalog, vendor] = keys;

let s3;
before(async () => {
  s3 = await startServer({}, { keys, roles });
  await s3.run('CreateBucket', { Bucket: 'lakehouse' });
  for (const key of ['a/1', 'b/1']) await s3.put('lakehouse', key, key);
});
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const element = (text, name) => new RegExp(`<${name}>([^<]*)</${name}>`, 'u').exec(text)?.[1];
const call = (parameters, user, { service = 'sts', headers = {} } = {}) => s3.raw('POST', '/', {
  user, service, body: new URLSearchParams({ Version: '2011-06-15', ...parameters }).toString(), headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8', ...headers },
});
async function credentials(parameters, user) {
  const { status, text, headers } = await call(parameters, user);
  assert.equal(status, 200, text);
  assert.equal(headers['cache-control'], 'no-store');
  const [accessKeyId, secretAccessKey, sessionToken, expiration] = ['AccessKeyId', 'SecretAccessKey', 'SessionToken', 'Expiration'].map((name) => element(text, name));
  return {
    accessKeyId, secretAccessKey, sessionToken, seconds: Math.round((Date.parse(expiration) - Date.now()) / 1000), arn: element(text, 'Arn'), sourceIdentity: element(text, 'SourceIdentity'),
  };
}
const assume = (role, user, more = {}) => credentials({ Action: 'AssumeRole', RoleArn: arn(first, role), RoleSessionName: 'job', ...more }, user);
const refused = async (code, status, parameters, user, options) => {
  const { text, ...answer } = await call(parameters, user, options);
  assert.deepEqual([answer.status, element(text, 'Code')], [status, code], text);
  assert.match(text, /^<\?xml [^>]+>\n<ErrorResponse xmlns="https:\/\/sts\.amazonaws\.com\/doc\/2011-06-15\/"><Error><Type>Sender<\/Type>/u);
};
const get = (Key, user) => s3.run('GetObject', { Bucket: 'lakehouse', Key }, user).then(({ Body }) => Body.transformToString());
const denied = fails(403, 'AccessDenied');

test('a role gives its permissions to whoever it trusts', async () => {
  const session = await assume('tables', catalog);
  assert.match(session.accessKeyId, /^ASIA[A-Z2-7]{16}$/u);
  assert.equal(session.secretAccessKey.length, 40);
  assert.deepEqual([session.arn, session.seconds], [`arn:aws:sts::${first}:assumed-role/tables/job`, 3600]);
  // The user has no access of its own, and the role has it to one bucket.
  await assert.rejects(get('a/1', catalog), denied);
  assert.equal(await get('a/1', session), 'a/1');
  await assert.rejects(s3.run('ListBuckets', {}, session), denied);
  await s3.put('lakehouse', 'c/1', 'new', {}, session);

  const { text } = await call({ Action: 'GetCallerIdentity' }, session);
  assert.deepEqual([element(text, 'Arn'), element(text, 'Account')], [session.arn, first]);
  assert.match(element(text, 'UserId'), /^AROA[A-F0-9]{17}:job$/u);
  const record = s3.records.findLast(({ operation }) => operation === 'PutObject');
  assert.deepEqual([record.principal.arn, record.principal.roleArn, record.accessKeyId], [session.arn, arn(first, 'tables'), session.accessKeyId]);
});

test('a policy narrows a session down', async () => {
  const Policy = JSON.stringify(document(
    allow(['s3:GetObject', 's3:PutObject'], 'arn:aws:s3:::lakehouse/a/*'), allow('s3:ListBucket', 'arn:aws:s3:::lakehouse', { Condition: { StringLike: { 's3:prefix': 'a/*' } } }),
    allow('s3:GetObject', 'arn:aws:s3:::other/*'),
  ));
  const session = await assume('tables', catalog, { Policy, DurationSeconds: '900' });
  assert.equal(session.seconds, 900);
  assert.equal(await get('a/1', session), 'a/1');
  await assert.rejects(get('b/1', session), denied);
  await assert.rejects(s3.run('DeleteObject', { Bucket: 'lakehouse', Key: 'a/1' }, session), denied);
  assert.equal((await s3.run('ListObjectsV2', { Bucket: 'lakehouse', Prefix: 'a/' }, session)).KeyCount, 1);
  await assert.rejects(s3.run('ListObjectsV2', { Bucket: 'lakehouse' }, session), denied);
  // It cannot get back what it gave up by assuming the role again.
  await refused('AccessDenied', 403, { Action: 'AssumeRole', RoleArn: arn(first, 'tables'), RoleSessionName: 'job' }, session);
});

test('a bucket policy can give a session more than its policy, but not by naming its role or user', async () => {
  const Bucket = 'lakehouse';
  const Policy = JSON.stringify(document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/a/*')));
  const [role, federated] = [await assume('tables', catalog, { Policy }), await credentials({ Action: 'GetFederationToken', Name: 'ana', Policy }, vendor)];
  const session = (kind) => `arn:aws:sts::${first}:${kind}`;
  const objects = 'arn:aws:s3:::lakehouse/*';
  try {
    for (const [AWS, user, wider] of [
      [arn(first, 'tables'), role, false], [session('assumed-role/tables/job'), role, true], [session('assumed-role/tables/other'), role, false], ['*', role, true], [first, role, false],
      [`arn:aws:iam::${first}:user/vendor`, federated, false], [session('federated-user/ana'), federated, true], [[session('federated-user/ana'), `arn:aws:iam::${first}:user/vendor`], federated, true],
    ]) {
      await s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify(document({ Effect: 'Allow', Principal: { AWS }, Action: ['s3:GetObject', 's3:GetObjectTagging'], Resource: objects, Condition: { StringEquals: { 'aws:PrincipalAccount': first } } })) });
      const what = `${AWS} for ${user.arn}`;
      assert.equal(await get('a/1', user), 'a/1');
      if (wider) assert.equal(await get('b/1', user), 'b/1', what);
      else await assert.rejects(get('b/1', user), denied, what);
      // The session policy leaves this out, and the user behind the federated session has no right to it.
      if (wider) await s3.run('GetObjectTagging', { Bucket, Key: 'a/1' }, user);
      else await assert.rejects(s3.run('GetObjectTagging', { Bucket, Key: 'a/1' }, user), denied, what);
      await s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify(document({ Effect: 'Deny', Principal: { AWS }, Action: 's3:GetObject', Resource: objects })) });
      if (AWS.includes('other')) assert.equal(await get('a/1', user), 'a/1');
      else await assert.rejects(get('a/1', user), denied, `denied ${what}`);
    }
    // Names that no caller has are refused, because such a denial would do nothing.
    for (const name of [`arn:aws:iam::${first}:assumed-role/tables/job`, session('assumed-role/tables'), session('role/tables'), session('root'), `arn:aws:iam::${first}:group/all`, session('assumed-role/tables/*')]) {
      await assert.rejects(s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify(document({ Effect: 'Deny', Principal: { AWS: name }, Action: 's3:GetObject', Resource: objects })) }), fails(400, 'MalformedPolicy'), name);
    }
  } finally { await s3.run('DeleteBucketPolicy', { Bucket }); }
});

test('trust policies decide who may assume a role', async () => {
  const parameters = { Action: 'AssumeRole', RoleArn: arn(first, 'named'), RoleSessionName: 'job' };
  // Trusting a user of the same account by name is enough.
  assert.equal(await get('a/1', await assume('named', 'nobody')), 'a/1');
  await refused('AccessDenied', 403, parameters, 'reader');
  await refused('AccessDenied', 403, { ...parameters, RoleSessionName: 'bad-1' }, 'nobody');
  await refused('AccessDenied', 403, { ...parameters, RoleArn: arn(first, 'missing') }, 'owner');
  // Another account needs the external ID, and permission from its own side.
  await refused('AccessDenied', 403, parameters, 'other');
  await refused('AccessDenied', 403, { ...parameters, ExternalId: 'wrong' }, 'other');
  await refused('AccessDenied', 403, { ...parameters, ExternalId: 'known' }, 'weak');
  assert.equal(await get('b/1', await assume('named', 'other', { ExternalId: 'known' })), 'b/1');
  await refused('AccessDenied', 403, { ...parameters, RoleArn: arn(first, 'tables') }, 'reader');
});

test('users get sessions of their own, and federated ones with a part of their permissions', async () => {
  const own = await credentials({ Action: 'GetSessionToken' }, 'reader');
  assert.equal(own.seconds, 43_200);
  assert.equal(await get('a/1', own), 'a/1');
  await assert.rejects(s3.put('lakehouse', 'x', 'x', {}, own), denied);
  await refused('AccessDenied', 403, { Action: 'GetSessionToken' }, own);

  const Policy = JSON.stringify(document(allow('s3:*', 'arn:aws:s3:::lakehouse/a/*')));
  const federated = await credentials({ Action: 'GetFederationToken', Name: 'ana', Policy, DurationSeconds: '900' }, vendor);
  assert.equal(federated.arn, `arn:aws:sts::${first}:federated-user/ana`);
  assert.equal(await get('a/1', federated), 'a/1');
  await assert.rejects(get('b/1', federated), denied);
  await assert.rejects(s3.put('lakehouse', 'a/2', 'x', {}, federated), denied);
  await assert.rejects(get('a/1', await credentials({ Action: 'GetFederationToken', Name: 'ana' }, 'owner')), denied);
  await s3.put('lakehouse', 'a/2', 'x', {}, await credentials({ Action: 'GetFederationToken', Name: 'ana', Policy }, 'owner'));
  await refused('AccessDenied', 403, { Action: 'GetFederationToken', Name: 'ana', Policy }, federated);
  await refused('AccessDenied', 403, { Action: 'GetFederationToken', Name: 'ana', Policy }, 'reader');
  // A federated user can ask who it is, and nothing else of STS, whatever its policy allows.
  const wide = await credentials({ Action: 'GetFederationToken', Name: 'ana', Policy: JSON.stringify(document(allow('*', '*'))) }, 'owner');
  assert.equal(element((await call({ Action: 'GetCallerIdentity' }, wide)).text, 'Arn'), `arn:aws:sts::${first}:federated-user/ana`);
  await refused('AccessDenied', 403, { Action: 'AssumeRole', RoleArn: arn(first, 'tables'), RoleSessionName: 'job' }, wide);
  // A session of the user itself can.
  assert.equal(await get('a/1', await assume('tables', await credentials({ Action: 'GetSessionToken' }, catalog))), 'a/1');
});

test('refuses what it does not know, and says so in the format of the service', async () => {
  const parameters = { Action: 'AssumeRole', RoleArn: arn(first, 'tables'), RoleSessionName: 'job' };
  await refused('InvalidAction', 400, { Action: 'AssumeRoleWithSAML' }, 'owner');
  await refused('InvalidAction', 400, { Action: 'constructor' }, 'owner');
  await refused('AccessDenied', 403, parameters, null);
  await refused('InvalidClientTokenId', 403, parameters, { accessKeyId: 'UNKNOWN', secretAccessKey: 'x' });
  await refused('SignatureDoesNotMatch', 403, parameters, { ...users.owner, secretAccessKey: 'wrong' });
  await refused('AuthorizationHeaderMalformed', 400, parameters, 'owner', { service: 's3' });
  for (const wrong of [
    { RoleSessionName: 'a b' }, { RoleArn: 'tables' }, { DurationSeconds: '899' }, { DurationSeconds: '7201' }, { DurationSeconds: 'x' }, { Policy: 'x'.repeat(2049) },
    // Ignoring this would give more access than the caller asked for.
    { TokenCode: '123456' },
  ]) await refused('ValidationError', 400, { ...parameters, ...wrong }, 'owner');
  await refused('ValidationError', 400, { Action: 'AssumeRole', RoleArn: parameters.RoleArn }, 'owner');
  await refused('MalformedPolicyDocument', 400, { ...parameters, Policy: '{"Statement":[]}' }, 'owner');
  await refused('ValidationError', 400, { ...parameters, Policy: 'x'.repeat(70_000) }, 'owner');
  assert.equal((await assume('tables', 'owner', { DurationSeconds: '7200' })).seconds, 7200);
  // Without the form, the path belongs to S3.
  assert.equal(errorCode((await s3.raw('POST', '/')).text), 'MethodNotAllowed');
  assert.equal(s3.records.findLast(({ errorCode }) => errorCode === 'MalformedPolicy').operation, 'AssumeRole');
});

test('managed policies narrow a session down as well, in the version that counts', async () => {
  const aws = (name) => `arn:aws:iam::aws:policy/${name}`;
  const iam = async (parameters) => {
    const { status, text } = await call({ Version: '2010-05-08', ...parameters }, 'owner', { service: 'iam' });
    assert.equal(status, 200, text);
    return text;
  };
  const put = (Key, user) => s3.put('lakehouse', Key, 'x', {}, user);
  const read = await assume('tables', catalog, { 'PolicyArns.member.1.arn': aws('AmazonS3ReadOnlyAccess') });
  assert.equal(await get('a/1', read), 'a/1');
  await assert.rejects(put('c/1', read), denied);
  // A session gets no more than its role, whatever the managed policies allow.
  const admin = await assume('tables', catalog, { 'PolicyArns.member.1.arn': aws('AdministratorAccess') });
  await put('c/1', admin);
  await assert.rejects(s3.run('ListBuckets', {}, admin), denied);

  // Any of the session policies can allow.
  const writes = (prefix) => JSON.stringify(document(allow('s3:PutObject', `arn:aws:s3:::lakehouse/${prefix}/*`)));
  const PolicyArn = element(await iam({ Action: 'CreatePolicy', PolicyName: 'session-writes', PolicyDocument: writes('c') }), 'Arn');
  const both = await assume('tables', catalog, { Policy: JSON.stringify(document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/a/*'))), 'PolicyArns.member.1.arn': PolicyArn });
  assert.equal(await get('a/1', both), 'a/1');
  await assert.rejects(get('b/1', both), denied);
  await put('c/2', both);
  await assert.rejects(put('d/1', both), denied);
  // A new version counts from the next request on, and a policy that is gone allows nothing.
  await iam({ Action: 'CreatePolicyVersion', PolicyArn, PolicyDocument: writes('d'), SetAsDefault: 'true' });
  await put('d/1', both);
  await assert.rejects(put('c/2', both), denied);
  await iam({ Action: 'DeletePolicyVersion', PolicyArn, VersionId: 'v1' });
  await iam({ Action: 'DeletePolicy', PolicyArn });
  await assert.rejects(put('d/1', both), denied);
  assert.equal(await get('a/1', both), 'a/1');

  // A federated user gets the part of the user's permissions that the policies allow.
  const federated = await credentials({ Action: 'GetFederationToken', Name: 'ana', 'PolicyArns.member.1.arn': aws('AmazonS3ReadOnlyAccess') }, vendor);
  assert.equal(await get('a/1', federated), 'a/1');
  await assert.rejects(put('c/3', federated), denied);

  const parameters = { Action: 'AssumeRole', RoleArn: arn(first, 'tables'), RoleSessionName: 'job' };
  const many = Object.fromEntries(Array.from({ length: 11 }, (_, index) => [`PolicyArns.member.${index + 1}.arn`, aws('AmazonS3ReadOnlyAccess')]));
  for (const wrong of [
    { 'PolicyArns.member.1.arn': aws('ReadOnlyAccess') }, { 'PolicyArns.member.1.arn': PolicyArn }, { 'PolicyArns.member.1.arn': 'policy' },
    { 'PolicyArns.member.1.arn': `arn:aws:iam::${users.other.account}:policy/session-writes` }, { 'PolicyArns.member.2.arn': aws('AmazonS3ReadOnlyAccess') }, many,
  ]) await refused('ValidationError', 400, { ...parameters, ...wrong }, catalog);
  await refused('ValidationError', 400, { Action: 'GetFederationToken', Name: 'ana', 'PolicyArns.member.1.arn': aws('Missing') }, vendor);
});

test('a source identity is set once, and the sessions that a session starts keep it', async () => {
  const parameters = { Action: 'AssumeRole', RoleArn: arn(first, 'audited'), RoleSessionName: 'job' };
  const ana = await assume('audited', 'owner', { SourceIdentity: 'ana@example.com' });
  assert.equal(ana.sourceIdentity, 'ana@example.com');
  // Policies see it in every request of the session.
  assert.equal(await get('a/1', ana), 'a/1');
  assert.equal(s3.records.at(-1).principal.sourceIdentity, 'ana@example.com');
  await assert.rejects(get('a/1', await assume('audited', 'owner', { SourceIdentity: 'bob@example.com' })), denied);
  assert.equal((await assume('tables', 'owner')).sourceIdentity, undefined);
  // The trust policy can ask for one, and setting one needs sts:SetSourceIdentity.
  await refused('AccessDenied', 403, parameters, 'owner');
  await refused('AccessDenied', 403, { ...parameters, SourceIdentity: 'ana' }, 'owner');
  await refused('AccessDenied', 403, { ...parameters, RoleArn: arn(first, 'tables'), SourceIdentity: 'ana@example.com' }, 'owner');

  // A session hands it on without being asked, and cannot change it. A trust policy that asks for one sees it.
  assert.equal((await assume('audited', ana)).sourceIdentity, 'ana@example.com');
  const onward = await assume('onward', ana);
  assert.equal(onward.sourceIdentity, 'ana@example.com');
  assert.equal(await get('b/1', onward), 'b/1');
  assert.equal(s3.records.at(-1).principal.sourceIdentity, 'ana@example.com');
  assert.equal((await assume('onward', ana, { SourceIdentity: 'ana@example.com' })).sourceIdentity, 'ana@example.com');
  await refused('AccessDenied', 403, { ...parameters, RoleArn: arn(first, 'onward'), SourceIdentity: 'eve@example.com' }, ana);
  // A role that does not allow sts:SetSourceIdentity cannot take it on.
  await refused('AccessDenied', 403, { ...parameters, RoleArn: arn(first, 'tables') }, ana);
  for (const SourceIdentity of ['a', 'aws:ana', 'x'.repeat(65), 'ana smith', '']) await refused('ValidationError', 400, { ...parameters, SourceIdentity }, 'owner');
});

test('tokens cannot be changed, mixed or used for longer', async (t) => {
  const [one, two] = [await assume('tables', catalog), await assume('tables', catalog)];
  const [payload, signature] = one.sessionToken.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  const forged = Buffer.from(JSON.stringify({ ...claims, expiresAt: claims.expiresAt * 2 })).toString('base64url');
  for (const sessionToken of [two.sessionToken, `${forged}.${signature}`, payload, `${payload}.`, `${payload}.${signature}.x`, 'x', `${Buffer.from('{"issuer":"GONE"}').toString('base64url')}.${signature}`]) {
    await assert.rejects(get('a/1', { ...one, sessionToken }), fails(400, 'InvalidToken'));
  }
  await assert.rejects(get('a/1', { ...one, sessionToken: undefined }), fails(403, 'InvalidAccessKeyId'));
  await assert.rejects(get('a/1', { ...one, secretAccessKey: two.secretAccessKey }), fails(403, 'SignatureDoesNotMatch'));
  await assert.rejects(get('a/1', { ...catalog, sessionToken: one.sessionToken }), fails(400, 'InvalidToken'));
  assert.equal(await get('a/1', one), 'a/1');

  // Any process with the same store and configuration knows a session, and one without its access key or role does not.
  const accounts = [{ id: first }];
  const { store } = s3;
  const elsewhere = (configuration, options = { store }) =>
    createStaticAuthenticator({ accounts, keys: [catalog], roles: [roles[0]], ...configuration }, options).resolveCredential(one.accessKeyId, one.sessionToken);
  assert.equal(elsewhere({}).secretAccessKey, one.secretAccessKey);
  for (const changed of [{ keys: [vendor] }, { keys: [{ ...catalog, secretAccessKey: 'another-secret-key-1234567' }] }, { roles: [] }]) {
    assert.throws(() => elsewhere(changed), { code: 'InvalidToken' });
  }
  const { resolveCredential } = createStaticAuthenticator({ accounts, keys: [catalog], roles: [roles[0]] }, { store });
  resolveCredential(one.accessKeyId, one.sessionToken);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 3601_000 });
  assert.throws(() => resolveCredential(one.accessKeyId, one.sessionToken), { code: 'ExpiredToken' });
  assert.throws(() => elsewhere({}), { code: 'ExpiredToken' });
});

test('knowing an access key is not enough to write a token', async () => {
  // The owner of a key knows its secret and everything else that is in the token, but not what the server signs with.
  const configuration = { accounts: [{ id: first }], keys: [catalog, vendor], roles };
  const make = (options) => createStaticAuthenticator(configuration, options);
  const issue = ({ sessions }) => sessions.issue(vendor.accessKeyId, { type: 'role', role: arn(first, 'tables'), name: 'job' }, 3600);
  for (const options of [undefined, { sessionSecret: 'x'.repeat(32) }]) await assert.rejects(get('a/1', issue(make(options))), fails(400, 'InvalidToken'));
  assert.equal(await get('a/1', issue(make({ store: s3.store }))), 'a/1');

  // Without a store, processes that share a secret know the sessions of each other.
  const { accessKeyId, sessionToken, secretAccessKey } = issue(make({ sessionSecret: 'x'.repeat(32) }));
  assert.equal(make({ sessionSecret: 'x'.repeat(32) }).resolveCredential(accessKeyId, sessionToken).secretAccessKey, secretAccessKey);
  for (const options of [{}, { store: s3.store }, { sessionSecret: 'y'.repeat(32) }]) assert.throws(() => make(options).resolveCredential(accessKeyId, sessionToken), { code: 'InvalidToken' });
  for (const sessionSecret of ['', 'short', 7]) assert.throws(() => make({ sessionSecret }), /at least 32 characters/u);
});

test('policies can ask how old a session is, and whether it had a second factor', async () => {
  const Bucket = 'lakehouse';
  const only = (Condition) => s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify(document({ Effect: 'Deny', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::lakehouse/*', Condition })) });
  const sessions = [await assume('tables', catalog), await credentials({ Action: 'GetSessionToken' }, 'reader')];
  const at = (offset) => new Date(Date.now() + offset).toISOString();
  try {
    // This is how sessions from before a certain time are ended.
    for (const [Condition, ended, permanent] of [
      [{ DateLessThan: { 'aws:TokenIssueTime': at(60_000) } }, true, false], [{ DateLessThan: { 'aws:TokenIssueTime': at(-60_000) } }, false, false],
      [{ BoolIfExists: { 'aws:MultiFactorAuthPresent': false } }, true, true], [{ Bool: { 'aws:MultiFactorAuthPresent': false } }, true, false],
      [{ Null: { 'aws:TokenIssueTime': true } }, false, true],
    ]) {
      await only(Condition);
      for (const [user, refusal] of [...sessions.map((session) => [session, ended]), ['reader', permanent]]) {
        if (refusal) await assert.rejects(get('a/1', user), denied, JSON.stringify(Condition));
        else assert.equal(await get('a/1', user), 'a/1', JSON.stringify(Condition));
      }
    }
  } finally { await s3.run('DeleteBucketPolicy', { Bucket }); }
});

test('explains mistakes in the configuration of roles', () => {
  const create = (role) => () => createStaticAuthenticator({ keys: [users.owner].map(({ account, ...key }) => key), roles: [role] });
  create({ name: 'fine' })();
  for (const [role, message] of [
    [{ name: 'a b' }, /Invalid role name/u], [{}, /Invalid role name/u], [{ name: 'x', account: 'missing' }, /Role x names an unknown account/u],
    [{ name: 'x', maxSessionSeconds: 60 }, /maxSessionSeconds of role x must be between 3600 and 43200/u],
    [{ name: 'x', policy: {} }, /Invalid policy for role x/u], [{ name: 'x', trust: document(allow('sts:AssumeRole', '*')) }, /Invalid trust policy for role x/u],
  ]) assert.throws(create(role), message);
  assert.throws(() => createStaticAuthenticator({ keys: [catalog].map(({ account, ...key }) => key), roles: [{ name: 'x' }, { name: 'x' }] }), /Duplicate role/u);
  // It would stand for the policies of AWS in their ARNs.
  for (const id of ['aws', 'AWS']) assert.throws(() => createStaticAuthenticator({ accounts: [{ id }], keys: [{ ...catalog, account: id }] }), /belongs to the managed policies of AWS/u);
});
