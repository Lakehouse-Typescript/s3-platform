import assert from 'node:assert/strict';
import { readFile, stat } from 'node:fs/promises';
import { createServer, request } from 'node:https';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { createS3RequestHandler, createStaticAuthenticator, FileObjectStore } from '../dist/index.js';
import { errorCode, fails, startServer, users } from './support/server.mjs';
import { sign } from './support/signer.mjs';

const allow = (Action, Resource, more = {}) => ({ Effect: 'Allow', Action, Resource, ...more });
const document = (...Statement) => JSON.stringify({ Version: '2012-10-17', Statement });
const trusting = (...AWS) => document({ Effect: 'Allow', Principal: { AWS }, Action: 'sts:AssumeRole' });
const first = users.owner.account;
const arn = (resource, account = first) => `arn:aws:iam::${account}:${resource}`;
const aws = (name) => `arn:aws:iam::aws:policy/${name}`;
const readEverything = document(allow('s3:GetObject', '*'));

let s3;
before(async () => {
  s3 = await startServer();
  await s3.run('CreateBucket', { Bucket: 'lakehouse' });
  await s3.put('lakehouse', 'a', 'content');
});
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const elements = (text, name) => [...text.matchAll(new RegExp(`<${name}>([^<]*)</${name}>`, 'gu'))].map((match) => match[1]);
const element = (text, name) => elements(text, name)[0];
const send = (Action, parameters = {}, user = 'owner', { service = 'iam', version = '2010-05-08', server = s3, ...options } = {}) => server.raw('POST', '/', {
  user, service, body: new URLSearchParams({ Action, Version: version, ...parameters }).toString(), headers: { 'content-type': 'application/x-www-form-urlencoded' }, ...options,
});
async function iam(action, parameters, user, options) {
  const { status, text } = await send(action, parameters, user, options);
  assert.equal(status, 200, text);
  assert.ok(text.startsWith(`<?xml version="1.0" encoding="UTF-8"?>\n<${action}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">`), text);
  return text;
}
const refused = async (code, status, action, parameters, user, options) => {
  const { text, ...answer } = await send(action, parameters, user, options);
  assert.deepEqual([answer.status, errorCode(text)], [status, code], `${action} ${text}`);
  return element(text, 'Message');
};
const get = (user, Key = 'a') => s3.run('GetObject', { Bucket: 'lakehouse', Key }, user).then(({ Body }) => Body.transformToString());
const denied = fails(403, 'AccessDenied');

let counter = 0;
const unique = (name) => `${name}-${++counter}`;
/** Creates a user, and returns the access key together with the name. */
async function newUser({ name = unique('user'), policy, account = 'owner', ...parameters } = {}) {
  await iam('CreateUser', { UserName: name, ...parameters }, account);
  if (policy) await iam('PutUserPolicy', { UserName: name, PolicyName: 'own', PolicyDocument: policy }, account);
  return { name, ...await newKey(name, account) };
}
async function newKey(UserName, account) {
  const text = await iam('CreateAccessKey', UserName === undefined ? {} : { UserName }, account);
  return { accessKeyId: element(text, 'AccessKeyId'), secretAccessKey: element(text, 'SecretAccessKey') };
}
async function assume(RoleArn, user, more = {}) {
  const { status, text } = await send('AssumeRole', { RoleArn, RoleSessionName: 'job', ...more }, user, { service: 'sts', version: '2011-06-15' });
  assert.equal(status, 200, text);
  const [accessKeyId, secretAccessKey, sessionToken] = ['AccessKeyId', 'SecretAccessKey', 'SessionToken'].map((name) => element(text, name));
  return { accessKeyId, secretAccessKey, sessionToken };
}

test('a user gets keys and permissions, and changes count from the next request on', async () => {
  const user = await newUser();
  assert.match(user.accessKeyId, /^AKIA[A-Z2-7]{16}$/u);
  assert.equal(user.secretAccessKey.length, 40);
  await assert.rejects(get(user), denied);
  await iam('PutUserPolicy', { UserName: user.name, PolicyName: 'read', PolicyDocument: readEverything });
  assert.equal(await get(user), 'content');
  await iam('PutUserPolicy', { UserName: user.name, PolicyName: 'read', PolicyDocument: document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/b')) });
  await assert.rejects(get(user), denied);
  await iam('AttachUserPolicy', { UserName: user.name, PolicyArn: aws('AmazonS3ReadOnlyAccess') });
  assert.equal(await get(user), 'content');
  await assert.rejects(s3.put('lakehouse', 'b', '', {}, user), denied);

  await iam('UpdateAccessKey', { UserName: user.name, AccessKeyId: user.accessKeyId, Status: 'Inactive' });
  await assert.rejects(get(user), fails(403, 'InvalidAccessKeyId'));
  assert.deepEqual(elements(await iam('ListAccessKeys', { UserName: user.name }), 'Status'), ['Inactive']);
  await iam('UpdateAccessKey', { UserName: user.name, AccessKeyId: user.accessKeyId, Status: 'Active' });
  assert.equal(await get(user), 'content');

  assert.match(await refused('DeleteConflict', 409, 'DeleteUser', { UserName: user.name }), /access keys/u);
  await iam('DeleteAccessKey', { UserName: user.name, AccessKeyId: user.accessKeyId });
  await assert.rejects(get(user), fails(403, 'InvalidAccessKeyId'));
  await refused('NoSuchEntity', 404, 'DeleteAccessKey', { UserName: user.name, AccessKeyId: user.accessKeyId });
  assert.match(await refused('DeleteConflict', 409, 'DeleteUser', { UserName: user.name }), /delete policies/u);
  await iam('DeleteUserPolicy', { UserName: user.name, PolicyName: 'read' });
  assert.match(await refused('DeleteConflict', 409, 'DeleteUser', { UserName: user.name }), /detach/u);
  await iam('DetachUserPolicy', { UserName: user.name, PolicyArn: aws('AmazonS3ReadOnlyAccess') });
  await iam('DeleteUser', { UserName: user.name });
  await refused('NoSuchEntity', 404, 'GetUser', { UserName: user.name });
});

test('users describe themselves, and policies come back as they were', async () => {
  const text = await iam('CreateUser', { UserName: 'Ana', Path: '/team/', 'Tags.member.1.Key': 'unit', 'Tags.member.1.Value': 'research' });
  assert.match(text, new RegExp('<CreateUserResult><User><Path>/team/</Path><UserName>Ana</UserName><UserId>AIDA[A-Z2-7]{17}</UserId>' +
    `<Arn>${arn('user/team/Ana')}</Arn><CreateDate>[-0-9]+T[:0-9]+Z</CreateDate>` +
    '<Tags><member><Key>unit</Key><Value>research</Value></member></Tags></User></CreateUserResult><ResponseMetadata><RequestId>\\w+</RequestId></ResponseMetadata></CreateUserResponse>$', 'u'));
  const policy = document(allow('s3:GetObject', 'arn:aws:s3:::é/*'));
  await iam('PutUserPolicy', { UserName: 'ana', PolicyName: 'p', PolicyDocument: policy });
  const found = await iam('GetUserPolicy', { UserName: 'ana', PolicyName: 'p' });
  assert.deepEqual([element(found, 'UserName'), decodeURIComponent(element(found, 'PolicyDocument'))], ['Ana', policy]);

  const key = await newKey('ana');
  await iam('PutUserPolicy', { UserName: 'ana', PolicyName: 'p', PolicyDocument: document(allow('iam:GetUser', 'arn:aws:iam::*:user/team/${aws:username}')) });
  const id = element(text, 'UserId');
  assert.deepEqual(elements(await iam('GetUser', {}, key), 'UserId'), [id]);
  assert.equal(element(await iam('GetUser', { UserName: 'ANA' }, key), 'UserId'), id);
  const caller = await send('GetCallerIdentity', {}, key, { service: 'sts', version: '2011-06-15' });
  assert.deepEqual([element(caller.text, 'Arn'), element(caller.text, 'UserId')], [arn('user/team/Ana'), id]);
  // The root of an account, and users that the server is configured with, are no records of the API.
  assert.equal(element(await iam('GetUser'), 'Arn'), arn('root'));
  await refused('AccessDenied', 403, 'GetUser', {}, 'nobody');
  await refused('NoSuchEntity', 404, 'GetUser', { UserName: 'nobody' });
});

test('names are unique whatever their capital letters', async () => {
  const [name, other] = [unique('Name'), unique('other')];
  const kinds = [
    ['User', {}, 'NewUserName', { AccessKeyId: undefined }], ['Group', {}, 'NewGroupName'], ['Role', { AssumeRolePolicyDocument: trusting(arn('root')) }],
    ['Policy', { PolicyDocument: readEverything }],
  ];
  for (const [kind, more, newName] of kinds) {
    const parameter = kind + 'Name';
    const created = await iam('Create' + kind, { [parameter]: name, ...more });
    assert.equal(element(created, 'Path'), '/');
    await refused('EntityAlreadyExists', 409, 'Create' + kind, { [parameter]: name.toLowerCase(), Path: '/x/', ...more });
    if (!newName) continue;
    await iam('Create' + kind, { [parameter]: other });
    await refused('EntityAlreadyExists', 409, 'Update' + kind, { [parameter]: other, [newName]: name.toUpperCase() });
    await iam('Update' + kind, { [parameter]: name, [newName]: name.toUpperCase(), NewPath: '/moved/' });
    const found = await iam('Get' + kind, { [parameter]: name });
    assert.equal(element(found, 'Arn'), arn(`${kind.toLowerCase()}/moved/${name.toUpperCase()}`));
    assert.equal(element(found, kind + 'Id'), element(created, kind + 'Id'));
    await iam('Delete' + kind, { [parameter]: name });
    await refused('NoSuchEntity', 404, 'Delete' + kind, { [parameter]: name });
  }
  // The configuration of the server comes first.
  await refused('EntityAlreadyExists', 409, 'CreateUser', { UserName: 'Nobody', Path: '/x/' });
  await refused('EntityAlreadyExists', 409, 'UpdateUser', { UserName: other, NewUserName: 'nobody' });
  await iam('CreateUser', { UserName: 'nobody' }, 'other');
});

test('lists come in order and in parts', async () => {
  const names = ['Bee', 'ant', 'Cat', 'dog'];
  for (const [index, UserName] of names.entries()) await iam('CreateUser', { UserName, Path: index < 3 ? '/list/' : '/list/pets/' });
  const list = async (parameters) => {
    const [found, pages] = [[], []];
    for (let Marker; ;) {
      const text = await iam('ListUsers', { ...parameters, ...(Marker ? { Marker } : {}) });
      found.push(...elements(text, 'UserName'));
      pages.push(elements(text, 'UserName').length);
      Marker = element(text, 'Marker');
      assert.equal(element(text, 'IsTruncated'), String(Marker !== undefined));
      if (!Marker) return [found, pages];
    }
  };
  assert.deepEqual(await list({ PathPrefix: '/list/' }), [['ant', 'Bee', 'Cat', 'dog'], [4]]);
  assert.deepEqual(await list({ PathPrefix: '/list/', MaxItems: 3 }), [['ant', 'Bee', 'Cat', 'dog'], [3, 1]]);
  assert.deepEqual(await list({ PathPrefix: '/list/pets' }), [['dog'], [1]]);
  assert.deepEqual(await list({ PathPrefix: '/nothing/' }), [[], [0]]);
  await refused('ValidationError', 400, 'ListUsers', { MaxItems: 1001 });
  await refused('ValidationError', 400, 'ListUsers', { PathPrefix: 'list' });
  // Two policies can have one name, if one of them comes from AWS.
  await iam('CreatePolicy', { PolicyName: 'IAMFullAccess', PolicyDocument: readEverything });
  const arns = [];
  for (let Marker; ;) {
    const text = await iam('ListPolicies', { MaxItems: 1, ...(Marker ? { Marker } : {}) });
    arns.push(element(text, 'Arn'));
    if (!(Marker = element(text, 'Marker'))) break;
  }
  assert.deepEqual(arns.filter((item) => item.endsWith('/IAMFullAccess')), [arn('policy/IAMFullAccess'), aws('IAMFullAccess')]);
});

test('members of a group have its permissions', async () => {
  const [GroupName, user] = [unique('group'), await newUser({ Path: '/a/' })];
  const id = element(await iam('CreateGroup', { GroupName, Path: '/teams/' }), 'GroupId');
  assert.match(id, /^AGPA[A-Z2-7]{17}$/u);
  await iam('PutGroupPolicy', { GroupName, PolicyName: 'read', PolicyDocument: readEverything });
  await assert.rejects(get(user), denied);
  const membership = { GroupName, UserName: user.name };
  await iam('AddUserToGroup', membership);
  await iam('AddUserToGroup', membership);
  assert.equal(await get(user), 'content');
  assert.deepEqual(elements(await iam('GetGroup', { GroupName }), 'UserName'), [user.name]);
  assert.deepEqual(elements(await iam('ListGroupsForUser', { UserName: user.name }), 'GroupId'), [id]);
  await iam('UpdateUser', { UserName: user.name, NewUserName: user.name + 'x' });
  assert.equal(await get(user), 'content');
  assert.match(await refused('DeleteConflict', 409, 'DeleteGroup', { GroupName }), /remove users/u);
  await iam('DeleteAccessKey', { UserName: user.name + 'x', AccessKeyId: user.accessKeyId });
  assert.match(await refused('DeleteConflict', 409, 'DeleteUser', { UserName: user.name + 'x' }), /groups/u);
  await iam('RemoveUserFromGroup', { GroupName, UserName: user.name + 'x' });
  await refused('NoSuchEntity', 404, 'RemoveUserFromGroup', { GroupName, UserName: user.name + 'x' });
  await refused('DeleteConflict', 409, 'DeleteGroup', { GroupName });
  assert.deepEqual(elements(await iam('ListGroupPolicies', { GroupName }), 'member'), ['read']);
  await iam('DeleteGroupPolicy', { GroupName, PolicyName: 'read' });
  await iam('DeleteGroup', { GroupName });
  assert.ok(!elements(await iam('ListGroups', { PathPrefix: '/teams/' }), 'GroupName').includes(GroupName));
});

test('a managed policy has versions, one of which counts', async () => {
  const user = await newUser();
  const text = await iam('CreatePolicy', { PolicyName: 'shared', Path: '/data/', Description: 'R&D', PolicyDocument: readEverything, 'Tags.member.1.Key': 'a', 'Tags.member.1.Value': 'b' });
  const PolicyArn = arn('policy/data/shared');
  assert.deepEqual(['Arn', 'DefaultVersionId', 'AttachmentCount', 'Description', 'Key'].map((name) => element(text, name)), [PolicyArn, 'v1', '0', 'R&amp;D', 'a']);
  const GroupName = unique('group');
  await iam('CreateGroup', { GroupName });
  await iam('CreateRole', { RoleName: 'holder', AssumeRolePolicyDocument: trusting(arn('root')) });
  await iam('AttachUserPolicy', { UserName: user.name, PolicyArn });
  await iam('AttachUserPolicy', { UserName: user.name, PolicyArn });
  await iam('AttachGroupPolicy', { GroupName, PolicyArn });
  await iam('AttachRolePolicy', { RoleName: 'holder', PolicyArn });
  assert.equal(await get(user), 'content');
  assert.equal(element(await iam('GetPolicy', { PolicyArn }), 'AttachmentCount'), '3');
  const entities = await iam('ListEntitiesForPolicy', { PolicyArn });
  assert.deepEqual([element(entities, 'UserName'), element(entities, 'GroupName'), element(entities, 'RoleName')], [user.name, GroupName, 'holder']);
  assert.deepEqual(elements(await iam('ListEntitiesForPolicy', { PolicyArn, EntityFilter: 'Role' }), 'UserName'), []);
  const attached = await iam('ListAttachedUserPolicies', { UserName: user.name });
  assert.deepEqual([elements(attached, 'PolicyName'), elements(attached, 'PolicyArn')], [['shared'], [PolicyArn]]);
  assert.deepEqual(elements(await iam('ListPolicies', { Scope: 'Local', OnlyAttached: 'true' }), 'PolicyName'), ['shared']);

  await iam('CreatePolicyVersion', { PolicyArn, PolicyDocument: document(allow('s3:PutObject', '*')) });
  assert.equal(await get(user), 'content');
  await iam('SetDefaultPolicyVersion', { PolicyArn, VersionId: 'v2' });
  await assert.rejects(get(user), denied);
  assert.equal(element(await iam('CreatePolicyVersion', { PolicyArn, PolicyDocument: readEverything, SetAsDefault: 'true' }), 'VersionId'), 'v3');
  assert.equal(await get(user), 'content');
  for (const VersionId of ['v4', 'v5']) await iam('CreatePolicyVersion', { PolicyArn, PolicyDocument: readEverything }).then((answer) => assert.equal(element(answer, 'VersionId'), VersionId));
  await refused('LimitExceeded', 409, 'CreatePolicyVersion', { PolicyArn, PolicyDocument: readEverything });
  await refused('DeleteConflict', 409, 'DeletePolicyVersion', { PolicyArn, VersionId: 'v3' });
  await refused('NoSuchEntity', 404, 'DeletePolicyVersion', { PolicyArn, VersionId: 'v9' });
  assert.match(await refused('DeleteConflict', 409, 'DeletePolicy', { PolicyArn }), /detach/u);
  await iam('DetachUserPolicy', { UserName: user.name, PolicyArn });
  await refused('NoSuchEntity', 404, 'DetachUserPolicy', { UserName: user.name, PolicyArn });
  await iam('DetachGroupPolicy', { GroupName, PolicyArn });
  await iam('DetachRolePolicy', { RoleName: 'holder', PolicyArn });
  assert.match(await refused('DeleteConflict', 409, 'DeletePolicy', { PolicyArn }), /versions/u);
  for (const VersionId of ['v1', 'v2', 'v4', 'v5']) await iam('DeletePolicyVersion', { PolicyArn, VersionId });
  assert.deepEqual(elements(await iam('ListPolicyVersions', { PolicyArn }), 'VersionId'), ['v3']);
  assert.equal(decodeURIComponent(element(await iam('GetPolicyVersion', { PolicyArn, VersionId: 'v3' }), 'Document')), readEverything);
  await iam('DeletePolicy', { PolicyArn });
  await refused('NoSuchEntity', 404, 'GetPolicy', { PolicyArn });
  await refused('NoSuchEntity', 404, 'AttachUserPolicy', { UserName: user.name, PolicyArn });

  // Those of AWS are the same for all.
  const version = await iam('GetPolicyVersion', { PolicyArn: aws('AmazonS3FullAccess'), VersionId: 'v1' });
  assert.deepEqual(JSON.parse(decodeURIComponent(element(version, 'Document'))).Statement, [allow('s3:*', '*')]);
  assert.equal(element(await iam('GetPolicy', { PolicyArn: aws('AmazonS3FullAccess') }), 'DefaultVersionId'), 'v1');
  await refused('NoSuchEntity', 404, 'DeletePolicy', { PolicyArn: aws('AmazonS3FullAccess') });
});

test('a role acts for whoever it trusts, until it changes', async () => {
  const user = await newUser();
  const RoleName = unique('role');
  const RoleArn = arn(`role/jobs/${RoleName}`);
  const text = await iam('CreateRole', {
    RoleName, Path: '/jobs/', AssumeRolePolicyDocument: trusting(arn(`user/${user.name}`)), Description: 'Runs jobs', MaxSessionDuration: 7200,
    'Tags.member.1.Key': 'unit', 'Tags.member.1.Value': 'a',
  });
  assert.deepEqual(['Arn', 'Description', 'MaxSessionDuration', 'Value'].map((name) => element(text, name)), [RoleArn, 'Runs jobs', '7200', 'a']);
  assert.equal(decodeURIComponent(element(text, 'AssumeRolePolicyDocument')), trusting(arn(`user/${user.name}`)));
  const session = await assume(RoleArn, user, { DurationSeconds: 7200 });
  await assert.rejects(get(session), denied);
  await iam('PutRolePolicy', { RoleName, PolicyName: 'read', PolicyDocument: document(allow('s3:GetObject', '*', { Condition: { StringLike: { 'aws:PrincipalTag/constructor': '*' } } })) });
  await assert.rejects(get(session), denied);
  // The tags of the role are those of its sessions.
  await iam('PutRolePolicy', { RoleName, PolicyName: 'read', PolicyDocument: document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/${aws:PrincipalTag/unit}')) });
  assert.equal(await get(session), 'content');
  await iam('TagRole', { RoleName, 'Tags.member.1.Key': 'Unit', 'Tags.member.1.Value': 'b' });
  await assert.rejects(get(session), denied);
  await iam('TagRole', { RoleName, 'Tags.member.1.Key': 'unit', 'Tags.member.1.Value': 'a' });
  assert.deepEqual(elements(await iam('ListRoleTags', { RoleName }), 'Key'), ['unit']);
  assert.equal(await get(session), 'content');

  await iam('UpdateRole', { RoleName, MaxSessionDuration: 3600, Description: '' });
  await refused('ValidationError', 400, 'AssumeRole', { RoleArn, RoleSessionName: 'job', DurationSeconds: 7200 }, user, { service: 'sts', version: '2011-06-15' });
  await iam('UpdateAssumeRolePolicy', { RoleName, PolicyDocument: trusting(arn('user/reader')) });
  await refused('AccessDenied', 403, 'AssumeRole', { RoleArn, RoleSessionName: 'job' }, user, { service: 'sts', version: '2011-06-15' });
  assert.equal(await get(session), 'content');
  await iam('DeleteRolePolicy', { RoleName, PolicyName: 'read' });
  await iam('DeleteRole', { RoleName });
  await assert.rejects(get(session), fails(400, 'InvalidToken'));
  // A new role with the same name does not bring back the sessions of the old one.
  await iam('CreateRole', { RoleName, Path: '/jobs/', AssumeRolePolicyDocument: trusting(arn(`user/${user.name}`)) });
  await iam('AttachRolePolicy', { RoleName, PolicyArn: aws('AmazonS3FullAccess') });
  await assert.rejects(get(session), fails(400, 'InvalidToken'));
  const next = await assume(RoleArn, user);
  assert.equal(await get(next), 'content');
  // Sessions end with the key that they came from.
  await iam('UpdateAccessKey', { UserName: user.name, AccessKeyId: user.accessKeyId, Status: 'Inactive' });
  await assert.rejects(get(next), fails(400, 'InvalidToken'));
  assert.ok(elements(await iam('ListRoles', { PathPrefix: '/jobs' }), 'RoleName').includes(RoleName));
});

test('a permissions boundary limits what the policies of a user give, but not what a bucket gives to the user', async () => {
  const readOnly = aws('AmazonS3ReadOnlyAccess');
  const user = await newUser({ policy: document(allow('s3:*', '*')), PermissionsBoundary: readOnly });
  assert.equal(await get(user), 'content');
  await assert.rejects(s3.put('lakehouse', 'b', 'x', {}, user), denied);
  assert.equal(element(await iam('GetUser', { UserName: user.name }), 'PermissionsBoundaryArn'), readOnly);
  assert.equal(element(await iam('GetUser', { UserName: user.name }), 'PermissionsBoundaryType'), 'PermissionsBoundaryPolicy');
  // Its own policies allow everything, but not as far as IAM.
  await refused('AccessDenied', 403, 'GetUser', {}, user);
  assert.equal(element(await iam('ListUsers'), 'PermissionsBoundaryArn'), undefined);
  assert.equal(element(await iam('GetPolicy', { PolicyArn: readOnly }), 'PermissionsBoundaryUsageCount'), '1');

  const Bucket = unique('boundaries');
  await s3.run('CreateBucket', { Bucket });
  const grant = (Principal, Action = 's3:PutObject') => s3.run('PutBucketPolicy', { Bucket, Policy: document({ Effect: 'Allow', Principal, Action, Resource: `arn:aws:s3:::${Bucket}/*` }) });
  await grant({ AWS: arn(`user/${user.name}`) });
  await s3.put(Bucket, 'mine', 'x', {}, user);
  // For the account, the policies of the user decide, and with them the boundary.
  await grant({ AWS: first });
  await assert.rejects(s3.put(Bucket, 'mine', 'x', {}, user), denied);

  // A denial in a boundary counts for whatever gives the permission.
  const created = await iam('CreatePolicy', { PolicyName: unique('edge'), PolicyDocument: document(allow('s3:*', '*'), { Effect: 'Deny', Action: 's3:GetObject', Resource: `arn:aws:s3:::${Bucket}/*` }) });
  const edge = element(created, 'Arn');
  await iam('PutUserPermissionsBoundary', { UserName: user.name, PermissionsBoundary: edge });
  await s3.put('lakehouse', 'b', 'x', {}, user);
  await grant({ AWS: arn(`user/${user.name}`) }, 's3:GetObject');
  await assert.rejects(s3.get(Bucket, 'mine', {}, user), denied);
  assert.equal(element(await iam('GetPolicy', { PolicyArn: readOnly }), 'PermissionsBoundaryUsageCount'), '0');
  await refused('DeleteConflict', 409, 'DeletePolicy', { PolicyArn: edge });
  const entities = (PolicyUsageFilter) => iam('ListEntitiesForPolicy', { PolicyArn: edge, ...PolicyUsageFilter ? { PolicyUsageFilter } : {} }).then((text) => elements(text, 'UserName'));
  assert.deepEqual([await entities(), await entities('PermissionsBoundary'), await entities('PermissionsPolicy')], [[user.name], [user.name], []]);
  const policies = (parameters) => iam('ListPolicies', { Scope: 'Local', ...parameters }).then((text) => elements(text, 'Arn'));
  assert.ok((await policies({})).includes(edge));
  assert.deepEqual([(await policies({ PolicyUsageFilter: 'PermissionsBoundary' })).includes(edge), (await policies({ PolicyUsageFilter: 'PermissionsPolicy' })).includes(edge)], [true, false]);
  assert.equal((await policies({ OnlyAttached: 'true' })).includes(edge), false);
  await refused('ValidationError', 400, 'ListPolicies', { PolicyUsageFilter: 'Boundary' });
  await iam('DeleteUserPermissionsBoundary', { UserName: user.name });
  assert.equal((await s3.get(Bucket, 'mine', {}, user)).bytes.toString(), 'x');
  assert.equal(element(await iam('GetUser', { UserName: user.name }), 'PermissionsBoundaryArn'), undefined);
  await iam('DeletePolicy', { PolicyArn: edge });
  await s3.run('DeleteBucketPolicy', { Bucket });
});

test('a permissions boundary limits the sessions of a role, also what a bucket gives to the role', async () => {
  const caller = await newUser({ policy: document(allow('sts:AssumeRole', '*')) });
  const RoleName = unique('role');
  const RoleArn = arn(`role/${RoleName}`);
  const created = await iam('CreateRole', { RoleName, AssumeRolePolicyDocument: trusting(arn(`user/${caller.name}`)), PermissionsBoundary: aws('AmazonS3ReadOnlyAccess') });
  assert.equal(element(created, 'PermissionsBoundaryArn'), aws('AmazonS3ReadOnlyAccess'));
  await iam('AttachRolePolicy', { RoleName, PolicyArn: aws('AmazonS3FullAccess') });
  const session = await assume(RoleArn, caller);
  assert.equal(await get(session), 'content');
  await assert.rejects(s3.put('lakehouse', 'c', 'x', {}, session), denied);

  const Bucket = unique('boundaries');
  await s3.run('CreateBucket', { Bucket });
  const grant = (AWS) => s3.run('PutBucketPolicy', { Bucket, Policy: document({ Effect: 'Allow', Principal: { AWS }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${Bucket}/*` }) });
  await grant(RoleArn);
  await assert.rejects(s3.put(Bucket, 'x', 'x', {}, session), denied);
  // What a bucket gives to the session itself goes past the boundary.
  await grant(`arn:aws:sts::${first}:assumed-role/${RoleName}/job`);
  await s3.put(Bucket, 'x', 'x', {}, session);

  await iam('DeleteRolePermissionsBoundary', { RoleName });
  await grant(RoleArn);
  await s3.put(Bucket, 'y', 'x', {}, session);
  await s3.put('lakehouse', 'c', 'x', {}, session);
  await iam('PutRolePermissionsBoundary', { RoleName, PermissionsBoundary: aws('AmazonS3ReadOnlyAccess') });
  await assert.rejects(s3.put('lakehouse', 'c', 'x', {}, session), denied);
  assert.equal(element(await iam('GetRole', { RoleName }), 'PermissionsBoundaryArn'), aws('AmazonS3ReadOnlyAccess'));
  assert.equal(element(await iam('ListRoles'), 'PermissionsBoundaryArn'), undefined);
  await s3.run('DeleteBucketPolicy', { Bucket });
});

test('an administrator can be made to give every new user a boundary', async () => {
  const boundary = aws('AmazonS3ReadOnlyAccess');
  const bounded = { Condition: { StringEquals: { 'iam:PermissionsBoundary': boundary } } };
  const admin = await newUser({ policy: document(
    allow(['iam:CreateUser', 'iam:PutUserPermissionsBoundary', 'iam:PutUserPolicy', 'iam:AttachUserPolicy'], '*', bounded),
    allow(['iam:DeleteUserPermissionsBoundary', 'iam:GetUser'], '*'),
    { Effect: 'Deny', Action: 'iam:DeleteUserPermissionsBoundary', Resource: '*', ...bounded },
  ) });
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('free') }, admin);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('free'), PermissionsBoundary: aws('AdministratorAccess') }, admin);
  const name = unique('bounded');
  await iam('CreateUser', { UserName: name, PermissionsBoundary: boundary }, admin);
  await iam('PutUserPolicy', { UserName: name, PolicyName: 'all', PolicyDocument: document(allow('*', '*')) }, admin);
  await refused('AccessDenied', 403, 'DeleteUserPermissionsBoundary', { UserName: name }, admin);
  await refused('AccessDenied', 403, 'PutUserPermissionsBoundary', { UserName: name, PermissionsBoundary: aws('AdministratorAccess') }, admin);
  // A user without a boundary is beyond reach for policies.
  const other = unique('other');
  await iam('CreateUser', { UserName: other });
  await refused('AccessDenied', 403, 'PutUserPolicy', { UserName: other, PolicyName: 'all', PolicyDocument: document(allow('*', '*')) }, admin);
  // Only the boundary that the user has counts, not one that a call names besides.
  await refused('ValidationError', 400, 'PutUserPolicy', { UserName: other, PolicyName: 'all', PolicyDocument: document(allow('*', '*')), PermissionsBoundary: boundary }, admin);
  await iam('PutUserPermissionsBoundary', { UserName: other, PermissionsBoundary: boundary }, admin);
  await iam('AttachUserPolicy', { UserName: other, PolicyArn: aws('AdministratorAccess') }, admin);
  const key = await newKey(other);
  await assert.rejects(s3.put('lakehouse', 'd', 'x', {}, key), denied);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('x') }, key);
});

test('the root of an account has keys as well', async () => {
  const key = await newKey(undefined, 'other');
  assert.equal(element(await iam('GetUser', {}, key), 'Arn'), arn('root', users.other.account));
  const text = await iam('ListAccessKeys', {}, key);
  assert.deepEqual([elements(text, 'AccessKeyId'), elements(text, 'UserName')], [[key.accessKeyId], []]);
  assert.equal(element(await iam('GetAccountSummary', {}, key), 'AccountAccessKeysPresent'), undefined);
  assert.match(await iam('GetAccountSummary', {}, key), /<entry><key>AccountAccessKeysPresent<\/key><value>1<\/value><\/entry>/u);
  await iam('DeleteAccessKey', { AccessKeyId: key.accessKeyId }, key);
  await refused('InvalidClientTokenId', 403, 'GetUser', {}, key);
  // A user of the configuration has the keys in the configuration only.
  await refused('AccessDenied', 403, 'CreateAccessKey', {}, 'nobody');
});

test('users manage what their policies allow', async () => {
  const [name, target] = [unique('manager'), unique('target')];
  const manager = await newUser({ name, policy: document(
    allow('iam:*AccessKey*', 'arn:aws:iam::*:user/${aws:username}'),
    allow(['iam:CreateUser', 'iam:GetUser', 'iam:UpdateUser'], arn('user/team/*')),
    allow('iam:AttachUserPolicy', '*', { Condition: { ArnEquals: { 'iam:PolicyARN': aws('AmazonS3ReadOnlyAccess') } } }),
    allow(['iam:CreateUser', 'iam:TagUser'], '*', { Condition: { StringEquals: { 'aws:RequestTag/unit': 'a' }, 'ForAllValues:StringEquals': { 'aws:TagKeys': ['unit'] } } }),
    allow('iam:DeleteUser', '*', { Condition: { StringEquals: { 'aws:ResourceTag/unit': 'a' } } }),
  ) });
  const tagged = (value) => ({ 'Tags.member.1.Key': 'unit', 'Tags.member.1.Value': value });
  const key = await newKey(undefined, manager);
  assert.equal(elements(await iam('ListAccessKeys', { UserName: name }, manager), 'member').length, 0);
  await iam('DeleteAccessKey', { AccessKeyId: key.accessKeyId }, manager);
  await iam('CreateUser', { UserName: target, Path: '/team/' }, manager);
  await refused('AccessDenied', 403, 'CreateAccessKey', { UserName: target }, manager);
  assert.match(await refused('AccessDenied', 403, 'UpdateUser', { UserName: target, NewPath: '/' }, manager),
    new RegExp(`^User: ${arn(`user/${name}`)} is not authorized to perform: iam:UpdateUser on resource: ${arn(`user/${target}`)}$`, 'u'));
  await iam('UpdateUser', { UserName: target, NewPath: '/team/new/' }, manager);
  await iam('AttachUserPolicy', { UserName: target, PolicyArn: aws('AmazonS3ReadOnlyAccess') }, manager);
  await refused('AccessDenied', 403, 'AttachUserPolicy', { UserName: target, PolicyArn: aws('AdministratorAccess') }, manager);
  await refused('AccessDenied', 403, 'ListUsers', {}, manager);
  await refused('AccessDenied', 403, 'GetUser', { UserName: unique('missing') }, manager);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('x') }, manager);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('x'), ...tagged('b') }, manager);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('x'), ...tagged('a'), 'Tags.member.2.Key': 'y' }, manager);
  const mine = unique('mine');
  await iam('CreateUser', { UserName: mine, ...tagged('a') }, manager);
  await refused('AccessDenied', 403, 'DeleteUser', { UserName: target }, manager);
  await iam('DeleteUser', { UserName: mine }, manager);
});

test('making something with tags needs the permission to tag it', async () => {
  const tagged = { 'Tags.member.1.Key': 'unit', 'Tags.member.1.Value': 'a' };
  const calls = [
    ['CreateUser', 'TagUser', () => ({ UserName: unique('user') })], ['CreateRole', 'TagRole', () => ({ RoleName: unique('role'), AssumeRolePolicyDocument: trusting(arn('user/reader')) })],
    ['CreatePolicy', 'TagPolicy', () => ({ PolicyName: unique('policy'), PolicyDocument: readEverything })],
  ];
  const [creator, tagger] = [await newUser({ policy: document(allow('iam:Create*', '*')) }), await newUser({ policy: document(allow(['iam:Create*', 'iam:Tag*'], '*')) })];
  for (const [create, tag, parameters] of calls) {
    await iam(create, parameters(), creator);
    assert.match(await refused('AccessDenied', 403, create, { ...parameters(), ...tagged }, creator), new RegExp(`is not authorized to perform: iam:${tag} on resource`, 'u'));
    await iam(create, { ...parameters(), ...tagged }, tagger);
  }
  // The same goes for a bucket.
  const [plain, both] = [await newUser({ policy: document(allow('s3:CreateBucket', '*')) }),
    await newUser({ policy: document(allow('s3:CreateBucket', '*'), allow('s3:TagResource', '*', { Condition: { StringEquals: { 'aws:RequestTag/unit': 'a' }, 'ForAllValues:StringEquals': { 'aws:TagKeys': 'unit' } } })) })];
  const createBucket = (user, ...Tags) => s3.run('CreateBucket', { Bucket: unique('tagged-bucket'), ...(Tags.length ? { CreateBucketConfiguration: { Tags } } : {}) }, user);
  await createBucket(plain);
  const unit = { Key: 'unit', Value: 'a' };
  for (const [user, ...tags] of [[plain, unit], [both, { ...unit, Value: 'b' }], [both, unit, { Key: 'x', Value: 'y' }]]) await assert.rejects(createBucket(user, ...tags), denied);
  await createBucket(both, unit);
  // This server allows no provider, which the caller learns only with the permission.
  const provider = { Url: 'https://issuer.test', ...tagged };
  assert.match(await refused('AccessDenied', 403, 'CreateOpenIDConnectProvider', provider, creator), /iam:TagOpenIDConnectProvider/u);
  await refused('ValidationError', 400, 'CreateOpenIDConnectProvider', provider, tagger);
});

test('sessions of roles can manage users, other sessions cannot', async () => {
  const RoleName = unique('role');
  await iam('CreateRole', { RoleName, AssumeRolePolicyDocument: trusting(arn('user/reader')) });
  await iam('AttachRolePolicy', { RoleName, PolicyArn: aws('IAMFullAccess') });
  const session = await assume(arn(`role/${RoleName}`), 'reader');
  await iam('CreateUser', { UserName: unique('user') }, session);
  await refused('ValidationError', 400, 'CreateAccessKey', {}, session);
  const narrow = await assume(arn(`role/${RoleName}`), 'reader', { Policy: document(allow('iam:List*', '*')) });
  await iam('ListUsers', {}, narrow);
  await refused('AccessDenied', 403, 'CreateUser', { UserName: unique('user') }, narrow);
  const { text } = await send('GetSessionToken', {}, 'owner', { service: 'sts', version: '2011-06-15' });
  const own = { accessKeyId: element(text, 'AccessKeyId'), secretAccessKey: element(text, 'SecretAccessKey'), sessionToken: element(text, 'SessionToken') };
  assert.equal(await get(own), 'content');
  await refused('InvalidClientTokenId', 403, 'CreateAccessKey', {}, own);
});

test('accounts do not see each other', async () => {
  const [mine, theirs] = [await newUser(), await newUser({ account: 'other', policy: document(allow('*', '*')) })];
  await refused('NoSuchEntity', 404, 'GetUser', { UserName: mine.name }, theirs);
  await refused('NoSuchEntity', 404, 'CreateAccessKey', { UserName: theirs.name });
  assert.ok(!elements(await iam('ListUsers', {}, theirs), 'UserName').includes(mine.name));
  await assert.rejects(get(theirs), denied);
  // A bucket policy can let the user in.
  await s3.run('PutBucketPolicy', { Bucket: 'lakehouse', Policy: JSON.stringify({ Version: '2012-10-17', Statement: [
    { Effect: 'Allow', Principal: { AWS: arn(`user/${theirs.name}`, users.other.account) }, Action: 's3:GetObject', Resource: 'arn:aws:s3:::lakehouse/*' }] }) });
  assert.equal(await get(theirs), 'content');
  await s3.run('DeleteBucketPolicy', { Bucket: 'lakehouse' });
});

test('what a call asks for has to make sense', async () => {
  const UserName = unique('user');
  await iam('CreateUser', { UserName });
  const roleArn = arn('root');
  for (const [code, status, action, parameters] of [
    ['ValidationError', 400, 'CreateUser', {}],
    ['ValidationError', 400, 'CreateUser', { UserName: 'a/b' }],
    ['ValidationError', 400, 'CreateUser', { UserName: 'x', Path: 'team' }],
    ['ValidationError', 400, 'CreateUser', { UserName: 'x', 'Tags.member.1.Key': 'aws:a', 'Tags.member.1.Value': '' }],
    ['ValidationError', 400, 'CreateUser', { UserName: 'x', 'Tags.member.1.Key': 'a', 'Tags.member.2.Key': 'A' }],
    ['ValidationError', 400, 'CreateUser', { UserName: 'x', 'Tags.member.2.Key': 'a' }],
    ['NoSuchEntity', 404, 'CreateUser', { UserName: 'x', PermissionsBoundary: aws('Missing') }],
    ['ValidationError', 400, 'CreateRole', { RoleName: 'x', AssumeRolePolicyDocument: trusting(roleArn), PermissionsBoundary: 'boundary' }],
    ['ValidationError', 400, 'PutUserPermissionsBoundary', { UserName }],
    ['NoSuchEntity', 404, 'PutRolePermissionsBoundary', { RoleName: 'missing', PermissionsBoundary: aws('AmazonS3ReadOnlyAccess') }],
    ['ValidationError', 400, 'ListEntitiesForPolicy', { PolicyArn: aws('AmazonS3ReadOnlyAccess'), PolicyUsageFilter: 'Boundary' }],
    ['MalformedPolicyDocument', 400, 'PutUserPolicy', { UserName, PolicyName: 'p', PolicyDocument: '{' }],
    ['MalformedPolicyDocument', 400, 'PutUserPolicy', { UserName, PolicyName: 'p', PolicyDocument: trusting(roleArn) }],
    ['MalformedPolicyDocument', 400, 'CreateRole', { RoleName: 'x', AssumeRolePolicyDocument: readEverything }],
    ['ValidationError', 400, 'CreateRole', { RoleName: 'x', AssumeRolePolicyDocument: trusting(roleArn), MaxSessionDuration: 60 }],
    ['LimitExceeded', 409, 'PutUserPolicy', { UserName, PolicyName: 'p', PolicyDocument: document(allow('s3:*', 'arn:aws:s3:::' + 'a'.repeat(2048))) }],
    ['ValidationError', 400, 'UpdateAccessKey', { UserName, AccessKeyId: 'A'.repeat(20), Status: 'Expired' }],
    ['NoSuchEntity', 404, 'UpdateAccessKey', { UserName, AccessKeyId: 'A'.repeat(20), Status: 'Active' }],
    ['NoSuchEntity', 404, 'GetUserPolicy', { UserName, PolicyName: 'missing' }],
    ['NoSuchEntity', 404, 'AttachUserPolicy', { UserName, PolicyArn: aws('Missing') }],
    ['InvalidAction', 400, 'CreateLoginProfile', { UserName, Password: 'x' }],
    ['InvalidAction', 400, 'constructor', {}],
  ]) await refused(code, status, action, parameters);
  await refused('InvalidAction', 400, 'GetUser', {}, 'owner', { version: '2011-06-15', service: 'sts' });
  await newKey(UserName);
  await newKey(UserName);
  await refused('LimitExceeded', 409, 'CreateAccessKey', { UserName });
  // White space does not count, and all policies of a user count together.
  await iam('PutUserPolicy', { UserName, PolicyName: 'p', PolicyDocument: readEverything + ' '.repeat(5000) });
  await refused('LimitExceeded', 409, 'PutUserPolicy', { UserName, PolicyName: 'q', PolicyDocument: document(allow('s3:*', 'arn:aws:s3:::' + 'a'.repeat(1900))) });
  await iam('PutUserPolicy', { UserName, PolicyName: 'p', PolicyDocument: document(allow('s3:*', 'arn:aws:s3:::' + 'a'.repeat(1900))) });
});

test('tags can be changed, and tools find nothing where nothing exists', async () => {
  const UserName = unique('user');
  await iam('CreateUser', { UserName, Tags: '' });
  await iam('TagUser', { UserName, 'Tags.member.1.Key': 'a', 'Tags.member.1.Value': '1', 'Tags.member.2.Key': 'b', 'Tags.member.2.Value': '2' });
  await iam('UntagUser', { UserName, 'TagKeys.member.1': 'A', 'TagKeys.member.2': 'c' });
  const text = await iam('ListUserTags', { UserName });
  assert.deepEqual([elements(text, 'Key'), elements(text, 'Value')], [['b'], ['2']]);
  const many = Object.fromEntries(Array.from({ length: 50 }, (_, index) => [`Tags.member.${index + 1}.Key`, `k${index}`]));
  await refused('LimitExceeded', 409, 'TagUser', { UserName, ...many });
  await iam('CreatePolicy', { PolicyName: 'tagged', PolicyDocument: readEverything });
  await iam('TagPolicy', { PolicyArn: arn('policy/tagged'), 'Tags.member.1.Key': 'a', 'Tags.member.1.Value': '1' });
  assert.deepEqual(elements(await iam('ListPolicyTags', { PolicyArn: arn('policy/tagged') }), 'Key'), ['a']);
  await iam('CreateRole', { RoleName: 'bare', AssumeRolePolicyDocument: trusting(arn('root')) });
  for (const [action, parameters] of [
    ['ListAccountAliases'], ['ListOpenIDConnectProviders'], ['ListVirtualMFADevices'], ['ListInstanceProfilesForRole', { RoleName: 'bare' }],
    ['ListMFADevices', { UserName }], ['ListServiceSpecificCredentials', { UserName }], ['ListSigningCertificates', { UserName }], ['ListSSHPublicKeys', { UserName }],
  ]) assert.ok(!(await iam(action, parameters)).includes('<member>'));
  for (const action of ['GetLoginProfile', 'DeleteLoginProfile']) await refused('NoSuchEntity', 404, action, { UserName });
});

test('every process sees a change, and none is lost', async () => {
  const directory = join(s3.directory, 'data');
  const store = await FileObjectStore.open({ directory });
  try {
    const { identities, resolveCredential } = createStaticAuthenticator([{ accessKeyId: 'KEY', secretAccessKey: 'secret-key-1234567890' }], { store });
    // Both change the same document at the same time.
    const names = Array.from({ length: 40 }, () => unique('both'));
    const { accounts } = s3;
    const theirs = createStaticAuthenticator({ accounts: [{ id: first }], keys: [{ accessKeyId: 'KEY', secretAccessKey: 'secret-key-1234567890', account: first }] }, { store });
    const record = (name) => ({ name, path: '/', id: name, createdAt: 1, tags: {}, policies: [], attached: [], keys: [{ id: 'K' + name, secret: 's', active: true, createdAt: 1 }] });
    await Promise.all(names.map((name, index) => index % 2 ? iam('CreateUser', { UserName: name })
      : theirs.identities.change(first, (account) => { account.users.add(record(name)); })));
    const found = elements(await iam('ListUsers', { MaxItems: 1000 }), 'UserName');
    assert.deepEqual(names.filter((name) => !found.includes(name)), []);
    assert.equal(theirs.resolveCredential('K' + names[0]).principal.arn, arn(`user/${names[0]}`));
    // A policy from an earlier version may have a condition key that is no longer known. The rest of it still counts.
    const [keeper, older] = [unique('older'), document(allow('s3:GetObject', '*'), allow('s3:PutObject', '*', { Condition: { Bool: { 's3:BucketKeyEnabled': 'true' } } }))];
    await theirs.identities.change(first, (account) => { account.users.add({ ...record(keeper), policies: [{ name: 'own', document: older }] }); });
    const { accessKeyId, secretAccessKey } = await newKey(keeper);
    assert.equal(await get({ accessKeyId, secretAccessKey }), 'content');
    await assert.rejects(s3.put('lakehouse', 'b', '', {}, { accessKeyId, secretAccessKey }), denied);
    // An account that is no longer configured cannot be used.
    assert.ok(accounts.byId(first));
    assert.equal(resolveCredential('K' + names[0]), undefined);
    assert.equal(identities.credential('missing'), undefined);
    await assert.rejects(theirs.identities.change(first, () => { throw new Error('no'); }), /no/u);
  } finally { await store.close(); }
  if (process.platform !== 'win32') assert.equal((await stat(join(directory, 'metadata.sqlite'))).mode & 0o077, 0);
});

test('a server need not offer this', async () => {
  const server = await startServer({ identities: undefined });
  try { assert.match(await refused('InvalidAction', 400, 'ListUsers', {}, 'owner', { server }), /does not manage users/u); }
  finally { await server.stop(); }
});

test('without encryption, the signature has to cover the form', async () => {
  const headers = { 'content-type': 'application/x-www-form-urlencoded', 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' };
  assert.match(await refused('AccessDenied', 403, 'ListUsers', {}, 'owner', { headers }), /must sign their body/u);
  await refused('AccessDenied', 403, 'ListUsers', {}, null);
  const [cert, key] = await Promise.all(['cert', 'key'].map((name) => readFile(new URL(`./fixtures/localhost-test-${name}.pem`, import.meta.url))));
  const { identities, resolveCredential } = createStaticAuthenticator([users.owner].map(({ account, ...credential }) => credential), { store: s3.store });
  const server = createServer({ cert, key }, createS3RequestHandler({ store: s3.store, region: 'us-east-1', identities, resolveCredential }));
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  try {
    const body = 'Action=ListAccountAliases&Version=2010-05-08';
    const { headers: signed } = sign({ method: 'POST', path: '/', headers: { host: 'localhost', ...headers }, credentials: users.owner, service: 'iam' });
    const options = { port: server.address().port, host: '127.0.0.1', servername: 'localhost', ca: cert, method: 'POST', path: '/', headers: signed };
    const status = await new Promise((resolve, reject) => {
      request(options, (response) => { response.resume(); resolve(response.statusCode); }).on('error', reject).end(body);
    });
    assert.equal(status, 200);
  } finally { await new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); }); }
});
