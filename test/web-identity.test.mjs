import assert from 'node:assert/strict';
import { after, before, mock, test } from 'node:test';
import { TokenVerifier } from '../dist/index.js';
import { readToken } from '../dist/iam/web-identity.js';
import { Provider } from './support/provider.mjs';
import { errorCode, fails, startServer, users } from './support/server.mjs';

const allow = (Action, Resource, more = {}) => ({ Effect: 'Allow', Action, Resource, ...more });
const document = (...Statement) => ({ Version: '2012-10-17', Statement });
const [first, second] = [users.owner.account, users.other.account];
const provider = new Provider('https://id.example.test/realms/main');
const providerArn = (account = first) => `arn:aws:iam::${account}:oidc-provider/id.example.test/realms/main`;
const claim = (name) => `id.example.test/realms/main:${name}`;
const web = 'sts:AssumeRoleWithWebIdentity';
const trusting = (Condition, Action = web, Federated = providerArn()) => ({ Effect: 'Allow', Principal: { Federated }, Action, ...(Condition ? { Condition } : {}) });

let s3;
before(async () => {
  s3 = await startServer({ tokenVerifier: new TokenVerifier([provider.url], { fetch: provider.fetch }) }, { roles: [
    // Trusts the provider, although it comes from the configuration.
    { name: 'configured', account: first, grants: [{ bucket: 'lakehouse', actions: ['*'] }], trust: document(trusting({ StringEquals: { [claim('sub')]: 'user:configured' } })) },
  ] });
  await s3.run('CreateBucket', { Bucket: 'lakehouse' });
  for (const key of ['red/1', 'blue/1']) await s3.put('lakehouse', key, key);
  await iam('CreateOpenIDConnectProvider', { Url: provider.url, 'ClientIDList.member.1': 'lake', 'ClientIDList.member.2': 'app' });
});
after(async () => { mock.timers.reset(); await s3.stop(); assert.deepEqual(s3.errors, []); });

const element = (text, name) => new RegExp(`<${name}>([^<]*)</${name}>`, 'u').exec(text)?.[1];
const elements = (text, name) => [...text.matchAll(new RegExp(`<${name}>([^<]*)</${name}>`, 'gu'))].map((match) => match[1]);
const send = (service, Version, parameters, user) => s3.raw('POST', '/', {
  user, service, body: new URLSearchParams({ Version, ...parameters }).toString(), headers: { 'content-type': 'application/x-www-form-urlencoded' },
});
async function iam(Action, parameters, user = 'owner') {
  const { status, text } = await send('iam', '2010-05-08', { Action, ...parameters }, user);
  assert.equal(status, 200, text);
  return text;
}
const sts = (parameters, user = null) => send('sts', '2011-06-15', parameters, user);
const refused = async (code, status, answer) => {
  const { text, ...response } = await answer;
  assert.deepEqual([response.status, errorCode(text)], [status, code], text);
  return element(text, 'Message');
};
const list = (name, items) => Object.fromEntries(items.flatMap((item, index) => typeof item === 'string' ? [[`${name}.member.${index + 1}`, item]]
  : [[`${name}.member.${index + 1}.Key`, item[0]], [`${name}.member.${index + 1}.Value`, item[1]]]));

let counter = 0;
/** Creates a role, and returns its ARN. */
async function newRole(trust, policy = document(allow('s3:GetObject', '*')), { user = 'owner', account = first, tags = [] } = {}) {
  const RoleName = `role-${++counter}`;
  await iam('CreateRole', { RoleName, AssumeRolePolicyDocument: JSON.stringify(document(...[trust].flat())), ...list('Tags', tags) }, user);
  await iam('PutRolePolicy', { RoleName, PolicyName: 'own', PolicyDocument: JSON.stringify(policy) }, user);
  return `arn:aws:iam::${account}:role/${RoleName}`;
}
const ask = (RoleArn, WebIdentityToken, more = {}) => sts({ Action: 'AssumeRoleWithWebIdentity', RoleArn, RoleSessionName: 'job', WebIdentityToken, ...more });
async function session(answer) {
  const { status, text } = await answer;
  assert.equal(status, 200, text);
  const [accessKeyId, secretAccessKey, sessionToken] = ['AccessKeyId', 'SecretAccessKey', 'SessionToken'].map((name) => element(text, name));
  return { accessKeyId, secretAccessKey, sessionToken, text };
}
const get = (Key, user) => s3.run('GetObject', { Bucket: 'lakehouse', Key }, user).then(({ Body }) => Body.transformToString());
const denied = fails(403, 'AccessDenied');

test('a token of an identity provider gives a session of a role', async () => {
  const role = await newRole(trusting({ StringEquals: { [claim('aud')]: 'lake', [claim('sub')]: 'user:ana' } }), document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/red/*')));
  const ana = await session(ask(role, provider.token()));
  assert.equal(await get('red/1', ana), 'red/1');
  await assert.rejects(get('blue/1', ana), denied);
  assert.deepEqual(['SubjectFromWebIdentityToken', 'Provider', 'Audience', 'Arn'].map((name) => element(ana.text, name)),
    ['user:ana', provider.url, 'lake', `arn:aws:sts::${first}:assumed-role/${role.split('/')[1]}/job`]);
  const record = s3.records.findLast(({ operation }) => operation === 'AssumeRoleWithWebIdentity');
  assert.deepEqual([record.principal.type, record.principal.arn, record.principal.userId, record.accessKeyId], ['federated', providerArn(), 'user:ana', undefined]);

  // Others get nothing, whether the role exists or not.
  const message = await refused('AccessDenied', 403, ask(role, provider.token({ sub: 'user:bob' })));
  assert.equal(await refused('AccessDenied', 403, ask(role + 'x', provider.token({ sub: 'user:bob' }))), message.replace(role, role + 'x'));
  // A policy takes away from the session.
  const narrow = await session(ask(role, provider.token(), { Policy: JSON.stringify(document(allow('s3:ListBucket', '*'))), DurationSeconds: '900' }));
  await assert.rejects(get('red/1', narrow), denied);
  const managed = (name) => session(ask(role, provider.token(), { 'PolicyArns.member.1.arn': `arn:aws:iam::aws:policy/${name}` }));
  await assert.rejects(get('red/1', await managed('IAMReadOnlyAccess')), denied);
  assert.equal(await get('red/1', await managed('AmazonS3ReadOnlyAccess')), 'red/1');
  await refused('ValidationError', 400, ask(role, provider.token(), { 'PolicyArns.member.1.arn': 'arn:aws:iam::aws:policy/Missing' }));
  await refused('ValidationError', 400, ask(role, provider.token(), { DurationSeconds: '3601' }));
  await refused('ValidationError', 400, ask(role, provider.token(), { ProviderId: 'www.amazon.com' }));
  await refused('ValidationError', 400, sts({ Action: 'AssumeRoleWithWebIdentity', RoleArn: role, RoleSessionName: 'job' }));

  // Roles from the configuration can trust a provider as well.
  assert.equal(await get('blue/1', await session(ask(`arn:aws:iam::${first}:role/configured`, provider.token({ sub: 'user:configured' })))), 'blue/1');
});

test('a token has to come from the provider, for one of its audiences, and for now', async () => {
  const role = await newRole(trusting());
  const now = Math.floor(Date.now() / 1000);
  const strange = new Provider(provider.url);
  const [head, body, signature] = provider.token().split('.');
  const changed = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url')), sub: 'user:root' })).toString('base64url');
  for (const [reason, token] of Object.entries({
    'another key': strange.token(), 'another key with a known name': strange.token({}, { header: { kid: provider.keys[0].id } }),
    'changed claims': `${head}.${changed}.${signature}`, 'a wrong signature': `${head}.${body}.${signature.replace(/^.{8}/u, 'AAAAAAAA')}`, 'an empty signature': `${head}.${body}.`,
    'no signature': provider.token({}, { header: { alg: 'none' }, signature: 'AA' }), 'the public key as a shared secret': provider.confusedToken(),
    'an algorithm for another kind of key': provider.token({}, { header: { alg: 'ES256' } }), 'a critical extension': provider.token({}, { header: { crit: ['x'] } }),
    'an unknown issuer': provider.token({ iss: 'https://evil.example.test' }), 'a similar issuer': provider.token({ iss: provider.url + '/' }), 'an issuer without https': provider.token({ iss: provider.url.replace('https', 'http') }),
    'another audience': provider.token({ aud: 'other' }), 'another client': provider.token({ azp: 'other' }), 'a future date': provider.token({ nbf: now + 300 }),
    'no subject': provider.token({ sub: undefined }), 'no expiry': provider.token({ exp: undefined }), 'a text for a time': provider.token({ exp: String(now + 600) }), 'no audience': provider.token({ aud: [] }),
    'no claims': provider.token('[]'), 'no JSON': provider.token('{'), 'no token': 'hello', 'a wrong client': provider.token({ azp: 5 }),
  })) await assert.doesNotReject(refused('InvalidIdentityToken', 400, ask(role, token)), reason);
  await refused('ExpiredTokenException', 400, ask(role, provider.token({ exp: now - 61 })));
  // Clocks may differ a little. A token may have several audiences, and one that it was made for.
  await session(ask(role, provider.token() + '\n'));
  await session(ask(role, provider.token({ exp: now - 30, nbf: now + 30, aud: ['other', 'app'] })));
  assert.equal(element((await session(ask(role, provider.token({ aud: ['other'], azp: 'app' })))).text, 'Audience'), 'app');
  // The provider belongs to one account.
  await refused('InvalidIdentityToken', 400, ask(role.replace(first, second), provider.token()));
  // Trust in people and other providers does not count.
  for (const trust of [
    { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${first}:root` }, Action: 'sts:*' }, trusting(undefined, web, 'arn:aws:iam::111111111111:oidc-provider/id.example.test'), trusting(undefined, 'sts:AssumeRole'),
  ]) await refused('AccessDenied', 403, ask(await newRole(trust), provider.token()));
  await refused('AccessDenied', 403, sts({ Action: 'AssumeRole', RoleArn: role, RoleSessionName: 'job' }, 'reader'));
});

test('trust policies can look at each claim', async () => {
  const claims = { azp: 'app', email: 'ana@example.test', repository: 'team/lake', verified: true, level: 3, groups: ['red', 'blue'], nested: { a: 1 }, SUB: 'user:root', Aud: 'other' };
  for (const [condition, expected] of [
    // The audience is the client that the token was made for.
    [{ StringEquals: { [claim('aud')]: 'app', [claim('oaud')]: 'lake', [claim('azp')]: 'app' } }, true], [{ StringEquals: { [claim('aud')]: 'lake' } }, false],
    [{ StringLike: { [claim('repository')]: 'team/*' }, Bool: { [claim('verified')]: 'true' }, NumericGreaterThan: { [claim('level')]: '2' } }, true],
    [{ 'ForAnyValue:StringEquals': { [claim('groups')]: 'blue' } }, true], [{ 'ForAllValues:StringEquals': { [claim('groups')]: 'blue' } }, false],
    [{ Null: { [claim('nested')]: 'true', [claim('missing')]: 'true' } }, true], [{ StringEquals: { 'other.example.test:sub': 'user:ana' } }, false],
    // Another claim whose name differs in capital letters only does not count.
    [{ StringEquals: { [claim('sub')]: 'user:ana' } }, true], [{ StringEquals: { [claim('SUB')]: 'user:root' } }, false],
    [{ StringEquals: { 'sts:RoleSessionName': '${' + claim('sub') + '}' } }, false], [{ StringEquals: { constructor: 'x' } }, false],
  ]) {
    const { status } = await ask(await newRole(trusting(condition)), provider.token(claims));
    assert.equal(status, expected ? 200 : 403, JSON.stringify(condition));
  }
});

test('tokens can carry tags for policies', async () => {
  const policy = document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/${aws:PrincipalTag/team}/*'));
  const tags = (principal_tags, transitive_tag_keys) => ({ 'https://aws.amazon.com/tags': { principal_tags, ...(transitive_tag_keys ? { transitive_tag_keys } : {}) } });
  const role = await newRole(trusting(undefined, [web, 'sts:TagSession']), policy, { tags: [['Team', 'blue'], ['kept', 'yes']] });
  const untagged = await newRole(trusting(), policy);
  const red = await session(ask(role, provider.token(tags({ team: ['red'] }))));
  assert.equal(await get('red/1', red), 'red/1');
  await assert.rejects(get('blue/1', red), denied);
  assert.deepEqual(s3.records.at(-1).principal.tags, { kept: 'yes', team: 'red' });
  assert.equal(await get('blue/1', await session(ask(role, provider.token({ 'https://aws.amazon.com/tags/principal_tags/team': 'blue' })))), 'blue/1');
  // Tags need the permission sts:TagSession.
  assert.match(await refused('AccessDenied', 403, ask(untagged, provider.token(tags({ team: ['red'] })))), /sts:TagSession/u);
  await session(ask(untagged, provider.token()));
  const limited = await newRole([trusting(), trusting({
    StringEquals: { 'aws:RequestTag/team': ['red', 'blue'] }, 'ForAllValues:StringEquals': { 'aws:TagKeys': ['team', 'unit'], 'sts:TransitiveTagKeys': ['unit'] },
  }, 'sts:TagSession')], policy);
  await session(ask(limited, provider.token(tags({ team: ['red'], unit: ['1'] }, ['unit']))));
  for (const wrong of [tags({ team: ['green'] }), tags({ team: ['red'], more: ['1'] }), tags({ team: ['red'] }, ['team'])]) await refused('AccessDenied', 403, ask(limited, provider.token(wrong)));
  for (const wrong of [
    tags({ team: ['red', 'blue'] }), tags({ team: [] }), tags({ team: 5 }), tags('red'), tags({ team: ['red'] }, [5]), { 'https://aws.amazon.com/tags': 'red' }, { 'https://aws.amazon.com/tags': null },
  ]) await refused('InvalidIdentityToken', 400, ask(role, provider.token(wrong)));
  for (const wrong of [tags({ 'aws:team': ['red'] }), tags({ team: ['red'], Team: ['blue'] }), tags({ team: ['a*'] }), tags({ team: ['red'] }, ['unit'])]) {
    await refused('ValidationError', 400, ask(role, provider.token(wrong)));
  }
});

test('a token can name the source identity, which sessions of other roles keep', async () => {
  const named = (value) => provider.token({ 'https://aws.amazon.com/source_identity': value });
  const policy = document(allow('s3:GetObject', '*', { Condition: { StringEquals: { 'aws:SourceIdentity': 'ana@example.com' } } }), allow(['sts:AssumeRole', 'sts:SetSourceIdentity'], '*'));
  const role = await newRole(trusting({ StringLike: { 'sts:SourceIdentity': '*@example.com' } }, [web, 'sts:SetSourceIdentity']), policy);
  const ana = await session(ask(role, named('ana@example.com')));
  assert.equal(element(ana.text, 'SourceIdentity'), 'ana@example.com');
  assert.equal(await get('red/1', ana), 'red/1');
  await assert.rejects(get('red/1', await session(ask(role, named('bob@example.com')))), denied);
  // The role has to allow sts:SetSourceIdentity, and its trust policy can ask for one.
  assert.match(await refused('AccessDenied', 403, ask(await newRole(trusting()), named('ana@example.com'))), /sts:SetSourceIdentity/u);
  await refused('AccessDenied', 403, ask(role, provider.token()));
  await refused('AccessDenied', 403, ask(role, named('ana@other.test')));
  for (const wrong of ['a', 5, ['ana@example.com'], 'aws:ana', '']) await refused('InvalidIdentityToken', 400, ask(role, named(wrong)));
  // A session of another role keeps it.
  const next = await newRole({ Effect: 'Allow', Principal: { AWS: role }, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'] });
  const chained = await session(sts({ Action: 'AssumeRole', RoleArn: next, RoleSessionName: 'next' }, ana));
  assert.equal(element(chained.text, 'SourceIdentity'), 'ana@example.com');
  await refused('AccessDenied', 403, sts({ Action: 'AssumeRole', RoleArn: next, RoleSessionName: 'next', SourceIdentity: 'eve@example.com' }, ana));
});

test('sessions hand on their transitive tags', async () => {
  const everyone = { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${first}:root` }, Action: ['sts:AssumeRole', 'sts:TagSession'] };
  const policy = document(allow('s3:GetObject', 'arn:aws:s3:::lakehouse/${aws:PrincipalTag/team}/*'), allow(['sts:AssumeRole', 'sts:TagSession'], '*'));
  const [one, two] = [await newRole(everyone, policy), await newRole(everyone, policy, { tags: [['Team', 'blue']] })];
  const assume = (RoleArn, user, tags = [], keys = [], more = {}) => sts({ Action: 'AssumeRole', RoleArn, RoleSessionName: 'job', ...list('Tags', tags), ...list('TransitiveTagKeys', keys), ...more }, user);
  const start = await session(assume(one, 'owner', [['team', 'red'], ['unit', '1']], ['TEAM']));
  assert.equal(await get('red/1', start), 'red/1');
  const next = await session(assume(two, start, [['unit', '2']]));
  assert.equal(await get('red/1', next), 'red/1');
  assert.deepEqual(s3.records.at(-1).principal.tags, { team: 'red', unit: '2' });
  assert.equal(await get('red/1', await session(assume(two, next))), 'red/1');
  assert.match(await refused('ValidationError', 400, assume(two, next, [['Team', 'blue']])), /cannot be set/u);
  // Without a transitive tag, the tag of the role counts.
  assert.equal(await get('blue/1', await session(assume(two, await session(assume(one, 'owner', [['team', 'red']]))))), 'blue/1');
  // A policy can compare the tag of a role with the tag of the caller, or ask that the session has one.
  const same = { ...everyone, Principal: { AWS: '*' }, Condition: { StringEquals: { 'aws:ResourceTag/unit': '${aws:PrincipalTag/unit}' } } };
  const matching = await newRole(same, policy, { tags: [['unit', '1']] });
  await session(assume(matching, start));
  await refused('AccessDenied', 403, assume(matching, next));
  await refused('PackedPolicyTooLarge', 400, assume(one, 'owner', Array.from({ length: 30 }, (_, index) => [`key-${index}`, 'x'.repeat(256)])));
  await refused('PackedPolicyTooLarge', 400, assume(one, 'owner', Array.from({ length: 51 }, (_, index) => [`key-${index}`, 'x'])));

  // Users get sessions with tags, too.
  const { AccessKeyId: accessKeyId, SecretAccessKey: secretAccessKey } = await (async () => {
    await iam('CreateUser', { UserName: 'tagged', ...list('Tags', [['team', 'blue'], ['unit', '1']]) });
    await iam('PutUserPolicy', { UserName: 'tagged', PolicyName: 'own', PolicyDocument: JSON.stringify(document(...policy.Statement, allow('sts:GetFederationToken', '*'))) });
    const text = await iam('CreateAccessKey', { UserName: 'tagged' });
    return { AccessKeyId: element(text, 'AccessKeyId'), SecretAccessKey: element(text, 'SecretAccessKey') };
  })();
  const federate = (tags) => sts({ Action: 'GetFederationToken', Name: 'guest', Policy: JSON.stringify(policy), ...list('Tags', tags) }, { accessKeyId, secretAccessKey });
  assert.equal(await get('blue/1', await session(federate([]))), 'blue/1');
  assert.equal(await get('red/1', await session(federate([['team', 'red']]))), 'red/1');
  assert.deepEqual(s3.records.at(-1).principal.tags, { unit: '1', team: 'red' });
  await iam('PutUserPolicy', { UserName: 'tagged', PolicyName: 'own', PolicyDocument: JSON.stringify(document(allow('sts:GetFederationToken', '*'))) });
  await refused('AccessDenied', 403, federate([['team', 'red']]));
});

test('accounts manage their providers', async () => {
  const other = 'https://id.example.test/realms/main';
  const arn = providerArn(second);
  assert.equal(element(await iam('CreateOpenIDConnectProvider', { Url: other, ...list('ClientIDList', ['a', 'a']), ...list('ThumbprintList', ['a'.repeat(40)]), ...list('Tags', [['team', 'red']]) }, 'other'), 'OpenIDConnectProviderArn'), arn);
  await refused('EntityAlreadyExists', 409, send('iam', '2010-05-08', { Action: 'CreateOpenIDConnectProvider', Url: other }, 'other'));
  // Whoever runs the server says which providers it may ask for keys.
  for (const Url of ['https://10.0.0.1', 'https://id.example.test/realms/main/', 'http://id.example.test/realms/main', 'x']) {
    await refused('ValidationError', 400, send('iam', '2010-05-08', { Action: 'CreateOpenIDConnectProvider', Url }, 'other'));
  }
  const role = await newRole(trusting(undefined, web, arn), undefined, { user: 'other', account: second });
  await refused('InvalidIdentityToken', 400, ask(role, provider.token()));
  await iam('AddClientIDToOpenIDConnectProvider', { OpenIDConnectProviderArn: arn, ClientID: 'lake' }, 'other');
  const ana = await session(ask(role, provider.token()));
  const ready = () => sts({ Action: 'GetCallerIdentity' }, ana);
  assert.equal((await ready()).status, 200);
  await iam('RemoveClientIDFromOpenIDConnectProvider', { OpenIDConnectProviderArn: arn, ClientID: 'a' }, 'other');
  await iam('UpdateOpenIDConnectProviderThumbprint', { OpenIDConnectProviderArn: arn, ...list('ThumbprintList', ['B'.repeat(40)]) }, 'other');
  await iam('TagOpenIDConnectProvider', { OpenIDConnectProviderArn: arn, ...list('Tags', [['Team', 'blue'], ['unit', '1']]) }, 'other');
  await iam('UntagOpenIDConnectProvider', { OpenIDConnectProviderArn: arn, ...list('TagKeys', ['unit']) }, 'other');
  const text = await iam('GetOpenIDConnectProvider', { OpenIDConnectProviderArn: arn }, 'other');
  // Capital letters make a difference to the tags of a provider.
  assert.deepEqual([element(text, 'Url'), elements(text, 'member'), elements(text, 'Key'), elements(text, 'Value')],
    ['id.example.test/realms/main', ['lake', 'B'.repeat(40)], ['team', 'Team'], ['red', 'blue']]);
  assert.ok(!/secret/iu.test(text));
  assert.deepEqual(elements(await iam('ListOpenIDConnectProviders', {}, 'other'), 'Arn'), [arn]);
  assert.deepEqual(elements(await iam('ListOpenIDConnectProviderTags', { OpenIDConnectProviderArn: arn }, 'other'), 'Value').sort(), ['blue', 'red']);
  await refused('ValidationError', 400, send('iam', '2010-05-08', { Action: 'UpdateOpenIDConnectProviderThumbprint', OpenIDConnectProviderArn: arn, ...list('ThumbprintList', ['x']) }, 'other'));

  // Permissions for providers can depend on their tags.
  const manage = document(allow('iam:*OpenIDConnectProvider', '*', { Condition: { StringEquals: { 'aws:ResourceTag/Team': 'blue' } } }));
  await iam('CreateUser', { UserName: 'manager' }, 'other');
  await iam('PutUserPolicy', { UserName: 'manager', PolicyName: 'own', PolicyDocument: JSON.stringify(manage) }, 'other');
  const key = await iam('CreateAccessKey', { UserName: 'manager' }, 'other');
  const manager = { accessKeyId: element(key, 'AccessKeyId'), secretAccessKey: element(key, 'SecretAccessKey') };
  await refused('AccessDenied', 403, send('iam', '2010-05-08', { Action: 'DeleteOpenIDConnectProvider', OpenIDConnectProviderArn: providerArn() }, manager));
  await iam('DeleteOpenIDConnectProvider', { OpenIDConnectProviderArn: arn }, manager);
  // Its sessions end, and do not come back with a new provider of the same name.
  assert.equal((await ready()).status, 403);
  await refused('NoSuchEntity', 404, send('iam', '2010-05-08', { Action: 'GetOpenIDConnectProvider', OpenIDConnectProviderArn: arn }, 'other'));
  await iam('CreateOpenIDConnectProvider', { Url: other, ...list('ClientIDList', ['lake']) }, 'other');
  assert.equal((await ready()).status, 403);
});

test('a verifier follows the keys of its providers', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const fresh = new Provider('https://keys.example.test');
  const verifier = new TokenVerifier([fresh.url], { fetch: fresh.fetch });
  const verify = (token) => verifier.verify(readToken(token));
  const wrong = { code: 'InvalidIdentityToken' };
  // Tokens that arrive together wait for one answer.
  await Promise.all(Array.from({ length: 20 }, () => verify(fresh.token())));
  assert.equal(fresh.requests.length, 2);
  for (const algorithm of ['RS512', 'ES256', 'ES384', 'ES512']) {
    fresh.addKey(algorithm);
    t.mock.timers.tick(10_001);
    assert.equal((await verify(fresh.token())).sub, 'user:ana', algorithm);
    await assert.rejects(verify(fresh.token({}, { signature: 'AAAA' })), wrong);
  }
  await verify(fresh.token({}, { key: fresh.keys[0], header: { kid: undefined } }));

  // Forged tokens do not make the server send a request each.
  const strange = new Provider(fresh.url);
  t.mock.timers.tick(10_001);
  fresh.requests.length = 0;
  for (let index = 0; index < 50; index++) await assert.rejects(verify(strange.token()), wrong);
  assert.equal(fresh.requests.length, 2);

  // A key that is gone counts for an hour at most, and without an answer for a day.
  const [old] = fresh.keys.splice(0, 1);
  await verify(fresh.token({}, { key: old }));
  t.mock.timers.tick(3_600_001);
  await assert.rejects(verify(fresh.token({}, { key: old })), wrong);
  fresh.answers['/keys'] = new Error('down');
  t.mock.timers.tick(3_600_001 * 20);
  await verify(fresh.token());
  t.mock.timers.tick(3_600_001 * 4);
  await assert.rejects(verify(fresh.token()), { code: 'IDPCommunicationError' });
  // The next request after a failure waits a moment.
  delete fresh.answers['/keys'];
  await assert.rejects(verify(fresh.token()), { code: 'IDPCommunicationError' });
  t.mock.timers.tick(10_001);
  await verify(fresh.token());
});

test('a verifier takes only complete answers of the right provider', async () => {
  const discovery = '/.well-known/openid-configuration';
  const [weak, extra] = [new Provider('https://id.example.test'), new Provider('https://id.example.test')];
  weak.keys = [];
  weak.addKey('RS256', { modulusLength: 1024 });
  const jwk = (key) => key.publicKey.export({ format: 'jwk' });
  for (const [path, answer, reason] of [
    [discovery, { issuer: 'https://other.example.test', jwks_uri: 'https://id.example.test/keys' }, /calls itself "https:\/\/other\.example\.test"/u],
    [discovery, { issuer: 'https://id.example.test', jwks_uri: 'http://id.example.test/keys' }, /where its keys are/u], [discovery, { issuer: 'https://id.example.test' }, /where its keys are/u],
    [discovery, new Response('', { status: 500 }), /answered 500/u], [discovery, new Response('<html>'), /usable answer/u], [discovery, [], /JSON object/u],
    [discovery, new TypeError('fetch failed', { cause: Object.assign(new Error('x'), { code: 'ECONNREFUSED' }) }), /usable answer \(ECONNREFUSED\)/u],
    ['/keys', new Response(new Uint8Array(600_000).fill(32)), /usable answer/u], ['/keys', { keys: 'x' }, /no keys/u],
    ['/keys', { keys: [null, { kty: 'x' }, { kty: 'oct', k: 'AAAA' }, { ...jwk(extra.keys[0]), use: 'enc' }, jwk(weak.keys[0])] }, /no keys/u],
  ]) {
    const broken = new Provider('https://id.example.test');
    broken.answers[path] = answer;
    const verifier = new TokenVerifier([broken.url], { fetch: broken.fetch });
    await assert.rejects(verifier.verify(readToken(broken.token())), (error) => error.code === 'IDPCommunicationError' && reason.test(error.message), String(reason));
  }
  for (const url of ['http://id.example.test', 'https://', 'https://a.test/?x=1', 'https://a.test/#x', 'https://user@a.test', 'id.example.test', '*']) assert.throws(() => new TokenVerifier([url]), TypeError, url);
  // The URL counts as it is, with a slash at its end.
  const slash = new Provider('https://id.example.test/');
  await new TokenVerifier([slash.url], { fetch: slash.fetch }).verify(readToken(slash.token()));
});
