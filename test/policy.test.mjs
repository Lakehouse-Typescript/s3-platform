import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aclAllows, allUsers, authenticatedUsers, cannedAcl, isPublicAcl } from '../dist/iam/acl.js';
import { compileArn, compilePattern, expandPattern, MatchingBudget, matchesArn, matchesPattern, overlaps } from '../dist/iam/pattern.js';
import { evaluatePolicies, isPublicPolicy, normalizeAddress, parsePolicy } from '../dist/iam/policy.js';
import { accountDirectory, anonymous, rootPrincipal } from '../dist/iam/principal.js';
import { createAccount, createStaticAuthenticator, grantStatements } from '../dist/iam/static.js';

const [first, second] = ['111111111111', '222222222222'].map((id) => createAccount({ id }));
const user = (account, name) => ({ type: 'user', account, name, arn: `arn:aws:iam::${account.id}:user/${name}`, userId: 'ID', policies: [] });
const ana = user(first, 'ana');
const policy = (...Statement) => parsePolicy({ Version: '2012-10-17', Statement }, { kind: 'bucket', bucket: 'b' });
const identity = (...Statement) => parsePolicy({ Version: '2012-10-17', Statement }, { kind: 'identity' });
const evaluate = (document, { principal = ana, action = 's3:GetObject', resource = 'arn:aws:s3:::b/key', keys = {} } = {}) =>
  evaluatePolicies([document], { principal, action, resource, condition: (name) => keys[name] === undefined ? undefined : [keys[name]].flat() });
const allowing = (Condition, more = {}) => identity({ Effect: 'Allow', Action: 's3:*', Resource: '*', Condition, ...more });
const refused = (code, message) => (error) => error.code === code && message.test(error.message);

test('matches wildcards without exponential backtracking', () => {
  const matches = (pattern, value) => matchesPattern(compilePattern(pattern), value);
  for (const [pattern, value, expected] of [
    ['*', '', true], ['*', 'anything/at all', true], ['a*', 'abc', true], ['a*c', 'abcbc', true], ['a*c', 'abcb', false], ['a?c', 'abc', true],
    ['a?c', 'ac', false], ['', '', true], ['', 'a', false], ['**a**', 'bab', true], ['s3:Get*', 's3:GetObject', true],
  ]) assert.equal(matches(pattern, value), expected, `${pattern} ${value}`);
  const started = performance.now();
  assert.equal(matches('*a'.repeat(200) + 'b', 'a'.repeat(5000)), false);
  assert.ok(performance.now() - started < 2000);
  assert.ok(overlaps('a*c', 'ab?') && overlaps('*', '') && !overlaps('a*', 'b*') && !overlaps('abc', 'ab'));
});

test('variables cost no more time than other text', () => {
  const [ana, root] = ['${a}', '${' + ' '.repeat(19_000) + 'a}'];
  const started = performance.now();
  for (const value of [ana.repeat(4000), ana.repeat(4000) + ':', root, ':'.repeat(15_000), '${'.repeat(9000)]) {
    for (const operator of ['ArnLike', 'StringLike']) {
      parsePolicy({ Version: '2012-10-17', Statement: { Effect: 'Allow', Action: 's3:*', Resource: '*', Condition: { [operator]: { 'aws:PrincipalArn': value } } } }, { kind: 'identity' });
    }
  }
  assert.ok(performance.now() - started < 500);
  // A colon in a variable does not end a part of an ARN, and one in a value always does.
  const matches = (pattern, value) => matchesArn(compileArn(pattern, true), value, (name) => ({ 'aws:username': 'ana' })[name], new MatchingBudget());
  assert.ok(matches("arn:aws:iam::${aws:x, '1:2'}:user/${aws:username}", 'arn:aws:iam::1:2:user/ana') === false);
  assert.ok(matches("arn:aws:iam::${aws:x, '1'}:user/${aws:username}", 'arn:aws:iam::1:user/ana'));
  assert.ok(matches('arn:aws:s3:::*', 'arn:aws:s3:::${a:b}') && !matches('arn:aws:*:::x', 'arn:aws:${a:b}:::x'));
});

test('a policy that takes too much work refuses the request', () => {
  const slow = (Condition) => evaluate(allowing(Condition), { keys: { 'aws:useragent': 'a'.repeat(60_000) } });
  const started = performance.now();
  assert.throws(() => slow({ StringLike: { 'aws:UserAgent': '*' + 'a'.repeat(18_000) + 'b' } }), refused('AccessDenied', /too complex/u));
  assert.throws(() => slow({ StringLike: { 'aws:UserAgent': Array.from({ length: 1000 }, (_, index) => `*${index}b`) } }), refused('AccessDenied', /too complex/u));
  // More text than there is to compare with cannot match, so it is not even put together.
  assert.equal(slow({ StringLike: { 'aws:PrincipalArn': '${aws:UserAgent}'.repeat(1000) } }), 'none');
  assert.equal(slow({ StringEquals: { 'aws:UserAgent': '${aws:UserAgent}'.repeat(1000) } }), 'none');
  assert.equal(slow({ StringEquals: { 'aws:UserAgent': '${aws:UserAgent}' } }), 'allow');
  assert.ok(performance.now() - started < 500);
});

test('policy variables are literal text', () => {
  const pattern = compilePattern('home/${aws:username}/${*}', { variables: true });
  const resolve = (name) => ({ 'aws:username': '*' })[name];
  assert.equal(matchesPattern(pattern, 'home/*/*', resolve), true);
  assert.equal(matchesPattern(pattern, 'home/ana/x', resolve), false);
  assert.equal(matchesPattern(pattern, 'home/ana/x'), false);
  assert.equal(matchesPattern(compilePattern("${aws:x, 'none'}/*", { variables: true }), 'none/1', () => undefined), true);
  for (const [text, name, fallback] of [["${ aws:x ,'a, b' }", 'aws:x', 'a, b'], ['${aws:x, none}', 'aws:x, none'], ["${,''}", '', ''], ["${a, 'b'c'}", "a, 'b'c'"]]) {
    assert.deepEqual(compilePattern(text, { variables: true }).tokens, [{ name, ...(fallback === undefined ? {} : { fallback }) }]);
  }
  assert.equal(expandPattern(compilePattern('${aws:username}-?*', { variables: true }), () => 'ana', 9, new MatchingBudget()), 'ana-?*');
  assert.equal(expandPattern(compilePattern('${aws:username}-?*', { variables: true }), () => 'ana', 4, new MatchingBudget()), undefined);
  assert.equal(expandPattern(compilePattern('plain')), 'plain');
  // Policies from before 2012 have no variables.
  assert.equal(matchesPattern(compilePattern('${aws:username}'), '${aws:username}'), true);
});

test('a denial wins over any allowance, and nothing is allowed by default', () => {
  const allow = { Effect: 'Allow', Action: 's3:*', Resource: '*' };
  assert.equal(evaluate(identity(allow)), 'allow');
  assert.equal(evaluate(identity(allow, { Effect: 'Deny', Action: 's3:getobject', Resource: 'arn:aws:s3:::b/k*' })), 'deny');
  assert.equal(evaluate(identity({ Effect: 'Deny', Action: 's3:PutObject', Resource: '*' })), 'none');
  assert.equal(evaluate(identity({ Effect: 'Allow', NotAction: 's3:Delete*', NotResource: 'arn:aws:s3:::b/secret*' })), 'allow');
  assert.equal(evaluate(identity({ Effect: 'Allow', NotAction: 's3:Get*', Resource: '*' })), 'none');
  assert.equal(evaluate(identity({ Effect: 'Allow', Action: 's3:*', NotResource: 'arn:aws:s3:::b/k*' })), 'none');
});

test('bucket policies name people, accounts and services', () => {
  const to = (Principal, Effect = 'Allow') => policy({ Effect, Principal, Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' });
  const root = rootPrincipal(first);
  const cases = [
    ['*', ana, 'allow'], [{ AWS: '*' }, anonymous, 'allow'], [{ AWS: ana.arn }, ana, 'allow'], [{ AWS: ana.arn }, user(first, 'bob'), 'none'],
    [{ AWS: first.id }, root, 'allow'], [{ AWS: first.id }, ana, 'delegate'], [{ AWS: `arn:aws:iam::${first.id}:root` }, ana, 'delegate'],
    [{ AWS: second.id }, ana, 'none'], [{ CanonicalUser: first.canonicalId }, root, 'allow'], [{ CanonicalUser: first.canonicalId }, ana, 'delegate'],
    [{ Service: 'logging.s3.amazonaws.com' }, { type: 'service', arn: 'logging.s3.amazonaws.com', userId: '', policies: [] }, 'allow'],
    [{ Service: 'logging.s3.amazonaws.com' }, ana, 'none'], [{ Federated: 'provider' }, ana, 'none'], [{ AWS: [second.id, ana.arn] }, ana, 'allow'],
    [{ AWS: 'arn:aws:iam::111111111111:role/job' }, { ...ana, type: 'session', arn: 'x', roleArn: 'arn:aws:iam::111111111111:role/job' }, 'allow'],
  ];
  for (const [principal, caller, expected] of cases) assert.equal(evaluate(to(principal), { principal: caller }), expected, JSON.stringify(principal));
  assert.equal(evaluate(to({ AWS: first.id }, 'Deny')), 'deny');
  const except = policy({ Effect: 'Deny', NotPrincipal: { AWS: ana.arn }, Action: 's3:*', Resource: ['arn:aws:s3:::b', 'arn:aws:s3:::b/*'] });
  assert.equal(evaluate(except), 'none');
  assert.equal(evaluate(except, { principal: anonymous }), 'deny');
  // An exception for an account is only one for its root, and one for a role is none for its sessions.
  const job = 'arn:aws:iam::111111111111:role/job';
  const session = { ...ana, type: 'session', arn: 'arn:aws:sts::111111111111:assumed-role/job/one', roleArn: job };
  const unless = (AWS, principal) => evaluate(policy({ Effect: 'Deny', NotPrincipal: { AWS }, Action: 's3:*', Resource: 'arn:aws:s3:::b/*' }), { principal });
  for (const [names, caller, expected] of [
    [[ana.arn, first.id], ana, 'none'], [[ana.arn, first.id], user(first, 'bob'), 'deny'], [[ana.arn, first.id], root, 'none'], [[ana.arn], root, 'deny'],
    [[job, first.id], session, 'deny'], [[session.arn, job, first.id], session, 'none'], ['*', anonymous, 'none'],
  ]) assert.equal(unless(names, caller), expected, `${names} for ${caller.arn}`);
  assert.equal(evaluate(policy({ Effect: 'Deny', NotPrincipal: { CanonicalUser: first.canonicalId }, Action: 's3:*', Resource: 'arn:aws:s3:::b/*' })), 'deny');
  const logs = { type: 'service', arn: 'logging.s3.amazonaws.com', userId: '', policies: [] };
  assert.equal(evaluate(policy({ Effect: 'Deny', NotPrincipal: { Service: logs.arn }, Action: 's3:*', Resource: 'arn:aws:s3:::b/*' }), { principal: logs }), 'none');
});

test('conditions compare text, numbers, dates, addresses and booleans', () => {
  const holds = (Condition, keys) => evaluate(allowing(Condition), { keys }) === 'allow';
  for (const [condition, keys, expected] of [
    [{ StringEquals: { 'aws:UserAgent': 'a' } }, { 'aws:useragent': 'a' }, true], [{ StringEquals: { 'aws:UserAgent': ['b', 'a'] } }, { 'aws:useragent': 'a' }, true],
    [{ StringEquals: { 'aws:UserAgent': 'a*' } }, { 'aws:useragent': 'ab' }, false], [{ StringLike: { 'aws:UserAgent': 'a*' } }, { 'aws:useragent': 'ab' }, true],
    [{ StringNotEquals: { 'aws:UserAgent': 'a' } }, {}, true], [{ StringEquals: { 'aws:UserAgent': 'a' } }, {}, false],
    [{ StringEqualsIfExists: { 'aws:UserAgent': 'a' } }, {}, true], [{ StringEqualsIfExists: { 'aws:UserAgent': 'a' } }, { 'aws:useragent': 'b' }, false],
    [{ StringEqualsIgnoreCase: { 'aws:UserAgent': 'AB' } }, { 'aws:useragent': 'ab' }, true], [{ StringNotLike: { 'aws:UserAgent': 'a*' } }, { 'aws:useragent': 'ab' }, false],
    [{ NumericLessThanEquals: { 's3:max-keys': 10 } }, { 's3:max-keys': '10' }, true], [{ NumericGreaterThan: { 's3:max-keys': '10' } }, { 's3:max-keys': '10' }, false],
    [{ NumericLessThan: { 's3:max-keys': 10 } }, { 's3:max-keys': 'x' }, false], [{ NumericNotEquals: { 's3:max-keys': 10 } }, { 's3:max-keys': '9' }, true],
    [{ DateLessThan: { 'aws:CurrentTime': '2030-01-01T00:00:00Z' } }, { 'aws:currenttime': '2026-01-01T00:00:00Z' }, true],
    [{ DateGreaterThanEquals: { 'aws:EpochTime': 100 } }, { 'aws:epochtime': '99' }, false], [{ DateEquals: { 'aws:EpochTime': 'never' } }, { 'aws:epochtime': '99' }, false],
    [{ Bool: { 'aws:SecureTransport': false } }, { 'aws:securetransport': 'false' }, true], [{ Null: { 'aws:Referer': true } }, {}, true],
    [{ Null: { 'aws:Referer': 'false' } }, {}, false], [{ IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }, { 'aws:sourceip': '10.9.8.7' }, true],
    [{ IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }, { 'aws:sourceip': '::ffff:10.9.8.7' }, true], [{ NotIpAddress: { 'aws:SourceIp': '10.0.0.1' } }, { 'aws:sourceip': '10.0.0.1' }, false],
    [{ IpAddress: { 'aws:SourceIp': '2001:db8::/32' } }, { 'aws:sourceip': '2001:db8::1' }, true], [{ IpAddress: { 'aws:SourceIp': '2001:db8::/32' } }, { 'aws:sourceip': '10.0.0.1' }, false],
    [{ ArnLike: { 'aws:SourceArn': 'arn:aws:s3:::*' } }, { 'aws:sourcearn': 'arn:aws:s3:::x' }, true],
    // A wildcard stays in its part of the ARN.
    [{ ArnLike: { 'aws:SourceArn': 'arn:aws:s*:x' } }, { 'aws:sourcearn': 'arn:aws:s3:::x' }, true], [{ ArnLike: { 'aws:SourceArn': 'arn:*:::x' } }, { 'aws:sourcearn': 'arn:aws:s3:::x' }, true],
    [{ ArnLike: { 'aws:SourceArn': 'arn:aws:*:*:1:x' } }, { 'aws:sourcearn': 'arn:aws:iam::2:y:1:x' }, false], [{ StringLike: { 'aws:SourceArn': 'arn:aws:*:*:1:x' } }, { 'aws:sourcearn': 'arn:aws:iam::2:y:1:x' }, true],
    [{ ArnEquals: { 'aws:SourceArn': 'arn:aws:iam::*:user/${aws:username}' } }, { 'aws:sourcearn': 'arn:aws:iam::1:user/ana', 'aws:username': 'ana' }, true],
    [{ ArnNotLike: { 'aws:SourceArn': '*' } }, { 'aws:sourcearn': 'arn:aws:iam::1:user/ana' }, false], [{ ArnLike: { 'aws:SourceArn': 'arn:aws:s3:::*' } }, { 'aws:sourcearn': 'x' }, false], [{ BinaryEquals: { 'aws:UserId': 'QQ==' } }, { 'aws:userid': 'QQ==' }, true],
    [{ 'ForAllValues:StringEquals': { 's3:RequestObjectTagKeys': ['a', 'b'] } }, { 's3:requestobjecttagkeys': ['a'] }, true],
    [{ 'ForAllValues:StringEquals': { 's3:RequestObjectTagKeys': ['a', 'b'] } }, { 's3:requestobjecttagkeys': ['a', 'c'] }, false],
    [{ 'ForAllValues:StringEquals': { 's3:RequestObjectTagKeys': ['a'] } }, {}, true], [{ 'ForAnyValue:StringEquals': { 's3:RequestObjectTagKeys': ['a'] } }, {}, false],
    [{ 'ForAnyValue:StringEquals': { 's3:RequestObjectTagKeys': ['a'] } }, { 's3:requestobjecttagkeys': ['c', 'a'] }, true],
    [{ StringEquals: { 's3:ExistingObjectTag/Team': 'x' } }, { 's3:existingobjecttag/Team': 'x' }, true],
    [{ StringEquals: { 's3:ExistingObjectTag/Team': '${aws:username}' } }, { 's3:existingobjecttag/Team': 'ana', 'aws:username': 'ana' }, true],
    [{ StringEquals: { 'aws:UserAgent': 'a' }, Bool: { 'aws:SecureTransport': true } }, { 'aws:useragent': 'a', 'aws:securetransport': 'false' }, false],
  ]) assert.equal(holds(condition, keys), expected, JSON.stringify([condition, keys]));
  assert.equal(normalizeAddress('::ffff:1.2.3.4'), '1.2.3.4');
  assert.equal(normalizeAddress('::1'), '::1');
});

test('refuses malformed policies with a reason', () => {
  const good = { Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' };
  const parse = (value) => parsePolicy(typeof value === 'string' ? value : JSON.stringify(value), { kind: 'bucket', bucket: 'b' });
  const statement = (change) => ({ Version: '2012-10-17', Statement: [{ ...good, ...change }] });
  parse(statement({}));
  for (const [document, message] of [
    ['{', /valid JSON/u], ['[]', /valid JSON/u], [{ Version: '2020-01-01', Statement: [good] }, /version/u], [{ Id: 1, Statement: [good] }, /Id/u], [{}, /Statement/u],
    [{ Statement: [] }, /empty/u], [{ Statement: ['x'] }, /not an object/u], [{ Statement: [good], Extra: 1 }, /Unknown field/u],
    [{ Statement: [{ ...good, Sid: 'a' }, { ...good, Sid: 'a' }] }, /unique/u], [statement({ Sid: 1 }), /statement ID/u], [statement({ Effect: 'Maybe' }), /Invalid effect/u],
    [statement({ Effect: undefined }), /Effect/u], [statement({ Principal: undefined }), /Principal/u], [statement({ NotPrincipal: '*' }), /both/u],
    [statement({ Principal: undefined, NotPrincipal: { AWS: ana.arn } }), /NotPrincipal/u], [statement({ Action: undefined }), /Action/u], [statement({ Action: 'get' }), /invalid action/u],
    [statement({ Action: 's3:Nothing' }), /invalid action/u], [statement({ Action: [1] }), /invalid action/u], [statement({ Action: 's3:ListBucket' }), /does not apply/u],
    [statement({ Resource: 'arn:aws:s3:::b' }), /does not apply/u], [statement({ Resource: 'arn:aws:s3:::other/*' }), /invalid resource/u], [statement({ Resource: '*' }), /invalid resource/u],
    [statement({ Resource: [] }), /invalid resource/u], [statement({ Principal: 'ana' }), /syntax/u], [statement({ Principal: {} }), /syntax/u], [statement({ Principal: { AWS: [] } }), /syntax/u],
    [statement({ Principal: { AWS: 'ana' } }), /principal/u], [statement({ Principal: { AWS: 'arn:aws:iam::1:user/*' } }), /principal/u], [statement({ Principal: { Service: 'x' } }), /principal/u],
    [statement({ Principal: { Pet: 'x' } }), /principal/u], [statement({ Condition: [] }), /syntax/u], [statement({ Condition: { StringEquals: 'x' } }), /syntax/u],
    [statement({ Condition: { StringEquals: { 'aws:Unknown': 'x' } } }), /condition key/u], [statement({ Condition: { StringEquals: { 'my:key': 'x' } } }), /condition key/u], [statement({ Condition: { Bool: { 's3:BucketKeyEnabled': true } } }), /condition key/u],
    [statement({ Condition: { Sounds: { 'aws:Referer': 'x' } } }), /Condition type/u], [statement({ Condition: { StringEquals: { 'aws:Referer': [] } } }), /syntax/u],
    [statement({ Condition: { constructor: { 'aws:Referer': 'x' } } }), /Condition type/u], [statement({ Condition: { Null: { 'aws:Referer': 'perhaps' } } }), /syntax/u],
    [statement({ Condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/33' } } }), /IP address/u], [statement({ Condition: { IpAddress: { 'aws:SourceIp': 'x' } } }), /IP address/u],
  ]) assert.throws(() => parse(document), refused('MalformedPolicy', message), JSON.stringify(document));
  assert.throws(() => parsePolicy({ Statement: { Effect: 'Allow', Action: 's3:*', Resource: 'bucket' } }, { kind: 'identity' }), refused('MalformedPolicy', /ARN/u));
  assert.throws(() => parsePolicy({ Statement: { ...good } }, { kind: 'identity' }), refused('MalformedPolicy', /Unknown field Principal/u));
  // A policy that is already in place keeps working for everybody else when its names no longer pass.
  const older = { Version: '2012-10-17', Statement: [{ ...good, Principal: { AWS: ['arn:aws:iam::1:assumed-role/a/b', ana.arn] }, Resource: 'arn:aws:s3:::b/*', Action: 's3:GetObject' }] };
  assert.throws(() => parse(older), refused('MalformedPolicy', /principal/u));
  const request = (principal) => ({ principal, action: 's3:GetObject', resource: 'arn:aws:s3:::b/k', condition: () => undefined });
  assert.deepEqual([ana, anonymous].map((who) => evaluatePolicies([parsePolicy(older, { kind: 'bucket', stored: true })], request(who))), ['allow', 'none']);
  const outdated = { Version: '2012-10-17', Statement: [{ ...good, Condition: { Null: { 'aws:Unknown': true } } }] };
  assert.equal(evaluatePolicies([parsePolicy(outdated, { kind: 'bucket', stored: true })], request(ana)), 'allow');
  const trust = parsePolicy({ Statement: { Effect: 'Allow', Principal: { AWS: ana.arn }, Action: 'sts:AssumeRole' } }, { kind: 'trust' });
  assert.equal(evaluate(trust, { action: 'sts:AssumeRole' }), 'allow');
});

test('recognizes public policies and access control lists', () => {
  const open = (Condition, more = {}) => isPublicPolicy(policy({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*', ...(Condition ? { Condition } : {}), ...more }));
  assert.equal(open(), true);
  assert.equal(open(undefined, { Effect: 'Deny' }), false);
  assert.equal(open(undefined, { Principal: { AWS: first.id } }), false);
  assert.equal(open({ IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }), false);
  assert.equal(open({ IpAddress: { 'aws:SourceIp': '0.0.0.0/0' } }), true);
  assert.equal(open({ IpAddress: { 'aws:SourceIp': '2001:db8::/32' } }), false);
  assert.equal(open({ NotIpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }), true);
  assert.equal(open({ StringEquals: { 'aws:PrincipalAccount': first.id } }), false);
  assert.equal(open({ StringLike: { 'aws:PrincipalArn': '*' } }), true);
  assert.equal(open({ ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::111111111111:user/ana' } }), false);
  assert.equal(open({ StringLike: { 'aws:SourceIp': '*' } }), true);
  // A single value does not mean a single caller here.
  for (const operator of ['NumericGreaterThan', 'NumericLessThanEquals', 'NumericNotEquals']) assert.equal(open({ [operator]: { 'aws:PrincipalAccount': '1' } }), true);
  assert.equal(open({ Null: { 'aws:PrincipalArn': false } }), true);
  assert.equal(open({ StringEquals: { 'aws:Referer': 'https://example.test' } }), true);
  const names = ['private', 'public-read', 'public-read-write', 'authenticated-read', 'log-delivery-write', 'aws-exec-read', 'bucket-owner-read', 'bucket-owner-full-control'];
  assert.deepEqual(names.filter((name) => isPublicAcl(cannedAcl(name, 'a', 'b'))), ['public-read', 'public-read-write', 'authenticated-read']);
  assert.equal(cannedAcl('bucket-owner-read', 'a', 'b').grants.length, 2);
  assert.equal(cannedAcl('bucket-owner-full-control', 'a').grants.length, 1);
  assert.throws(() => cannedAcl('open', 'a'), refused('InvalidArgument', /canned/u));
  const allowed = (name, canonicalId, permission, options) => aclAllows(cannedAcl(name, 'a', 'b'), { canonicalId }, permission, options);
  assert.equal(allowed('private', 'a', 'WRITE_ACP'), true);
  assert.equal(allowed('private', undefined, 'READ'), false);
  assert.equal(allowed('public-read', undefined, 'READ'), true);
  assert.equal(allowed('public-read', undefined, 'READ', { ignorePublic: true }), false);
  assert.equal(allowed('public-read', undefined, 'WRITE'), false);
  assert.equal(allowed('authenticated-read', 'c', 'READ'), true);
  assert.equal(allowed('authenticated-read', undefined, 'READ'), false);
  assert.equal(allowed('bucket-owner-full-control', 'b', 'WRITE_ACP'), true);
  assert.ok(allUsers !== authenticatedUsers);
});

test('static keys become account roots or limited users', () => {
  const secretAccessKey = 'long-enough-secret';
  const configure = (key, more = {}) => createStaticAuthenticator({ keys: [{ accessKeyId: 'KEY', secretAccessKey, ...key }], ...more });
  const principal = (...args) => configure(...args).resolveCredential('KEY').principal;
  assert.equal(principal({}).type, 'root');
  assert.equal(principal({ grants: [{ bucket: '*', actions: ['*'] }] }).type, 'root');
  assert.equal(principal({ user: 'ana' }).arn, 'arn:aws:iam::000000000000:user/ana');
  assert.equal(principal({ account: '1' }, { accounts: [{ id: '1', email: 'A@example.test' }] }).account.id, '1');
  assert.equal(configure({}).resolveCredential('OTHER'), undefined);
  assert.equal(configure({}, { accounts: [{ id: '1', email: 'A@example.test' }] }).accounts.byEmail('a@EXAMPLE.test').id, '1');
  const granted = principal({ grants: [{ bucket: 'data', prefix: 'team/', actions: ['s3:GetObject', 's3:ListBucket'] }, { bucket: 'w*', actions: ['s3:PutObject'] }] });
  const can = (action, resource, keys) => evaluatePolicies(granted.policies, { principal: granted, action, resource: 'arn:aws:s3:::' + resource, condition: (name) => keys?.[name] });
  assert.equal(can('s3:GetObject', 'data/team/x'), 'allow');
  assert.equal(can('s3:GetObject', 'data/other'), 'none');
  assert.equal(can('s3:ListBucket', 'data', { 's3:prefix': ['team/a'] }), 'allow');
  assert.equal(can('s3:ListBucket', 'data'), 'none');
  // A star in a bucket name stands for itself, so a mistake cannot open other buckets.
  assert.equal(can('s3:PutObject', 'wide/x'), 'none');
  assert.ok(grantStatements({ bucket: '*', actions: ['*'] }).some(({ Resource }) => Resource === '*'));
  const both = principal({ policy: [{ Statement: { Effect: 'Allow', Action: 's3:*', Resource: '*' } }, { Statement: { Effect: 'Deny', Action: 's3:PutObject', Resource: '*' } }] });
  assert.equal(both.policies.length, 2);
  for (const [key, message] of [
    [{ accessKeyId: 'a' }, /access key/u], [{ secretAccessKey: 'short' }, /access key/u], [{ sessionToken: '' }, /access key/u], [{ account: 'missing' }, /unknown account/u],
    [{ user: 'a b' }, /user name/u], [{ grants: [] }, /grant/u], [{ grants: [{ bucket: 'b', actions: [] }] }, /grant/u], [{ grants: [{ bucket: 'b', actions: ['s3:Fly'] }] }, /s3:Fly/u],
    [{ policy: { Statement: [] } }, /Invalid policy for access key KEY/u],
  ]) assert.throws(() => configure(key), { name: 'TypeError', message }, JSON.stringify(key));
  assert.throws(() => createStaticAuthenticator([]), /At least one/u);
  // Without its restriction, a key could do everything.
  const grants = [{ bucket: 'lake', actions: ['s3:GetObject'] }];
  for (const [key, more, message] of [
    [{ grant: grants }, {}, /Unknown field "grant" in access key KEY/u], [{ usr: 'ana' }, {}, /Unknown field "usr"/u], [{ grants: [{ ...grants[0], prefx: 'a/' }] }, {}, /Unknown field "prefx" in a grant for lake/u],
    [{}, { accounts: [{ id: '1', name: 'x' }] }, /Unknown field "name" in account 1/u], [{}, { roles: [{ name: 'r', trusts: {} }] }, /Unknown field "trusts" in role r/u], [{}, { role: [] }, /Unknown field "role" in the configuration/u],
  ]) assert.throws(() => configure(key, more), message);
  assert.throws(() => configure({}, { accounts: [{ id: '1' }, { id: '1' }] }), /duplicate account/u);
  assert.throws(() => accountDirectory([first, first]), /Duplicate account/u);
});
