// Sends the server requests that are broken at random: changed settings, odd headers, random SQL and random policies.
// It may refuse them, but never fail with a 5xx, report an error of its own or take too long.
// npm run test:fuzz runs 50 times as long. FUZZ_ROUNDS sets that number and FUZZ_SEED changes the requests.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { LocalKeyProvider, TokenVerifier } from '../dist/index.js';
import { Provider } from './support/provider.mjs';
import { startServer, users } from './support/server.mjs';

const rounds = Number(process.env.FUZZ_ROUNDS ?? (process.env.npm_lifecycle_event === 'test:fuzz' ? 50 : 1));
const firstSeed = Number(process.env.FUZZ_SEED ?? 1);

const odd = ['', '0', '-1', '1e309', '99999999999999999999', 'NaN', '18446744073709551616', ' x ', 'é'.repeat(300), '\u0000', '\uFFFF', '&amp;',
  '<![CDATA[x]]>', 'a'.repeat(70_000), 'Enabled', 'true', '2024-02-30T00:00:00Z', '*', '../../etc', '%00', 'arn:aws:s3:::', '{"a":', '[]', 'null'];

/** Numbers that repeat with the seed, so that a failure can be repeated. */
function generator(seed) {
  // Mulberry32: a linear congruential generator repeats patterns from one call to the next, which made every query of a seed alike.
  const random = () => {
    seed = (seed + 0x6D2B79F5) | 0;
    let mixed = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
  const pick = (list) => list[Math.floor(random() * list.length)];
  const some = (count, make) => Array.from({ length: 1 + Math.floor(random() * count) }, make);
  /** Mostly one of the good values, and now and then a bad one. */
  const mostly = (good, bad = odd.filter((text) => text.length < 1000), chance = 0.05) => random() < chance ? pick(bad) : pick(good);
  return { random, pick, some, mostly };
}

/** How often each status came back, to see that the fuzz reaches more than the checks of input. */
const statuses = new Map();
const tally = (name, status) => {
  const counts = statuses.get(name) ?? {};
  counts[status] = (counts[status] ?? 0) + 1;
  statuses.set(name, counts);
};
const report = (t) => {
  if (process.env.FUZZ_REPORT) for (const [name, counts] of [...statuses].sort()) t.diagnostic(`${name} ${JSON.stringify(counts)}`);
  statuses.clear();
};

/** Sends a request and checks the answer, with what is needed to repeat it in the message. */
async function check(s3, method, path, options = {}) {
  let timer;
  const result = await Promise.race([
    s3.raw(method, path, options),
    new Promise((resolve, reject) => { timer = setTimeout(() => reject(new Error(`No answer to ${method} ${path}`)), 10_000); }),
  ]).finally(() => clearTimeout(timer));
  const errors = s3.errors.splice(0);
  const request = `${method} ${path} ${JSON.stringify(options.headers ?? {}).slice(0, 600)} ${JSON.stringify(String(options.body ?? '').slice(0, 600))}`;
  assert.ok(result.status < 500 || result.status === 501, `${result.status} for ${request}: ${result.text.slice(0, 300)}`);
  assert.deepEqual(errors.map((error) => error.stack), [], request);
  const action = /Action=(\w+)/u.exec(String(options.body ?? ''))?.[1];
  tally(action ?? `${method} ${path.replace(/\?.*/u, '')}`, result.status);
  return result;
}

const Bucket = 'fuzz';
const target = 'fuzz-target';
const account = users.owner.account;

/** Random policies, most of them valid. With principal, for buckets and trust. */
function policies({ random, pick, some, mostly }) {
  const condition = () => {
    const operator = mostly(['', '', 'ForAnyValue:', 'ForAllValues:'], ['ForSome:']) + mostly(['StringEquals', 'StringNotEquals', 'StringEqualsIgnoreCase', 'StringLike',
      'StringNotLike', 'NumericEquals', 'NumericLessThan', 'NumericGreaterThanEquals', 'DateEquals', 'DateLessThan', 'DateGreaterThan', 'Bool', 'IpAddress', 'NotIpAddress',
      'ArnEquals', 'ArnLike', 'ArnNotLike', 'Null', 'BinaryEquals'], ['Unknown', 'stringequals']) + pick(['', '', 'IfExists']);
    const key = mostly(['aws:SourceIp', 'aws:CurrentTime', 'aws:EpochTime', 'aws:SecureTransport', 'aws:username', 'aws:userid', 'aws:PrincipalTag/team', 'aws:RequestTag/a',
      'aws:TagKeys', 's3:prefix', 's3:max-keys', 's3:x-amz-acl', 's3:ExistingObjectTag/a', 's3:RequestObjectTag/a', 'aws:PrincipalArn', 'aws:SourceVpce', 'aws:Referer',
      's3:signatureversion', 'aws:MultiFactorAuthPresent', 's3:authType', 'aws:PrincipalAccount', 'aws:ResourceAccount', 'sts:ExternalId', 'aws:RequestedRegion',
      'aws:PrincipalType', 'aws:TokenIssueTime', 's3:delimiter', 's3:VersionId', 's3:object-lock-mode']);
    const value = () => mostly(['10.0.0.0/8', '127.0.0.1/32', '::1/128', '0.0.0.0/0', '2020-01-01T00:00:00Z', '2099-01-01T00:00:00Z', '1', '20', 'true', 'false', '*', 'a*',
      'fuzz/*', '${aws:username}', '${aws:missing}', '${aws:username}/*', 'data', 'team', 'x', 'arn:aws:iam::*:user/*', `arn:aws:iam::${account}:user/fuzz`, account, 'User',
      'AWS4-HMAC-SHA256', 'REST-HEADER', 'public-read', 'ZmF6', '1.2.3.4/99', ''], [9, true, null, 1e308, { a: 1 }, [], '\u0000']);
    return { [operator]: { [key]: random() < 0.3 ? some(3, value) : value() } };
  };
  const one = (list, bad) => random() < 0.6 ? mostly(list, bad) : some(3, () => mostly(list, bad));
  const statement = ({ principal = false, effect = mostly(['Allow', 'Allow', 'Deny'], ['allow', 'Maybe']) } = {}) => ({
    ...random() < 0.3 ? { Sid: mostly(['s', 'S1', 'Read'], ['S 1', 'x'.repeat(200)]) } : {},
    Effect: effect,
    [random() < 0.85 ? 'Action' : 'NotAction']: one(['s3:*', 's3:GetObject', 's3:Get*', 's3:PutObject', 's3:ListBucket', 's3:DeleteObject', 'iam:*', '*', 'sts:AssumeRole',
      'S3:getobject', 's3:*Object*', 'iam:CreateUser', 's3:ListAllMyBuckets', 's3:GetBucketAcl', 's3:PutObjectAcl', 's3:GetObjectTagging'], ['', 's3:', 'nothing']),
    [random() < 0.85 ? 'Resource' : 'NotResource']: one(['*', `arn:aws:s3:::${Bucket}/*`, `arn:aws:s3:::${Bucket}`, 'arn:aws:s3:::*/${aws:username}/*',
      `arn:aws:s3:::${Bucket}/fuzz/*`, 'arn:aws:s3:::f?zz/*', `arn:aws:iam::${account}:user/*`, `arn:aws:iam::${account}:role/*`, 'arn:aws:s3:::${aws:missing}'],
    ['', 'not an arn', 'arn:aws']),
    ...principal ? { [random() < 0.9 ? 'Principal' : 'NotPrincipal']: mostly(['*', { AWS: '*' }, { AWS: account }, { AWS: `arn:aws:iam::${account}:root` },
      { AWS: [`arn:aws:iam::${account}:user/fuzz`, '222222222222'] }, { AWS: `arn:aws:iam::${account}:role/r1` }, { Service: 'logging.s3.amazonaws.com' },
      { Federated: `arn:aws:iam::${account}:oidc-provider/example.com` }], [{ CanonicalUser: 'abc' }, { AWS: 'not an arn' }, {}, 'x']) } : {},
    ...random() < 0.6 ? { Condition: Object.assign({}, ...some(3, condition)) } : {},
  });
  const policy = ({ principal = false } = {}) => JSON.stringify({ ...random() < 0.95 ? { Version: mostly(['2012-10-17', '2008-10-17'], ['2020-01-01']) } : {},
    Statement: random() < 0.15 ? statement({ principal }) : some(3, () => statement({ principal })) });
  return { condition, statement, policy };
}

test('settings with broken XML or JSON are refused or kept, never failed', async (t) => {
  const { random, pick } = generator(firstSeed);
  const s3 = await startServer({ keyProvider: new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64') }) });
  try {
    const client = s3.as('owner');
    const seeds = [];
    client.middlewareStack.add((next) => async (args) => {
      const { method, path, query, headers, body } = args.request;
      if (typeof body === 'string' && body) seeds.push({ method, path, query: { ...query }, contentType: headers['content-type'], body });
      return next(args);
    }, { step: 'build', name: 'seeds', priority: 'low' });
    const run = (name, input) => s3.run(name, input);
    await run('CreateBucket', { Bucket, ObjectLockEnabledForBucket: true, CreateBucketConfiguration: { LocationConstraint: 'us-east-1' } });
    await run('CreateBucket', { Bucket: target });
    await run('PutBucketVersioning', { Bucket: target, VersioningConfiguration: { Status: 'Enabled' } });
    await run('PutObject', { Bucket, Key: 'data.csv', Body: 'a,b,c\n1,2,3\n' });
    await run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules: [
      { ID: 'one', Status: 'Enabled', Filter: { And: { Prefix: 'logs/', Tags: [{ Key: 'k', Value: 'v' }], ObjectSizeGreaterThan: 10, ObjectSizeLessThan: 1000 } },
        Expiration: { Days: 30 }, Transitions: [{ Days: 10, StorageClass: 'STANDARD_IA' }], NoncurrentVersionExpiration: { NoncurrentDays: 5, NewerNoncurrentVersions: 2 } },
      { ID: 'two', Status: 'Disabled', Filter: { Prefix: 'x' }, Expiration: { ExpiredObjectDeleteMarker: true }, AbortIncompleteMultipartUpload: { DaysAfterInitiation: 3 } },
    ] } });
    await run('PutBucketCors', { Bucket, CORSConfiguration: { CORSRules: [{ ID: 'c', AllowedMethods: ['GET', 'PUT'], AllowedOrigins: ['https://*.example.com'], AllowedHeaders: ['*'], ExposeHeaders: ['ETag'], MaxAgeSeconds: 100 }] } });
    await run('PutBucketTagging', { Bucket, Tagging: { TagSet: [{ Key: 'a', Value: 'b' }, { Key: 'c', Value: '' }] } });
    await run('PutObjectTagging', { Bucket, Key: 'data.csv', Tagging: { TagSet: [{ Key: 'a', Value: 'b' }] } });
    await run('PutBucketWebsite', { Bucket, WebsiteConfiguration: { IndexDocument: { Suffix: 'index.html' }, ErrorDocument: { Key: 'error.html' },
      RoutingRules: [{ Condition: { KeyPrefixEquals: 'docs/', HttpErrorCodeReturnedEquals: '404' }, Redirect: { ReplaceKeyPrefixWith: 'documents/', HttpRedirectCode: '301', Protocol: 'https', HostName: 'example.com' } }] } });
    await run('PutBucketPolicy', { Bucket: target, Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { Service: 'logging.s3.amazonaws.com' }, Action: 's3:PutObject', Resource: `arn:aws:s3:::${target}/*` }] }) });
    await run('PutBucketLogging', { Bucket, BucketLoggingStatus: { LoggingEnabled: { TargetBucket: target, TargetPrefix: 'logs/', TargetObjectKeyFormat: { PartitionedPrefix: { PartitionDateSource: 'EventTime' } } } } });
    await run('PutObjectLockConfiguration', { Bucket, ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 1 } } } });
    await run('PutObjectRetention', { Bucket, Key: 'data.csv', Retention: { Mode: 'GOVERNANCE', RetainUntilDate: new Date(Date.now() + 3_600_000) } });
    await run('PutObjectLegalHold', { Bucket, Key: 'data.csv', LegalHold: { Status: 'OFF' } });
    await run('PutBucketOwnershipControls', { Bucket, OwnershipControls: { Rules: [{ ObjectOwnership: 'BucketOwnerPreferred' }] } });
    await run('PutPublicAccessBlock', { Bucket, PublicAccessBlockConfiguration: { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false } });
    const { Owner } = await run('GetBucketAcl', { Bucket });
    await run('PutBucketAcl', { Bucket, AccessControlPolicy: { Owner, Grants: [{ Grantee: { Type: 'Group', URI: 'http://acs.amazonaws.com/groups/global/AllUsers' }, Permission: 'READ' }] } });
    await run('PutBucketInventoryConfiguration', { Bucket, Id: 'inv', InventoryConfiguration: { Id: 'inv', IsEnabled: true, Destination: { S3BucketDestination: { Bucket: `arn:aws:s3:::${target}`, Format: 'CSV', Prefix: 'inv' } },
      Schedule: { Frequency: 'Daily' }, IncludedObjectVersions: 'All', OptionalFields: ['Size', 'ETag'], Filter: { Prefix: 'a' } } });
    await run('PutBucketMetricsConfiguration', { Bucket, Id: 'm', MetricsConfiguration: { Id: 'm', Filter: { And: { Prefix: 'a', Tags: [{ Key: 'k', Value: 'v' }] } } } });
    await run('PutBucketEncryption', { Bucket, ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' }, BucketKeyEnabled: true }] } });
    await run('PutBucketRequestPayment', { Bucket, RequestPaymentConfiguration: { Payer: 'BucketOwner' } });
    await run('PutBucketAccelerateConfiguration', { Bucket, AccelerateConfiguration: { Status: 'Suspended' } });
    await run('PutBucketNotificationConfiguration', { Bucket, NotificationConfiguration: {} });
    await run('PutBucketReplication', { Bucket: target, ReplicationConfiguration: { Role: 'arn:aws:iam::111111111111:role/r', Rules: [{ ID: 'r', Status: 'Enabled', Priority: 1,
      Filter: { Prefix: '' }, DeleteMarkerReplication: { Status: 'Disabled' }, Destination: { Bucket: `arn:aws:s3:::${Bucket}`, StorageClass: 'STANDARD' } }] } }).catch(() => {});
    await run('PutBucketPolicy', { Bucket, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [{ Sid: 's', Effect: 'Allow', Principal: { AWS: ['*'] }, Action: ['s3:GetObject'],
      Resource: [`arn:aws:s3:::${Bucket}/*`], Condition: { StringLike: { 's3:prefix': ['a*'] }, IpAddress: { 'aws:SourceIp': '10.0.0.0/8' }, NumericLessThan: { 's3:max-keys': '10' } } }] }) });
    await run('DeleteObjects', { Bucket: target, Delete: { Objects: [{ Key: 'a' }, { Key: 'b', VersionId: 'null' }], Quiet: false } });
    await run('SelectObjectContent', { Bucket, Key: 'data.csv', Expression: "SELECT s.a FROM S3Object s WHERE s.c LIKE '3%' LIMIT 5", ExpressionType: 'SQL',
      InputSerialization: { CSV: { FileHeaderInfo: 'USE', FieldDelimiter: ',', QuoteCharacter: '"' }, CompressionType: 'NONE' }, OutputSerialization: { JSON: { RecordDelimiter: '\n' } }, RequestProgress: { Enabled: true } });
    const { UploadId } = await run('CreateMultipartUpload', { Bucket: target, Key: 'upload' });
    const { ETag } = await run('UploadPart', { Bucket: target, Key: 'upload', UploadId, PartNumber: 1, Body: 'x' });
    seeds.push({ method: 'POST', path: `/${target}/upload`, query: { uploadId: UploadId }, contentType: 'application/xml',
      body: `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>${ETag}</ETag></Part></CompleteMultipartUpload>` });
    assert.ok(seeds.length >= 25, `only ${seeds.length} settings to change`);

    const mutate = (body) => {
      const elements = [...body.matchAll(/<([A-Za-z][\w:-]*)(?:\s[^>]*)?>([^<]*)<\/\1>/gu)];
      const at = Math.floor(random() * body.length);
      const element = elements.length ? pick(elements) : undefined;
      switch (Math.floor(random() * 9)) {
        case 0: if (element) return body.replace(element[0], `<${element[1]}>${pick(odd)}</${element[1]}>`); break;
        case 1: if (element) return body.replace(element[0], element[0] + element[0]); break;
        case 2: if (element) return body.replace(element[0], ''); break;
        case 3: return body.slice(0, at) + body.slice(at + 1 + Math.floor(random() * 10));
        case 4: return body.slice(0, at) + String.fromCharCode(Math.floor(random() * 256)) + body.slice(at);
        case 5: { const open = body.indexOf('>') + 1; return body.slice(0, open) + '<a>'.repeat(5000) + body.slice(open); }
        case 6: return '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>' + body.replace(/>([^<]+)</u, '>&e;<');
        case 7: if (element) return body.replace(element[0], `<${element[1]} xmlns="x" a="1">${element[2]}</${element[1]}>`); break;
        default: break;
      }
      if (!body.startsWith('{')) return body.replace(/>([^<]*)</u, `>${pick(odd)}<`);
      try {
        const value = JSON.parse(body);
        const change = (node) => {
          if (!node || typeof node !== 'object' || Object.keys(node).length === 0) return;
          const key = pick(Object.keys(node));
          if (random() < 0.5) node[key] = pick([0, -1, null, [], {}, 'x', ['*'], 1e308, true, 'a'.repeat(5000)]); else change(node[key]);
        };
        change(value);
        return JSON.stringify(value);
      } catch { return body + '}'; }
    };
    for (let round = 0; round < 4 * rounds; round++) {
      for (const seed of seeds) {
        let body = seed.body;
        for (let count = 1 + Math.floor(random() * 3); count > 0; count--) body = mutate(body);
        const query = new URLSearchParams(Object.entries(seed.query).filter(([name]) => name !== 'x-id')).toString().replace(/=(&|$)/gu, '$1');
        const path = seed.path.split('/').map(encodeURIComponent).join('/') + (query ? `?${query}` : '');
        const headers = { 'content-md5': createHash('md5').update(body).digest('base64'), ...seed.contentType ? { 'content-type': seed.contentType } : {} };
        await check(s3, seed.method, path, { headers, body });
      }
    }
  } finally {
    report(t);
    await s3.stop();
  }
});

test('odd headers and query parameters of object and bucket requests are refused or followed, never failed', async (t) => {
  const { random, pick } = generator(firstSeed + 1);
  const s3 = await startServer({ keyProvider: new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64') }), allowInsecureCustomerKeys: true });
  try {
    await s3.run('CreateBucket', { Bucket, ObjectLockEnabledForBucket: true });
    await s3.run('CreateBucket', { Bucket: target });
    await s3.run('PutObject', { Bucket, Key: 'data.csv', Body: 'a,b,c\n1,2,3\n' });
    const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket: target, Key: 'upload' });
    const values = [...odd.filter((text) => text.length < 1000), 'bytes=0-', 'bytes=-0', 'bytes=5-1', 'bytes=0-0,2-3', 'bytes=99999999999999999999-', 'bytes=-99999999999999999999',
      'GOVERNANCE', 'COMPLIANCE', 'ON', 'OFF', 'COPY', 'REPLACE', 'AES256', 'aws:kms', 'Wed, 21 Oct 2015 07:28:00 GMT', 'Thu, 01 Jan 2099 00:00:00 GMT', '"etag"', 'W/"x"',
      `${Bucket}/data.csv`, `/${Bucket}/data.csv?versionId=null`, `${Bucket}/data.csv?versionId=x`, 'a=b&c=d', 'k=%ZZ', 'k=' + 'v'.repeat(300), 'STANDARD', 'GLACIER', 'bytes=0-4',
      '1', '10001', 'CRC32', 'SHA256', 'AAAAAA==', 'q83vEjRWeJA=', 'text/plain; charset=utf-8', 'x'.repeat(9000), 'private', 'public-read', 'bucket-owner-full-control', 'id="x"',
      'uri="http://acs.amazonaws.com/groups/global/AllUsers"', 'emailAddress="a@b"', 'FULL_OBJECT', 'COMPOSITE', '2099-01-01T00:00:00Z', 'requester', 'false',
      randomBytes(32).toString('base64'), 'AWSKMS', 'aws:kms:dsse', 'arn:aws:kms:us-east-1:111111111111:key/aws/s3', 'e30=', 'eyJhIjoiYiJ9'];
    const headerNames = ['range', 'if-match', 'if-none-match', 'if-modified-since', 'if-unmodified-since', 'x-amz-copy-source', 'x-amz-copy-source-range', 'x-amz-copy-source-if-match',
      'x-amz-metadata-directive', 'x-amz-tagging-directive', 'x-amz-tagging', 'x-amz-meta-a', 'x-amz-storage-class', 'x-amz-server-side-encryption',
      'x-amz-server-side-encryption-customer-algorithm', 'x-amz-server-side-encryption-customer-key', 'x-amz-server-side-encryption-customer-key-md5', 'x-amz-object-lock-mode',
      'x-amz-object-lock-retain-until-date', 'x-amz-object-lock-legal-hold', 'x-amz-bypass-governance-retention', 'x-amz-checksum-algorithm', 'x-amz-checksum-crc32',
      'x-amz-checksum-sha256', 'x-amz-checksum-type', 'x-amz-sdk-checksum-algorithm', 'x-amz-acl', 'x-amz-grant-read', 'x-amz-grant-full-control', 'content-type',
      'content-encoding', 'content-disposition', 'cache-control', 'expires', 'x-amz-website-redirect-location', 'x-amz-request-payer', 'x-amz-expected-bucket-owner',
      'x-amz-write-offset-bytes', 'x-amz-mp-object-size', 'x-amz-server-side-encryption-aws-kms-key-id', 'x-amz-server-side-encryption-context',
      'x-amz-server-side-encryption-bucket-key-enabled', 'x-amz-copy-source-server-side-encryption-customer-key', 'x-amz-object-attributes', 'x-amz-max-parts',
      'x-amz-part-number-marker', 'x-amz-delete-marker', 'x-amz-if-match-last-modified-time', 'x-amz-if-match-size', 'if-none-match'];
    const queryNames = ['versionId', 'partNumber', 'response-content-type', 'response-expires', 'response-content-disposition', 'uploadId', 'tagging', 'acl', 'attributes',
      'max-keys', 'prefix', 'delimiter', 'marker', 'continuation-token', 'start-after', 'encoding-type', 'list-type', 'fetch-owner', 'key-marker', 'version-id-marker',
      'max-uploads', 'max-parts', 'part-number-marker', 'uploads', 'versions', 'restore', 'select', 'select-type', 'retention', 'legal-hold', 'renameObject', 'x-id'];
    const targets = [['GET', `/${Bucket}/data.csv`], ['HEAD', `/${Bucket}/data.csv`], ['PUT', `/${Bucket}/new`], ['PUT', `/${target}/copy`], ['GET', `/${Bucket}`],
      ['GET', `/${target}`], ['POST', `/${target}/upload-2`], ['DELETE', `/${target}/new`], ['DELETE', `/${Bucket}/data.csv`], ['PUT', `/${target}/upload?partNumber=2&uploadId=${UploadId}`],
      ['GET', `/${target}/upload?uploadId=${UploadId}`], ['HEAD', `/${Bucket}`], ['GET', '/'], ['POST', `/${Bucket}?delete`]];
    for (let round = 0; round < 300 * rounds; round++) {
      const [method, base] = pick(targets);
      const headers = {};
      for (let count = 1 + Math.floor(random() * 4); count > 0; count--) {
        const value = pick(values);
        headers[pick(headerNames)] = /[^\t\x20-\x7e]/u.test(value) ? encodeURIComponent(value) : value;
      }
      const query = new URLSearchParams();
      for (let count = Math.floor(random() * 3); count > 0; count--) query.append(pick(queryNames), pick(values));
      const path = base + (query.size ? (base.includes('?') ? '&' : '?') + query.toString() : '');
      const body = method === 'PUT' || method === 'POST' ? pick(['', 'hello', 'x'.repeat(70_000), '<Delete><Object><Key>a</Key></Object></Delete>']) : '';
      await check(s3, method, path, { headers, body });
    }
  } finally {
    report(t);
    await s3.stop();
  }
});

test('random SQL for S3 Select is answered or refused, never failed', async (t) => {
  const { random, pick, some } = generator(firstSeed + 2);
  const s3 = await startServer();
  try {
    await s3.run('CreateBucket', { Bucket });
    await s3.put(Bucket, 'data.csv', 'a,b,c,d\n1,2.5,x,2024-01-02T03:04:05Z\n-3,,"y,z",\n9999999999999999999,1e308,é,2024-13-01\n,0,,0\n');
    await s3.put(Bucket, 'data.json', '{"a":1,"b":[1,{"c":2}],"d":"2024-01-02T03:04:05Z"}\n{"a":null,"b":"x"}\n{"a":[],"b":{"c":[1,2,3]}}\n{}\n');
    const columns = ['s.a', 's.b', 's.c', 's.d', 's._1', 's._2', 's."a"', 's.b[0]', 's.b[1].c', 's.b.c[2]', 's.missing', 'a', 's[0]'];
    const literals = ["'x'", "''", "'%'", "'2024-01-01T00:00:00Z'", '1', '-1', '0', '2.5', '1e400', '99999999999999999999999', 'NULL', 'MISSING', 'TRUE', 'FALSE', "''''",
      '`2024-01-01T00:00:00Z`', "'é'"];
    const types = ['INT', 'INTEGER', 'FLOAT', 'DECIMAL', 'NUMERIC', 'STRING', 'BOOL', 'TIMESTAMP', 'DECIMAL(10,2)', 'CHAR', 'VARCHAR', 'BLOB'];
    const parts = ['YEAR', 'MONTH', 'DAY', 'HOUR', 'MINUTE', 'SECOND'];
    const expression = (depth) => {
      if (depth > 4 || random() < 0.3) return random() < 0.5 ? pick(columns) : pick(literals);
      const next = () => expression(depth + 1);
      switch (Math.floor(random() * 22)) {
        case 0: return `${next()} ${pick(['+', '-', '*', '/', '%'])} ${next()}`;
        case 1: return `${next()} ${pick(['=', '!=', '<>', '<', '<=', '>', '>='])} ${next()}`;
        case 2: return `${next()} ${pick(['AND', 'OR'])} ${next()}`;
        case 3: return `NOT ${next()}`;
        case 4: return `(${next()})`;
        case 5: return `CAST(${next()} AS ${pick(types)})`;
        case 6: return `${next()} LIKE ${pick(["'%x%'", "'_'", "'\\%'", next()])}${random() < 0.3 ? ` ESCAPE ${pick(["'\\'", "''", "'ab'", next()])}` : ''}`;
        case 7: return `${next()} ${random() < 0.5 ? 'NOT ' : ''}IN (${some(3, next).join(', ')})`;
        case 8: return `${next()} ${random() < 0.5 ? 'NOT ' : ''}BETWEEN ${next()} AND ${next()}`;
        case 9: return `${next()} IS ${random() < 0.5 ? 'NOT ' : ''}${pick(['NULL', 'MISSING'])}`;
        case 10: return `CASE ${random() < 0.5 ? next() + ' ' : ''}WHEN ${next()} THEN ${next()}${random() < 0.5 ? ` ELSE ${next()}` : ''} END`;
        case 11: return `${pick(['UPPER', 'LOWER', 'CHAR_LENGTH', 'CHARACTER_LENGTH', 'TO_STRING', 'TO_TIMESTAMP', 'UTCNOW'])}(${random() < 0.8 ? next() : ''}${random() < 0.2 ? ', ' + next() : ''})`;
        case 12: return `SUBSTRING(${next()} ${random() < 0.5 ? `FROM ${next()}${random() < 0.5 ? ` FOR ${next()}` : ''}` : `, ${next()}${random() < 0.5 ? `, ${next()}` : ''}`})`;
        case 13: return `TRIM(${random() < 0.5 ? `${pick(['LEADING', 'TRAILING', 'BOTH', ''])} ${random() < 0.5 ? next() : ''} FROM ` : ''}${next()})`;
        case 14: return `DATE_ADD(${pick(parts)}, ${next()}, ${next()})`;
        case 15: return `DATE_DIFF(${pick(parts)}, ${next()}, ${next()})`;
        case 16: return `EXTRACT(${pick([...parts, 'TIMEZONE_HOUR', 'TIMEZONE_MINUTE'])} FROM ${next()})`;
        case 17: return `COALESCE(${some(3, next).join(', ')})`;
        case 18: return `NULLIF(${next()}, ${next()})`;
        case 19: return `${next()} || ${next()}`;
        case 20: return `-${next()}`;
        default: return `TO_STRING(${next()}, ${pick(["'yyyy-MM-dd'", "'y'", "'%'", "'MMMM'", "'n'", "'XXXXX'", "'a''b'", next()])})`;
      }
    };
    const query = () => {
      const select = random() < 0.25
        ? some(3, () => random() < 0.2 ? 'COUNT(*)' : `${pick(['COUNT', 'SUM', 'AVG', 'MIN', 'MAX'])}(${expression(2)})`).join(', ')
        : random() < 0.2 ? '*' : some(3, () => expression(1) + (random() < 0.3 ? ` AS ${pick(['x', 'y', '"z z"'])}` : '')).join(', ');
      const where = random() < 0.7 ? `${expression(2)} ${pick(['=', '<', '>', 'IS NOT', 'LIKE'])} ${pick(["'x'", '1', 'NULL', "'%'"])}` : expression(1);
      return `SELECT ${select} FROM ${pick(['S3Object s', 'S3Object AS s', 'S3Object[*] s', 'S3Object[*].b s', 'S3Object[*][*] s', 's3object s', 'S3Object'])}`
        + (random() < 0.6 ? ` WHERE ${where}` : '') + (random() < 0.3 ? ` LIMIT ${pick(['0', '1', '-1', '99999999999999999999', 'x'])}` : '');
    };
    const escape = (text) => text.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;');
    let answered = 0;
    for (let round = 0; round < 300 * rounds; round++) {
      const sql = random() < 0.1 ? query().slice(0, Math.floor(random() * 80)) : query();
      const json = random() < 0.5;
      const input = json ? `<JSON><Type>${pick(['LINES', 'DOCUMENT'])}</Type></JSON>` : `<CSV><FileHeaderInfo>${pick(['USE', 'IGNORE', 'NONE'])}</FileHeaderInfo></CSV>`;
      const body = `<SelectObjectContentRequest><Expression>${escape(sql)}</Expression><ExpressionType>SQL</ExpressionType>`
        + `<InputSerialization>${input}</InputSerialization><OutputSerialization>${pick(['<JSON/>', '<CSV/>'])}</OutputSerialization></SelectObjectContentRequest>`;
      const { status, bytes } = await check(s3, 'POST', `/${Bucket}/${json ? 'data.json' : 'data.csv'}?select&select-type=2`, { body });
      // A query that fails while it streams ends with an event of the type error.
      if (status === 200) { answered++; assert.doesNotMatch(bytes.toString('latin1'), /:event-type\x07\x00\x05error/u, sql); }
    }
    assert.ok(answered > 10 * rounds, `only ${answered} queries were answered`);
  } finally {
    report(t);
    await s3.stop();
  }
});

test('random calls of IAM and STS, and random policies, are refused or followed, never failed', async (t) => {
  const numbers = generator(firstSeed + 3);
  const { random, pick, some, mostly } = numbers;
  const { condition, policy } = policies(numbers);
  const issuer = new Provider('https://id.example.test/realms/main');
  const s3 = await startServer({ tokenVerifier: new TokenVerifier([issuer.url], { fetch: issuer.fetch }) });
  try {
    await s3.run('CreateBucket', { Bucket });
    await s3.put(Bucket, 'data', 'content');
    const call = (Action, parameters, user = 'owner', service = 'iam') => check(s3, 'POST', '/', {
      user, service, headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ Action, Version: service === 'iam' ? '2010-05-08' : '2011-06-15', ...parameters }).toString(),
    });
    const element = (text, name) => new RegExp(`<${name}>([^<]*)</${name}>`, 'u').exec(text)?.[1];

    // A user whose policy changes again and again, and who tries a few requests in between.
    await call('CreateUser', { UserName: 'fuzz', 'Tags.member.1.Key': 'team', 'Tags.member.1.Value': 'data' });
    const created = await call('CreateAccessKey', { UserName: 'fuzz' });
    const fuzz = { accessKeyId: element(created.text, 'AccessKeyId'), secretAccessKey: element(created.text, 'SecretAccessKey') };
    const tries = [
      () => ['GET', `/${Bucket}/data`], () => ['PUT', `/${Bucket}/fuzz/${pick(['a', 'fuzz', 'b'])}`], () => ['DELETE', `/${Bucket}/fuzz/a`],
      () => ['GET', `/${Bucket}?list-type=2&prefix=${pick(['a', 'fuzz/', ''])}&max-keys=${pick(['1', '20', '1000'])}${pick(['', '&delimiter=/'])}`],
      () => ['GET', `/${Bucket}?acl`], () => ['GET', '/'], () => ['PUT', `/${Bucket}/fuzz/a?acl`],
    ];

    const user = () => mostly(['u1', 'u2'], ['', 'x'.repeat(200), 'a/b', 'é', 'fuzz']);
    const group = () => mostly(['g1', 'g2'], ['', 'x'.repeat(200)]);
    const role = () => mostly(['r1', 'r2'], ['', 'x'.repeat(200), 'a b']);
    const policyArn = () => mostly([`arn:aws:iam::${account}:policy/p1`, `arn:aws:iam::${account}:policy/a/p2`, 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess',
      'arn:aws:iam::aws:policy/AmazonS3FullAccess'], ['arn:aws:iam::aws:policy/missing', 'x', '', 'arn:aws:iam::222222222222:policy/p1']);
    const provider = () => mostly([`arn:aws:iam::${account}:oidc-provider/id.example.test/realms/main`], ['x', `arn:aws:iam::${account}:oidc-provider/other.example`]);
    const claim = (name) => `id.example.test/realms/main:${name}`;
    /** Trusts the provider, now and then only for some of its tokens. */
    const federated = () => JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Federated: provider() },
      Action: random() < 0.7 ? 'sts:AssumeRoleWithWebIdentity' : ['sts:AssumeRoleWithWebIdentity', 'sts:SetSourceIdentity'],
      ...random() < 0.5 ? { Condition: { [pick(['StringEquals', 'StringLike', 'ForAnyValue:StringEquals', 'StringNotEquals'])]: {
        [claim(pick(['sub', 'aud', 'amr']))]: pick(['user:ana', 'user:*', 'lake', ['lake', 'app'], 'user:bob']) } } } : {} }] });
    const tags = () => Object.fromEntries(some(2, (_, index) => [[`Tags.member.${index + 1}.Key`, mostly(['team', 'a'], ['', 'aws:x', 'x'.repeat(200)])],
      [`Tags.member.${index + 1}.Value`, mostly(['data', 'other', ''], ['x'.repeat(300)])]]).flat());
    const paging = () => ({ ...random() < 0.3 ? { MaxItems: mostly(['1', '2', '100'], ['0', '1001', '-1', 'x']) } : {}, ...random() < 0.1 ? { Marker: mostly(['1', 'x']) } : {} });
    const path = () => mostly(['/', '/a/'], ['a', '//', '/' + 'x'.repeat(600) + '/']);
    const sometimes = (parameters) => random() < 0.4 ? parameters : {};
    const holder = { User: ['UserName', user], Group: ['GroupName', group], Role: ['RoleName', role] };
    const actions = {
      CreateUser: () => ({ UserName: user(), ...sometimes({ Path: path() }), ...sometimes(tags()), ...sometimes({ PermissionsBoundary: policyArn() }) }),
      GetUser: () => sometimes({ UserName: user() }), DeleteUser: () => ({ UserName: user() }), ListUsers: () => ({ ...sometimes({ PathPrefix: path() }), ...paging() }),
      UpdateUser: () => ({ UserName: user(), ...sometimes({ NewUserName: user() }), ...sometimes({ NewPath: path() }) }),
      ListGroupsForUser: () => ({ UserName: user(), ...paging() }), CreateGroup: () => ({ GroupName: group(), ...sometimes({ Path: path() }) }),
      GetGroup: () => ({ GroupName: group(), ...paging() }), ListGroups: () => paging(), DeleteGroup: () => ({ GroupName: group() }),
      UpdateGroup: () => ({ GroupName: group(), ...sometimes({ NewGroupName: group() }) }),
      AddUserToGroup: () => ({ GroupName: group(), UserName: user() }), RemoveUserFromGroup: () => ({ GroupName: group(), UserName: user() }),
      CreateRole: () => ({ RoleName: role(), AssumeRolePolicyDocument: random() < 0.4 ? JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { AWS: account },
        Action: random() < 0.7 ? 'sts:AssumeRole' : ['sts:AssumeRole', 'sts:SetSourceIdentity'],
        ...random() < 0.3 ? { Condition: condition() } : {} }] }) : random() < 0.5 ? federated() : policy({ principal: true }), ...sometimes({ Path: path() }),
      ...sometimes({ MaxSessionDuration: mostly(['3600', '43200'], ['43201', '0', 'x']) }), ...sometimes({ Description: mostly(['d', ''], ['x'.repeat(2000)]) }), ...sometimes(tags()),
      ...sometimes({ PermissionsBoundary: policyArn() }) }),
      GetRole: () => ({ RoleName: role() }), ListRoles: () => paging(), DeleteRole: () => ({ RoleName: role() }),
      UpdateRole: () => ({ RoleName: role(), ...sometimes({ MaxSessionDuration: mostly(['7200'], ['1']) }), ...sometimes({ Description: 'd' }) }),
      UpdateAssumeRolePolicy: () => ({ RoleName: role(), PolicyDocument: random() < 0.3 ? federated() : policy({ principal: true }) }),
      CreatePolicy: () => ({ PolicyName: mostly(['p1', 'p2']), PolicyDocument: policy(), ...sometimes({ Path: mostly(['/', '/a/']) }), ...sometimes({ Description: 'd' }) }),
      GetPolicy: () => ({ PolicyArn: policyArn() }), DeletePolicy: () => ({ PolicyArn: policyArn() }),
      ListPolicies: () => ({ ...sometimes({ Scope: mostly(['All', 'AWS', 'Local'], ['x']) }), ...sometimes({ OnlyAttached: mostly(['true', 'false']) }), ...paging() }),
      CreatePolicyVersion: () => ({ PolicyArn: policyArn(), PolicyDocument: policy(), ...sometimes({ SetAsDefault: mostly(['true', 'false']) }) }),
      GetPolicyVersion: () => ({ PolicyArn: policyArn(), VersionId: mostly(['v1', 'v2', 'v3'], ['v6', 'x']) }),
      DeletePolicyVersion: () => ({ PolicyArn: policyArn(), VersionId: mostly(['v1', 'v2', 'v3']) }),
      SetDefaultPolicyVersion: () => ({ PolicyArn: policyArn(), VersionId: mostly(['v1', 'v2', 'v3']) }),
      ListPolicyVersions: () => ({ PolicyArn: policyArn(), ...paging() }),
      ListEntitiesForPolicy: () => ({ PolicyArn: policyArn(), ...sometimes({ EntityFilter: mostly(['User', 'Role', 'Group'], ['x']) }),
        ...sometimes({ PolicyUsageFilter: mostly(['PermissionsPolicy', 'PermissionsBoundary'], ['x']) }), ...paging() }),
      CreateAccessKey: () => sometimes({ UserName: user() }), ListAccessKeys: () => ({ ...sometimes({ UserName: user() }), ...paging() }),
      UpdateAccessKey: () => ({ AccessKeyId: mostly(['AKIAEXAMPLE0000000000'], ['']), Status: mostly(['Active', 'Inactive'], ['x']), ...sometimes({ UserName: user() }) }),
      DeleteAccessKey: () => ({ AccessKeyId: mostly(['AKIAEXAMPLE0000000000'], ['']), ...sometimes({ UserName: user() }) }),
      CreateOpenIDConnectProvider: () => ({ Url: mostly([issuer.url], ['https://example.com', 'http://x', 'not a url', 'https://example.com/a?b']),
        'ClientIDList.member.1': mostly(['client']), 'ThumbprintList.member.1': mostly(['0'.repeat(40)], ['x']) }),
      GetOpenIDConnectProvider: () => ({ OpenIDConnectProviderArn: provider() }), DeleteOpenIDConnectProvider: () => ({ OpenIDConnectProviderArn: provider() }),
      AddClientIDToOpenIDConnectProvider: () => ({ OpenIDConnectProviderArn: provider(), ClientID: mostly(['client', 'other']) }),
      RemoveClientIDFromOpenIDConnectProvider: () => ({ OpenIDConnectProviderArn: provider(), ClientID: mostly(['client', 'other']) }),
      UpdateOpenIDConnectProviderThumbprint: () => ({ OpenIDConnectProviderArn: provider(), 'ThumbprintList.member.1': mostly(['1'.repeat(40)], ['x']) }),
      ListOpenIDConnectProviders: () => ({}), GetAccountSummary: () => ({}), GetLoginProfile: () => sometimes({ UserName: user() }),
      ...Object.fromEntries(Object.entries(holder).flatMap(([title, [name, value]]) => [
        [`Put${title}Policy`, () => ({ [name]: value(), PolicyName: mostly(['own', 'p']), PolicyDocument: policy() })],
        [`Get${title}Policy`, () => ({ [name]: value(), PolicyName: mostly(['own', 'p']) })], [`Delete${title}Policy`, () => ({ [name]: value(), PolicyName: mostly(['own', 'p']) })],
        [`List${title}Policies`, () => ({ [name]: value(), ...paging() })], [`Attach${title}Policy`, () => ({ [name]: value(), PolicyArn: policyArn() })],
        [`Detach${title}Policy`, () => ({ [name]: value(), PolicyArn: policyArn() })], [`ListAttached${title}Policies`, () => ({ [name]: value(), ...paging() })],
        ...title === 'Group' ? [] : [[`Tag${title}`, () => ({ [name]: value(), ...tags() })], [`Untag${title}`, () => ({ [name]: value(), 'TagKeys.member.1': mostly(['team', 'a']) })],
          [`List${title}Tags`, () => ({ [name]: value(), ...paging() })], [`Put${title}PermissionsBoundary`, () => ({ [name]: value(), PermissionsBoundary: policyArn() })],
          [`Delete${title}PermissionsBoundary`, () => ({ [name]: value() })]],
      ])),
    };
    const roleArn = () => mostly([`arn:aws:iam::${account}:role/r1`, `arn:aws:iam::${account}:role/r2`], [`arn:aws:iam::${account}:role/missing`, 'arn:aws:iam::222222222222:role/r1', 'x']);
    const duration = () => sometimes({ DurationSeconds: mostly(['900', '3600'], ['899', '129601', 'x']) });
    const sessionPolicy = () => sometimes({ Policy: policy() });
    const managedPolicies = () => sometimes(Object.fromEntries(some(3, (_, index) => [`PolicyArns.member.${mostly([index + 1], [index + 2])}.arn`, policyArn()])));
    const tokens = {
      AssumeRole: () => ({ RoleArn: roleArn(), RoleSessionName: mostly(['job', 'fuzz'], ['', 'x'.repeat(100), 'a b']), ...duration(), ...sessionPolicy(), ...managedPolicies(),
        ...sometimes({ ExternalId: 'e' }), ...sometimes(tags()), ...sometimes({ 'TransitiveTagKeys.member.1': 'team' }),
        ...sometimes({ SourceIdentity: mostly(['ana@example.com', 'bob'], ['a', 'aws:x', 'x'.repeat(70)]) }) }),
      GetSessionToken: duration, GetCallerIdentity: () => ({}),
      GetFederationToken: () => ({ Name: mostly(['fed'], ['', 'x'.repeat(40)]), ...duration(), ...sessionPolicy(), ...managedPolicies(), ...sometimes(tags()) }),
    };
    const now = () => Math.floor(Date.now() / 1000);
    /** Tokens of the provider with random claims, and tokens that nobody may take for its own. */
    const webTokens = {
      good: () => issuer.token({ sub: mostly(['user:ana', 'user:bob']), aud: mostly(['lake', 'app', ['lake', 'other']]), ...sometimes({ amr: ['pwd', 'mfa'] }),
        ...sometimes({ 'https://aws.amazon.com/tags': { principal_tags: { team: [mostly(['data', 'other'])] }, transitive_tag_keys: ['team'] } }),
        ...sometimes({ 'https://aws.amazon.com/source_identity': mostly(['ana@example.com'], ['', 5, 'a b']) }) }),
      expired: () => issuer.token({ iat: now() - 7200, exp: now() - 3600 }),
      later: () => issuer.token({ nbf: now() + 3600 }),
      stranger: () => issuer.token({ iss: 'https://other.example.test' }),
      audience: () => issuer.token({ aud: 'nobody' }),
      unsigned: () => issuer.token({}, { header: { alg: 'none' }, signature: '' }),
      confused: () => issuer.confusedToken({}),
      changed: () => { const [head, , signature] = issuer.token().split('.'); return `${head}.${Buffer.from(JSON.stringify({ iss: issuer.url, sub: 'user:root', aud: 'lake', exp: now() + 600 })).toString('base64url')}.${signature}`; },
      broken: () => mostly(['a.b.c', 'eyJhbGciOiJub25lIn0.e30.'], ['', 'x'.repeat(5000)]),
    };
    tokens.AssumeRoleWithWebIdentity = () => ({ RoleArn: roleArn(), RoleSessionName: 'job', WebIdentityToken: webTokens.good() });
    await call('CreateOpenIDConnectProvider', { Url: issuer.url, 'ClientIDList.member.1': 'lake', 'ClientIDList.member.2': 'app' });
    let federations = 0;
    /** Now and then a parameter that the action does not take, or none of those it needs. */
    const spoil = (parameters) => {
      const choice = random();
      if (choice < 0.04) return {};
      if (choice < 0.08) return { ...parameters, [mostly(['UserName', 'PolicyArn', 'Unknown', 'Tags.member.1.Key'])]: 'x' };
      return parameters;
    };
    for (let round = 0; round < 300 * rounds; round++) {
      const choice = random();
      if (choice < 0.45) {
        const action = random() < 0.02 ? 'Nonsense' : pick(Object.keys(actions));
        await call(action, spoil(actions[action]?.() ?? {}), mostly(['owner', 'owner', 'owner', 'owner', 'admin', 'reader', fuzz], ['guest']));
      } else if (choice < 0.52) {
        // Only tokens of the provider that are signed, in time and for one of its clients get a session.
        const kind = random() < 0.4 ? 'good' : pick(Object.keys(webTokens));
        if (random() < 0.5) {
          // The fuzz takes the provider and roles away now and then.
          await call('CreateOpenIDConnectProvider', { Url: issuer.url, 'ClientIDList.member.1': 'lake', 'ClientIDList.member.2': 'app' });
          const name = pick(['r1', 'r2']);
          const trust = federated();
          if ((await call('CreateRole', { RoleName: name, AssumeRolePolicyDocument: trust })).status !== 200) await call('UpdateAssumeRolePolicy', { RoleName: name, PolicyDocument: trust });
          await call('AttachRolePolicy', { RoleName: name, PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess' });
        }
        const parameters = { RoleArn: roleArn(), RoleSessionName: 'job', WebIdentityToken: webTokens[kind](), ...sometimes({ Policy: policy() }), ...managedPolicies() };
        const result = await call('AssumeRoleWithWebIdentity', parameters, null, 'sts');
        assert.ok(result.status !== 200 || kind === 'good', `a token that is ${kind} got a session: ${result.text}`);
        if (result.status === 200) {
          federations++;
          const credentials = { accessKeyId: element(result.text, 'AccessKeyId'), secretAccessKey: element(result.text, 'SecretAccessKey'), sessionToken: element(result.text, 'SessionToken') };
          const [method, target] = pick(tries)();
          await check(s3, method, target, { user: credentials, body: method === 'PUT' ? 'x' : '' });
        }
      } else if (choice < 0.6) {
        const action = pick(Object.keys(tokens));
        const result = await call(action, spoil(tokens[action]()), mostly(['owner', 'admin', fuzz, 'reader']), 'sts');
        const sessionToken = element(result.text, 'SessionToken');
        if (sessionToken) {
          const credentials = { accessKeyId: element(result.text, 'AccessKeyId'), secretAccessKey: element(result.text, 'SecretAccessKey'), sessionToken };
          const [method, target] = pick(tries)();
          await check(s3, method, target, { user: credentials, body: method === 'PUT' ? 'x' : '' });
        }
      } else {
        if (random() < 0.7) await call('PutUserPolicy', { UserName: 'fuzz', PolicyName: 'own', PolicyDocument: policy() });
        else await check(s3, 'PUT', `/${Bucket}?policy`, { body: policy({ principal: true }) });
        if (random() < 0.1) await call('PutUserPermissionsBoundary', { UserName: 'fuzz', PermissionsBoundary: policyArn() });
        else if (random() < 0.1) await call('DeleteUserPermissionsBoundary', { UserName: 'fuzz' });
        for (const make of [pick(tries), pick(tries)]) {
          const [method, target] = make();
          await check(s3, method, target, { user: pick([fuzz, fuzz, 'reader', 'guest', null]), body: method === 'PUT' ? 'x' : '',
            headers: random() < 0.2 ? { 'x-amz-acl': 'public-read' } : {} });
        }
      }
    }
    t.diagnostic(`${federations} sessions for tokens of the provider`);
    // The owner can still change the bucket, whatever the fuzz left as its policy.
    assert.equal((await check(s3, 'DELETE', `/${Bucket}?policy`)).status, 204);
  } finally {
    report(t);
    await s3.stop();
  }
});

test('a statement that denies never grants, a permissions boundary never adds, and only a public statement lets anybody in', async (t) => {
  const numbers = generator(firstSeed + 4);
  const { random, pick, some } = numbers;
  const { statement, policy } = policies(numbers);
  const s3 = await startServer();
  try {
    await s3.run('CreateBucket', { Bucket });
    await s3.run('PutPublicAccessBlock', { Bucket, PublicAccessBlockConfiguration: { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false } });
    await s3.put(Bucket, 'data', 'content', { Tagging: 'a=data' });
    const iam = (Action, parameters) => check(s3, 'POST', '/', {
      service: 'iam', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ Action, Version: '2010-05-08', ...parameters }).toString(),
    });
    await iam('CreateUser', { UserName: 'fuzz', 'Tags.member.1.Key': 'team', 'Tags.member.1.Value': 'data' });
    const created = await iam('CreateAccessKey', { UserName: 'fuzz' });
    const element = (text, name) => new RegExp(`<${name}>([^<]*)</${name}>`, 'u').exec(text)?.[1];
    const fuzz = { accessKeyId: element(created.text, 'AccessKeyId'), secretAccessKey: element(created.text, 'SecretAccessKey') };
    // Requests whose answer depends on nothing but the policies: none of them removes anything, or reads what another one writes.
    const requests = [
      () => ({ method: 'GET', path: `/${Bucket}/data` }), () => ({ method: 'HEAD', path: `/${Bucket}/data` }), () => ({ method: 'GET', path: `/${Bucket}/data?tagging` }),
      () => ({ method: 'GET', path: `/${Bucket}?list-type=2&prefix=${pick(['a', 'fuzz/', ''])}&max-keys=${pick(['1', '20'])}${pick(['', '&delimiter=/'])}` }),
      () => ({ method: 'PUT', path: `/${Bucket}/fuzz/${pick(['a', 'fuzz', 'b'])}`, body: 'x', headers: pick([{}, { 'x-amz-tagging': 'a=x' }, { 'x-amz-acl': 'private' }]) }),
      () => ({ method: 'GET', path: '/' }), () => ({ method: 'GET', path: `/${Bucket}?acl` }),
    ];
    /** A refusal of any kind: some come before the check of access, such as one for an ACL in a bucket without ACLs. */
    const denied = async (request, user) => (await check(s3, request.method, request.path, { body: '', ...request, user })).status >= 400;
    const isPublic = (text) => {
      const { Statement } = JSON.parse(text);
      return [Statement].flat().some(({ Effect, Principal, NotPrincipal }) => /allow/iu.test(Effect)
        && (NotPrincipal !== undefined || Principal === '*' || [Principal?.AWS].flat().includes('*')));
    };
    /** Often with a statement that allows much, so that there is something to take away. */
    const userPolicy = () => random() < 0.3 ? policy() : JSON.stringify({ Version: '2012-10-17', Statement: [
      { Effect: 'Allow', Action: pick(['s3:*', 's3:Get*', 's3:GetObject', 's3:ListBucket', 's3:PutObject', '*', ['s3:GetObject', 's3:ListBucket', 's3:PutObject']]),
        Resource: pick(['*', `arn:aws:s3:::${Bucket}/*`, `arn:aws:s3:::${Bucket}`, [`arn:aws:s3:::${Bucket}`, `arn:aws:s3:::${Bucket}/*`]]) },
      ...random() < 0.6 ? some(2, () => statement()) : [],
    ] });
    const statements = (text) => text ? [JSON.parse(text).Statement].flat() : [];
    /** The policy with one more statement. Its version stays, since variables are only text in the older one. */
    const adding = (text, statement) => {
      const { Version } = text ? JSON.parse(text) : { Version: '2012-10-17' };
      return JSON.stringify({ ...Version === undefined ? {} : { Version }, Statement: [...statements(text), statement] });
    };
    const compared = { deny: 0, allow: 0, all: 0, boundary: 0, open: 0, closed: 0 };
    let [grants, boundaries] = [0, 0];
    for (let round = 0; round < 150 * rounds; round++) {
      const user = userPolicy();
      if ((await iam('PutUserPolicy', { UserName: 'fuzz', PolicyName: 'own', PolicyDocument: user })).status !== 200) continue;
      let bucket = random() < 0.6 ? policy({ principal: true }) : undefined;
      if (bucket && (await check(s3, 'PUT', `/${Bucket}?policy`, { body: bucket })).status !== 204) bucket = undefined;
      if (!bucket) await check(s3, 'DELETE', `/${Bucket}?policy`);
      const tried = some(4, () => pick(requests)());
      const before = [];
      for (const request of tried) before.push(await denied(request, fuzz));
      grants += before.filter((refused) => !refused).length;

      // Nobody gets in without a statement for everybody.
      if (!bucket || !isPublic(bucket)) {
        for (const request of tried) assert.ok(await denied(request, null), `${request.method} ${request.path} without a signature, with the bucket policy ${bucket}`);
      }

      // A permissions boundary only takes away: one that allows everything changes nothing, and one that denies everything leaves nothing.
      if (random() < 0.25) {
        // In turns, since there are few of these rounds.
        const kind = ['boundary', 'open', 'boundary', 'closed'][boundaries++ % 4];
        const boundary = { open: JSON.stringify({ Version: '2012-10-17', Statement: { Effect: 'Allow', Action: '*', Resource: '*' } }),
          closed: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }, { Effect: 'Deny', Action: 's3:*', Resource: '*' }] }) }[kind] ?? userPolicy();
        const created = await iam('CreatePolicy', { PolicyName: 'edge', PolicyDocument: boundary });
        if (created.status !== 200) continue;
        const PermissionsBoundary = element(created.text, 'Arn');
        assert.equal((await iam('PutUserPermissionsBoundary', { UserName: 'fuzz', PermissionsBoundary })).status, 200);
        for (const [index, request] of tried.entries()) {
          if (kind === 'boundary' && !before[index]) continue;
          compared[kind]++;
          const now = await denied(request, fuzz);
          assert.equal(now, kind === 'open' ? before[index] : true, `${request.method} ${request.path} was ${before[index] ? 'refused' : 'allowed'}, and is ${now ? 'refused' : 'allowed'} `
            + `with the permissions boundary ${boundary}. User ${user}, bucket ${bucket}`);
        }
        assert.equal((await iam('DeleteUserPermissionsBoundary', { UserName: 'fuzz' })).status, 200);
        assert.equal((await iam('DeletePolicy', { PolicyArn: PermissionsBoundary })).status, 200);
        continue;
      }

      // One more statement, in the policy of the user or of the bucket. One that denies takes nothing away, one that allows adds nothing.
      const kind = pick(['deny', 'deny', 'allow', 'allow', 'allow', 'all']);
      const added = kind === 'all' ? { Effect: 'Deny', Action: '*', Resource: '*' } : statement({ effect: kind === 'deny' ? 'Deny' : 'Allow', principal: true });
      const inBucket = kind !== 'all' && random() < 0.4;
      if (inBucket) {
        const changed = adding(bucket, added);
        if ((await check(s3, 'PUT', `/${Bucket}?policy`, { body: changed })).status !== 204) continue;
        bucket = changed;
      } else {
        const { Principal, NotPrincipal, ...withoutPrincipal } = added;
        const changed = adding(user, withoutPrincipal);
        if ((await iam('PutUserPolicy', { UserName: 'fuzz', PolicyName: 'own', PolicyDocument: changed })).status !== 200) continue;
      }
      for (const [index, request] of tried.entries()) {
        if (kind !== 'all' && before[index] !== (kind === 'deny')) continue;
        compared[kind]++;
        const now = await denied(request, fuzz);
        assert.equal(now, kind !== 'allow', `${request.method} ${request.path} was ${before[index] ? 'refused' : 'allowed'}, and is ${now ? 'refused' : 'allowed'} after `
          + `${JSON.stringify(added)} was added to the ${inBucket ? 'bucket' : 'user'}. User ${user}, bucket ${bucket}`);
      }
    }
    t.diagnostic(`${JSON.stringify(compared)} compared, ${grants} requests allowed`);
    assert.ok(compared.deny > 5 * rounds && compared.allow > 2 * rounds && compared.all > 5 * rounds && compared.boundary > rounds && compared.open > 2 * rounds
      && compared.closed > 2 * rounds && grants > 10 * rounds, `${JSON.stringify(compared)} compared, ${grants} requests allowed`);
  } finally {
    report(t);
    await s3.stop();
  }
});
