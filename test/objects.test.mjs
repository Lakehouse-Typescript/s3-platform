import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { after, before, test } from 'node:test';
import { LocalKeyProvider } from '../dist/index.js';
import { checksumAlgorithms, createChecksum } from '../dist/protocol/checksums.js';
import { errorCode, eventually, fails, startServer } from './support/server.mjs';

const keyProvider = new LocalKeyProvider({ 'aws/s3': randomBytes(32).toString('base64'), 'my-key': randomBytes(32).toString('base64') });
const mib = 1024 ** 2;
let s3;
before(async () => { s3 = await startServer({ keyProvider, allowInsecureCustomerKeys: true, bucketDefaults: 'legacy' }); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const invalid = fails(400, 'InvalidArgument');
const badRequest = fails(400, 'InvalidRequest');
const denied = fails(403, 'AccessDenied');
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
const keysOf = (result) => (result.Contents ?? []).map(({ Key }) => Key);

test('keeps every header and all user metadata of an object', async () => {
  const Bucket = await s3.bucket();
  const sent = {
    ContentType: 'text/plain; charset=utf-8', ContentEncoding: 'gzip', ContentDisposition: 'attachment', ContentLanguage: 'vi', CacheControl: 'max-age=60',
    ExpiresString: 'Thu, 01 Jan 2032 00:00:00 GMT', Metadata: { one: '1', two: 'zwei' }, StorageClass: 'STANDARD_IA', WebsiteRedirectLocation: '/there',
  };
  const { ExpiresString, ...input } = sent;
  await s3.put(Bucket, 'a', 'body', { ...input, Expires: new Date(ExpiresString), Tagging: 'a=1&b=%20' });
  for (const result of [await s3.get(Bucket, 'a'), await s3.run('HeadObject', { Bucket, Key: 'a' })]) {
    for (const [name, value] of Object.entries(sent)) assert.deepEqual(result[name], value, name);
    assert.deepEqual([result.TagCount, result.ContentLength, result.AcceptRanges], [2, 4, 'bytes']);
  }
  await s3.put(Bucket, 'plain');
  assert.equal((await s3.run('HeadObject', { Bucket, Key: 'plain' })).ContentType, 'application/octet-stream');
  for (const [more, check] of [
    [{ Metadata: { big: 'x'.repeat(2049) } }, fails(400, 'MetadataTooLarge')], [{ StorageClass: 'FAST' }, fails(400, 'InvalidStorageClass')],
    [{ WebsiteRedirectLocation: 'there' }, invalid], [{ Tagging: 'a=1&a=2' }, fails(400)], [{ Tagging: Array.from({ length: 11 }, (_, i) => `k${i}=v`).join('&') }, fails(400)],
  ]) await assert.rejects(s3.put(Bucket, 'x', '', more), check, JSON.stringify(more).slice(0, 80));
  await assert.rejects(s3.put(Bucket, 'x'.repeat(1025)), fails(400, 'KeyTooLongError'));
});

test('reads ranges, and resumes a download only of the same object', async () => {
  const Bucket = await s3.bucket();
  const bytes = randomBytes(3 * mib);
  const { ETag } = await s3.put(Bucket, 'a', bytes);
  const headers = await s3.run('HeadObject', { Bucket, Key: 'a' });
  const range = (value, more = {}) => s3.raw('GET', `/${Bucket}/a`, { headers: { range: value, ...more } });
  for (const [value, start, end] of [['bytes=0-0', 0, 1], ['bytes=1048570-1048590', 1048570, 1048591], ['bytes=3145700-', 3145700, 3145728], ['bytes=-5', 3145723, 3145728], ['bytes=5-99999999', 5, 3145728]]) {
    const result = await range(value);
    assert.equal(result.status, 206);
    assert.equal(result.headers['content-range'], `bytes ${start}-${end - 1}/${bytes.length}`);
    assert.ok(result.bytes.equals(bytes.subarray(start, end)), value);
  }
  assert.equal(errorCode((await range('bytes=3145728-')).text), 'InvalidRange');
  for (const value of ['bytes=5-1', 'lines=1-2', 'bytes=0-1,3-4']) assert.equal((await range(value)).status, 200, value);
  assert.equal((await range('bytes=0-1', { 'if-range': ETag })).status, 206);
  assert.equal((await range('bytes=0-1', { 'if-range': headers.LastModified.toUTCString() })).status, 206);
  assert.equal((await range('bytes=0-1', { 'if-range': '"another"' })).status, 200);
  assert.equal((await range('bytes=0-1', { 'if-range': 'Thu, 01 Jan 1998 00:00:00 GMT' })).status, 200);
  const head = await s3.raw('HEAD', `/${Bucket}/a`, { headers: { range: 'bytes=0-9' } });
  assert.deepEqual([head.status, head.headers['content-length'], head.bytes.length], [206, '10', 0]);
});

test('parallel downloads never get the data of another one', async () => {
  const Bucket = await s3.bucket();
  const objects = await Promise.all([150_000, 600_001, 1_300_000, 2_500_000, 3 * mib].map(async (size, index) => {
    const bytes = randomBytes(size);
    await s3.put(Bucket, String(index), bytes, index % 2 ? { ServerSideEncryption: 'AES256' } : {});
    return { Key: String(index), bytes };
  }));
  const parts = [randomBytes(5 * mib), randomBytes(700_000)];
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'parts' });
  const Parts = await Promise.all(parts.map(async (Body, index) => {
    const { ETag } = await s3.run('UploadPart', { Bucket, Key: 'parts', UploadId, PartNumber: index + 1, Body });
    return { ETag, PartNumber: index + 1 };
  }));
  await s3.run('CompleteMultipartUpload', { Bucket, Key: 'parts', UploadId, MultipartUpload: { Parts } });
  objects.push({ Key: 'parts', bytes: Buffer.concat(parts) });
  const download = async (index) => {
    const { Key, bytes } = objects[index % objects.length];
    const start = index % 3 ? 0 : Math.floor(bytes.length / 7);
    const { Body } = await s3.run('GetObject', { Bucket, Key, Range: `bytes=${start}-` });
    const chunks = [];
    for await (const chunk of Body) {
      chunks.push(chunk);
      // Some clients are slow, and some go away in the middle.
      if (index % 4 === 1) await new Promise((resolve) => { setTimeout(resolve, 1); });
      if (index % 9 === 8 && chunks.length > 5) { Body.destroy(); return; }
    }
    assert.ok(Buffer.concat(chunks).equals(bytes.subarray(start)), `${Key} from ${start}`);
  };
  for (let round = 0; round < 3; round++) await Promise.all(Array.from({ length: 40 }, (_, index) => download(index + round)));

  // Whoever reads from the store directly can keep the pieces.
  const opened = await s3.store.openObject({ bucket: Bucket, key: 'parts' });
  const pieces = [];
  for await (const piece of opened.read()) { pieces.push(piece); if (pieces.length === 3) await Promise.all(Array.from({ length: 10 }, (_, index) => download(index * 9))); }
  await opened.close();
  assert.ok(Buffer.concat(pieces).equals(objects.at(-1).bytes));
});

test('conditions guard reads, writes and deletions', async () => {
  const Bucket = await s3.bucket();
  const { ETag } = await s3.put(Bucket, 'a', 'one', { IfNoneMatch: '*' });
  const failed = fails(412, 'PreconditionFailed');
  await assert.rejects(s3.put(Bucket, 'a', 'two', { IfNoneMatch: '*' }), failed);
  await assert.rejects(s3.put(Bucket, 'a', 'two', { IfMatch: '"other"' }), failed);
  await assert.rejects(s3.put(Bucket, 'missing', 'two', { IfMatch: ETag }), fails(404, 'NoSuchKey'));
  await s3.get(Bucket, 'a', { IfMatch: ETag });
  await assert.rejects(s3.get(Bucket, 'a', { IfMatch: '"other"' }), failed);
  await assert.rejects(s3.get(Bucket, 'a', { IfNoneMatch: ETag }), fails(304));
  await assert.rejects(s3.get(Bucket, 'a', { IfModifiedSince: new Date(Date.now() - 1000 + 1000) }), fails(304));
  await assert.rejects(s3.get(Bucket, 'a', { IfUnmodifiedSince: new Date(0) }), failed);
  await assert.rejects(s3.run('DeleteObject', { Bucket, Key: 'a', IfMatch: '"other"' }), failed);
  await s3.put(Bucket, 'a', 'two', { IfMatch: ETag });
  // Of many writers that expect the same version, exactly one wins.
  const { ETag: current } = await s3.run('HeadObject', { Bucket, Key: 'a' });
  const results = await Promise.allSettled(Array.from({ length: 20 }, (_, index) => s3.put(Bucket, 'a', `writer ${index}`, { IfMatch: current })));
  assert.equal(results.filter(({ status }) => status === 'fulfilled').length, 1);
  await s3.run('DeleteObject', { Bucket, Key: 'a', IfMatch: (await s3.run('HeadObject', { Bucket, Key: 'a' })).ETag });
  await assert.rejects(s3.get(Bucket, 'a'), fails(404, 'NoSuchKey'));
});

test('checks what the client says about the body', async () => {
  const Bucket = await s3.bucket();
  const checksum = createHash('sha256').update('body').digest('base64');
  const stored = await s3.put(Bucket, 'a', 'body', { ChecksumSHA256: checksum });
  assert.equal(stored.ChecksumSHA256, checksum);
  assert.equal((await s3.get(Bucket, 'a', { ChecksumMode: 'ENABLED' })).ChecksumSHA256, checksum);
  for (const [headers, code] of [
    [{ 'content-md5': createHash('md5').update('other').digest('base64') }, 'BadDigest'], [{ 'content-md5': 'nonsense' }, 'InvalidDigest'],
    [{ 'x-amz-checksum-sha256': createHash('sha256').update('other').digest('base64') }, 'BadDigest'], [{ 'x-amz-checksum-sha256': 'nonsense' }, 'InvalidRequest'],
    [{ 'x-amz-checksum-crc32': 'AAAAAA==', 'x-amz-checksum-sha256': checksum }, 'InvalidRequest'], [{ 'x-amz-sdk-checksum-algorithm': 'MD9' }, 'InvalidRequest'],
  ]) assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/b`, { body: 'body', headers })).text), code, JSON.stringify(headers));
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/b`, { body: 'body', signed: 'other' })).text), 'XAmzContentSHA256Mismatch');
  await assert.rejects(s3.get(Bucket, 'b'), fails(404, 'NoSuchKey'));
});

test('keeps each of the checksums that S3 knows, for objects and for parts', async () => {
  const Bucket = await s3.bucket();
  const [first, second] = [randomBytes(5 * mib), randomBytes(1000)];
  const digest = (algorithm, ...pieces) => {
    const checksum = createChecksum(algorithm);
    for (const piece of pieces) checksum.update(piece);
    return checksum.digest();
  };
  assert.equal(checksumAlgorithms.length, 10);
  for (const algorithm of checksumAlgorithms) {
    const [Key, ChecksumAlgorithm, name] = [algorithm, algorithm.toUpperCase(), 'Checksum' + algorithm.toUpperCase()];
    const value = digest(algorithm, second).toString('base64');
    const stored = await s3.put(Bucket, Key, second, { [name]: value });
    assert.deepEqual([stored[name], stored.ChecksumType, stored.ETag], [value, 'FULL_OBJECT', `"${md5(second)}"`]);
    const others = checksumAlgorithms.filter((other) => other !== algorithm);
    for (const result of [await s3.run('HeadObject', { Bucket, Key, ChecksumMode: 'ENABLED' }), (await s3.run('GetObjectAttributes', { Bucket, Key, ObjectAttributes: ['Checksum'] })).Checksum]) {
      assert.deepEqual([result[name], result.ChecksumType], [value, 'FULL_OBJECT']);
      for (const other of others) assert.equal(result['Checksum' + other.toUpperCase()], undefined);
    }
    assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/bad`, { body: 'other', headers: { ['x-amz-checksum-' + algorithm]: value } })).text), 'BadDigest');
    // A copy computes it anew if another one was asked for, and here from an object that has only the default.
    await s3.put(Bucket, 'plain', second);
    assert.equal((await s3.run('CopyObject', { Bucket, Key: 'copy', CopySource: `${Bucket}/plain`, ChecksumAlgorithm })).CopyObjectResult[name], value);

    const ChecksumType = algorithm === 'crc64nvme' ? 'FULL_OBJECT' : 'COMPOSITE';
    const { UploadId, ...created } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'parts', ChecksumAlgorithm });
    assert.deepEqual([created.ChecksumAlgorithm, created.ChecksumType], [ChecksumAlgorithm, ChecksumType]);
    const Parts = [];
    for (const [index, Body] of [first, second].entries()) {
      const part = await s3.run('UploadPart', { Bucket, Key: 'parts', UploadId, PartNumber: index + 1, Body, [name]: digest(algorithm, Body).toString('base64') });
      Parts.push({ PartNumber: index + 1, ETag: part.ETag, [name]: part[name] });
    }
    const listed = await s3.run('ListParts', { Bucket, Key: 'parts', UploadId });
    assert.deepEqual(listed.Parts.map((part) => part[name]), Parts.map((part) => part[name]));
    const wrong = [Parts[0], { ...Parts[1], [name]: Parts[0][name] }];
    await assert.rejects(s3.run('CompleteMultipartUpload', { Bucket, Key: 'parts', UploadId, MultipartUpload: { Parts: wrong } }), fails(400, 'InvalidPart'));
    const done = await s3.run('CompleteMultipartUpload', { Bucket, Key: 'parts', UploadId, MultipartUpload: { Parts } });
    const whole = ChecksumType === 'FULL_OBJECT' ? digest(algorithm, first, second).toString('base64')
      : digest(algorithm, digest(algorithm, first), digest(algorithm, second)).toString('base64') + '-2';
    assert.deepEqual([done[name], done.ChecksumType], [whole, ChecksumType]);
    assert.deepEqual((await s3.run('ListObjectsV2', { Bucket, Prefix: 'parts' })).Contents[0].ChecksumAlgorithm, [ChecksumAlgorithm]);
  }
  assert.deepEqual((await s3.store.verify()).damaged, []);
});

test('refuses requests that make no sense, and says why', async () => {
  const Bucket = await s3.bucket({ ObjectLockEnabledForBucket: true });
  await s3.put(Bucket, 'key');
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'open' });
  const key = `/${Bucket}/key`;
  const tags = (...pairs) => `<Tagging><TagSet>${pairs.map(([name, value]) => `<Tag><Key>${name}</Key><Value>${value}</Value></Tag>`).join('')}</TagSet></Tagging>`;
  for (const [method, path, code, headers = {}, body = ''] of [
    ['PUT', `${key}?partNumber=1`, 'InvalidArgument'],
    ['GET', `${key}?partNumber=0`, 'InvalidArgument'], ['GET', `${key}?partNumber=x`, 'InvalidArgument'], ['GET', `${key}?partNumber=10001`, 'InvalidArgument'],
    ['GET', `${key}?partNumber=2`, 'InvalidPartNumber'], ['GET', `${key}?partNumber=1`, 'InvalidRequest', { range: 'bytes=0-1' }],
    ['GET', key, 'InvalidArgument', { 'x-amz-server-side-encryption': 'AES256' }],
    ['PUT', key, 'InvalidArgument', { 'x-amz-object-lock-mode': 'GOVERNANCE', 'x-amz-object-lock-retain-until-date': 'tomorrow' }],
    ['PUT', key, 'InvalidArgument', { 'x-amz-object-lock-mode': 'GOVERNANCE', 'x-amz-object-lock-retain-until-date': '2001-01-01T00:00:00Z' }],
    ['PUT', key, 'InvalidArgument', { 'x-amz-server-side-encryption': 'AES256', 'x-amz-server-side-encryption-bucket-key-enabled': 'perhaps' }],
    ['PUT', key, 'InvalidTag', { 'x-amz-tagging': `a=${'x'.repeat(257)}` }], ['PUT', key, 'InvalidTag', { 'x-amz-tagging': 'a=%3Cb%3E' }],
    ['PUT', `${key}?tagging`, 'InvalidTag', {}, tags(['a', '1'], ['a', '2'])],
    ['PUT', `${key}?tagging`, 'MaxMessageLengthExceeded', {}, tags(['a', ' '.repeat(2 * mib)])],
    ['POST', `/${Bucket}/new?uploads`, 'InvalidRequest', { 'x-amz-checksum-algorithm': 'SHA256', 'x-amz-checksum-type': 'HALF' }],
    ['DELETE', `/${Bucket}/open?uploadId=${UploadId}`, 'PreconditionFailed', { 'x-amz-if-match-initiated-time': 'Mon, 01 Jan 2001 00:00:00 GMT' }],
    ['PUT', `/${Bucket}?acl`, 'MalformedACLError', {}, `<AccessControlPolicy><Owner><ID>${s3.accounts.byId('111111111111').canonicalId}</ID></Owner><AccessControlList><Grant><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`],
  ]) {
    const answer = await s3.raw(method, path, { headers, body });
    assert.equal(errorCode(answer.text), code, `${method} ${path.slice(0, 60)} ${JSON.stringify(headers).slice(0, 100)}\n${answer.text.slice(0, 300)}`);
    assert.match(answer.text, /<Message>.+<\/Message>/u);
  }
  // Nothing of this had an effect.
  assert.equal((await s3.run('ListObjectVersions', { Bucket })).Versions.length, 1);
  assert.equal((await s3.raw('GET', `${key}?partNumber=1`)).text, 'data');
  const listed = (await s3.run('ListMultipartUploads', { Bucket })).Uploads;
  assert.equal(listed.length, 1);
  assert.equal((await s3.raw('DELETE', `/${Bucket}/open?uploadId=${UploadId}`, { headers: { 'x-amz-if-match-initiated-time': listed[0].Initiated.toUTCString() } })).status, 204);
});

test('lists objects with prefixes, delimiters and pages', async () => {
  const Bucket = await s3.bucket();
  for (const key of ['a', 'b/1', 'b/2', 'c d', 'é', 'z&<>']) await s3.put(Bucket, key);
  const list = (more, command = 'ListObjectsV2') => s3.run(command, { Bucket, ...more });
  assert.deepEqual(keysOf(await list()), ['a', 'b/1', 'b/2', 'c d', 'z&<>', 'é']);
  const grouped = await list({ Delimiter: '/' });
  assert.deepEqual([keysOf(grouped), grouped.CommonPrefixes, grouped.KeyCount], [['a', 'c d', 'z&<>', 'é'], [{ Prefix: 'b/' }], 5]);
  const found = [];
  for (let ContinuationToken; ;) {
    const page = await list({ MaxKeys: 2, ContinuationToken, FetchOwner: true });
    found.push(...keysOf(page));
    assert.ok(page.Contents.every(({ Owner }) => Owner.ID));
    if (!page.IsTruncated) break;
    ContinuationToken = page.NextContinuationToken;
  }
  assert.equal(found.length, 6);
  assert.deepEqual(keysOf(await list({ StartAfter: 'b/1', Prefix: 'b' })), ['b/2']);
  const old = await list({ Delimiter: '/', MaxKeys: 2 }, 'ListObjects');
  assert.deepEqual([old.NextMarker, old.IsTruncated], ['b/', true]);
  assert.deepEqual(keysOf(await list({ Delimiter: '/', Marker: old.NextMarker }, 'ListObjects')), ['c d', 'z&<>', 'é']);
  assert.match((await s3.raw('GET', `/${Bucket}?encoding-type=url&prefix=z`)).text, /<Key>z%26%3C%3E<\/Key>/u);
  assert.equal(keysOf(await list({ MaxKeys: 0 })).length, 0);
  for (const query of ['max-keys=-1', 'max-keys=x', 'encoding-type=rot13', 'list-type=3', 'list-type=2&continuation-token=nonsense', 'list-type=2&continuation-token=']) {
    assert.equal(errorCode((await s3.raw('GET', `/${Bucket}?${query}`)).text), 'InvalidArgument', query);
  }
});

test('copies objects with their settings, or with new ones', async () => {
  const [Bucket, other] = [await s3.bucket(), await s3.bucket()];
  const bytes = randomBytes(300_000);
  await s3.put(Bucket, 'a b', bytes, { Metadata: { kind: 'first' }, ContentType: 'image/png', Tagging: 'x=1' });
  const copy = (Key, more = {}, target = other) => s3.run('CopyObject', { Bucket: target, Key, CopySource: `${Bucket}/a%20b`, ...more });
  await copy('same');
  const same = await s3.get(other, 'same');
  assert.ok(same.bytes.equals(bytes));
  assert.deepEqual([same.Metadata, same.ContentType, same.TagCount], [{ kind: 'first' }, 'image/png', 1]);
  await copy('new', { MetadataDirective: 'REPLACE', Metadata: { kind: 'second' }, TaggingDirective: 'REPLACE', Tagging: 'x=2&y=3', StorageClass: 'GLACIER_IR', ChecksumAlgorithm: 'SHA256' });
  const changed = await s3.get(other, 'new', { ChecksumMode: 'ENABLED' });
  assert.deepEqual([changed.Metadata, changed.TagCount, changed.StorageClass, changed.ChecksumSHA256], [{ kind: 'second' }, 2, 'GLACIER_IR', createHash('sha256').update(bytes).digest('base64')]);
  assert.ok(changed.bytes.equals(bytes));
  await assert.rejects(copy('a b', {}, Bucket), badRequest);
  await copy('a b', { MetadataDirective: 'REPLACE', Metadata: { kind: 'third' } }, Bucket);
  assert.deepEqual((await s3.get(Bucket, 'a b')).Metadata, { kind: 'third' });
  const { ETag } = await s3.run('HeadObject', { Bucket, Key: 'a b' });
  await copy('conditional', { CopySourceIfMatch: ETag });
  for (const condition of [{ CopySourceIfMatch: '"x"' }, { CopySourceIfNoneMatch: ETag }, { CopySourceIfModifiedSince: new Date(Date.now() + 1000) }, { CopySourceIfUnmodifiedSince: new Date(0) }, { IfNoneMatch: '*' }]) {
    await assert.rejects(copy('conditional', condition), fails(412, 'PreconditionFailed'), JSON.stringify(condition));
  }
  for (const [CopySource, check] of [
    [`${Bucket}/missing`, fails(404, 'NoSuchKey')], ['missing-bucket-name/x', fails(404, 'NoSuchBucket')], ['nothing', invalid], [`${Bucket}/a%20b?versionId=nonsense`, invalid],
  ]) await assert.rejects(copy('x', { CopySource }), check, CopySource);
  await assert.rejects(s3.run('CopyObject', { Bucket: other, Key: 'x', CopySource: `${Bucket}/a%20b` }, 'reader'), denied);
  await assert.rejects(copy('x', { MetadataDirective: 'KEEP' }), invalid);
});

test('deletes many objects at once', async () => {
  const Bucket = await s3.bucket();
  for (const key of ['a', 'b', 'c']) await s3.put(Bucket, key);
  const result = await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'a' }, { Key: 'b', ETag: '"wrong"' }, { Key: 'missing' }] } });
  assert.deepEqual(result.Deleted.map(({ Key }) => Key), ['a', 'missing']);
  assert.deepEqual(result.Errors.map(({ Key, Code }) => [Key, Code]), [['b', 'PreconditionFailed']]);
  assert.equal((await s3.run('DeleteObjects', { Bucket, Delete: { Quiet: true, Objects: [{ Key: 'b' }] } })).Deleted, undefined);
  assert.deepEqual(keysOf(await s3.run('ListObjectsV2', { Bucket })), ['c']);
  const refused = await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'c' }] } }, 'reader');
  assert.equal(refused.Errors[0].Code, 'AccessDenied');
  await assert.rejects(s3.run('DeleteObjects', { Bucket, Delete: { Objects: [] } }), fails(400, 'MalformedXML'));
});

test('versioning keeps old data until it is deleted for good', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'zero');
  await s3.run('PutBucketVersioning', { Bucket, VersioningConfiguration: { Status: 'Enabled' } });
  const one = await s3.put(Bucket, 'a', 'one');
  const marker = await s3.run('DeleteObject', { Bucket, Key: 'a' });
  assert.equal(marker.DeleteMarker, true);
  const missing = await s3.raw('GET', `/${Bucket}/a`);
  assert.deepEqual([missing.status, missing.headers['x-amz-delete-marker'], missing.headers['x-amz-version-id']], [404, 'true', marker.VersionId]);
  assert.equal((await s3.raw('GET', `/${Bucket}/a?versionId=${marker.VersionId}`)).status, 405);
  assert.equal((await s3.get(Bucket, 'a', { VersionId: 'null' })).bytes.toString(), 'zero');
  assert.equal((await s3.get(Bucket, 'a', { VersionId: one.VersionId })).bytes.toString(), 'one');
  const versions = await s3.run('ListObjectVersions', { Bucket });
  assert.deepEqual(versions.Versions.map(({ VersionId, IsLatest }) => [VersionId, IsLatest]), [[one.VersionId, false], ['null', false]]);
  assert.deepEqual(versions.DeleteMarkers.map(({ VersionId, IsLatest }) => [VersionId, IsLatest]), [[marker.VersionId, true]]);
  const first = await s3.run('ListObjectVersions', { Bucket, MaxKeys: 1 });
  const rest = await s3.run('ListObjectVersions', { Bucket, KeyMarker: first.NextKeyMarker, VersionIdMarker: first.NextVersionIdMarker });
  assert.equal(rest.Versions.length, 2);
  assert.equal(errorCode((await s3.raw('GET', `/${Bucket}?versions&version-id-marker=null`)).text), 'InvalidArgument');
  await s3.run('DeleteObject', { Bucket, Key: 'a', VersionId: marker.VersionId });
  assert.equal((await s3.get(Bucket, 'a')).bytes.toString(), 'one');
  await s3.run('CopyObject', { Bucket, Key: 'a', CopySource: `${Bucket}/a?versionId=null` });
  assert.equal((await s3.get(Bucket, 'a')).bytes.toString(), 'zero');
  await assert.rejects(s3.get(Bucket, 'a', { VersionId: 'nonsense' }), invalid);
  await assert.rejects(s3.get(Bucket, 'a', { VersionId: '0'.repeat(32) }), fails(404, 'NoSuchVersion'));
});

test('tags belong to a version', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a');
  const TagSet = [{ Key: 'k', Value: 'v' }];
  await s3.run('PutObjectTagging', { Bucket, Key: 'a', Tagging: { TagSet } });
  assert.deepEqual((await s3.run('GetObjectTagging', { Bucket, Key: 'a' })).TagSet, TagSet);
  await s3.run('DeleteObjectTagging', { Bucket, Key: 'a' });
  assert.deepEqual((await s3.run('GetObjectTagging', { Bucket, Key: 'a' })).TagSet, []);
  await assert.rejects(s3.run('PutObjectTagging', { Bucket, Key: 'a', Tagging: { TagSet: [{ Key: 'x'.repeat(129), Value: '' }] } }), fails(400, 'InvalidTag'));
  await assert.rejects(s3.run('PutObjectTagging', { Bucket, Key: 'missing', Tagging: { TagSet } }), fails(404, 'NoSuchKey'));
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/a?tagging`, { body: '<Tagging/>' })).text), 'MalformedXML');
});

test('Object Lock keeps versions from being deleted', async () => {
  const Bucket = await s3.bucket({ ObjectLockEnabledForBucket: true });
  const until = new Date(Date.now() + 86_400_000);
  const { VersionId } = await s3.put(Bucket, 'a', 'x', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: until });
  const address = { Bucket, Key: 'a', VersionId };
  const head = await s3.run('HeadObject', address);
  assert.deepEqual([head.ObjectLockMode, head.ObjectLockRetainUntilDate], ['GOVERNANCE', until]);
  await assert.rejects(s3.run('DeleteObject', address), denied);
  await s3.run('DeleteObject', { Bucket, Key: 'a' });
  const retain = (Retention, more) => s3.run('PutObjectRetention', { ...address, Retention, ...more });
  await assert.rejects(retain({ Mode: 'GOVERNANCE', RetainUntilDate: new Date(Date.now() + 1000) }), denied);
  await assert.rejects(retain({ Mode: 'COMPLIANCE', RetainUntilDate: until }), denied);
  await assert.rejects(retain({ Mode: 'GOVERNANCE', RetainUntilDate: new Date(0) }), invalid);
  await assert.rejects(retain({ Mode: 'GOVERNANCE' }), fails(400, 'MalformedXML'));
  await retain({ Mode: 'GOVERNANCE', RetainUntilDate: new Date(until.getTime() + 1000) });
  assert.equal((await s3.run('GetObjectRetention', address)).Retention.Mode, 'GOVERNANCE');
  await assert.rejects(s3.run('DeleteObject', { ...address, BypassGovernanceRetention: true }, 'nobody'), denied);
  const batch = await s3.run('DeleteObjects', { Bucket, Delete: { Objects: [{ Key: 'a', VersionId }] } });
  assert.equal(batch.Errors[0].Code, 'AccessDenied');
  await s3.run('PutObjectLegalHold', { ...address, LegalHold: { Status: 'ON' } });
  assert.equal((await s3.run('GetObjectLegalHold', address)).LegalHold.Status, 'ON');
  await assert.rejects(s3.run('DeleteObject', { ...address, BypassGovernanceRetention: true }), denied);
  await assert.rejects(s3.run('PutObjectLegalHold', { ...address, LegalHold: { Status: 'MAYBE' } }), fails(400, 'MalformedXML'));
  await s3.run('PutObjectLegalHold', { ...address, LegalHold: { Status: 'OFF' } });
  await s3.run('DeleteObject', { ...address, BypassGovernanceRetention: true });

  const strict = await s3.put(Bucket, 'b', 'x', { ObjectLockMode: 'COMPLIANCE', ObjectLockRetainUntilDate: until, ObjectLockLegalHoldStatus: 'OFF' });
  await assert.rejects(s3.run('DeleteObject', { Bucket, Key: 'b', VersionId: strict.VersionId, BypassGovernanceRetention: true }), denied);
  await s3.run('PutObjectLockConfiguration', { Bucket, ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Years: 1 } } } });
  await s3.put(Bucket, 'c');
  const { Retention } = await s3.run('GetObjectRetention', { Bucket, Key: 'c' });
  assert.ok(Retention.RetainUntilDate.getTime() > Date.now() + 364 * 86_400_000);
  await assert.rejects(s3.run('GetObjectLegalHold', { Bucket, Key: 'c' }), fails(404, 'NoSuchObjectLockConfiguration'));
  for (const more of [{ ObjectLockMode: 'GOVERNANCE' }, { ObjectLockMode: 'NONE', ObjectLockRetainUntilDate: until }]) await assert.rejects(s3.put(Bucket, 'x', '', more), invalid);
  const plain = await s3.bucket();
  await s3.put(plain, 'a');
  await assert.rejects(s3.put(plain, 'x', '', { ObjectLockLegalHoldStatus: 'ON' }), badRequest);
  await assert.rejects(s3.run('GetObjectRetention', { Bucket: plain, Key: 'a' }), badRequest);
  // Cleanup tools send the bypass header everywhere, so without Object Lock it means nothing.
  await s3.run('DeleteObject', { Bucket: plain, Key: 'a', BypassGovernanceRetention: true });
});

test('says when an unfinished upload will be removed', async () => {
  const Bucket = await s3.bucket();
  const start = async (Key) => { const { UploadId, AbortDate, AbortRuleId } = await s3.run('CreateMultipartUpload', { Bucket, Key }); return [{ Bucket, Key, UploadId }, AbortDate, AbortRuleId]; };
  assert.deepEqual((await start('logs/a')).slice(1), [undefined, undefined]);
  const rule = (ID, Prefix, DaysAfterInitiation, Status = 'Enabled') => ({ ID, Status, Filter: { Prefix }, AbortIncompleteMultipartUpload: { DaysAfterInitiation } });
  await s3.run('PutBucketLifecycleConfiguration', { Bucket, LifecycleConfiguration: { Rules: [rule('all', '', 7), rule('off', '', 1, 'Disabled'), rule('logs only', 'logs/', 2)] } });
  const midnightAfter = (days) => new Date((Math.floor(Date.now() / 86_400_000) + days + 1) * 86_400_000);
  for (const [key, days, id] of [['logs/b', 2, 'logs%20only'], ['data', 7, 'all']]) {
    const [upload, ...answer] = await start(key);
    assert.deepEqual(answer, [midnightAfter(days), id]);
    const { AbortDate, AbortRuleId } = await s3.run('ListParts', upload);
    assert.deepEqual([AbortDate, AbortRuleId], [midnightAfter(days), id]);
  }
});

test('refuses what it would otherwise do in a harmful way', async () => {
  const [Bucket, Key] = [await s3.bucket({ ObjectLockEnabledForBucket: true }), 'log'];
  await s3.put(Bucket, Key, 'first line', { ObjectLockMode: 'GOVERNANCE', ObjectLockRetainUntilDate: new Date(Date.now() + 86_400_000) });
  const refused = fails(501, 'NotImplemented');
  // An upload that adds to the object must not replace it.
  await assert.rejects(s3.put(Bucket, Key, ' second', { WriteOffsetBytes: 10 }), refused);
  const hold = { 'x-amz-object-lock-event-hold': 'ON' };
  for (const [method, path, headers, body = ''] of [
    ['PUT', Key, hold], ['PUT', Key, { 'x-amz-object-lock-event-hold-duration-days': '3' }], ['POST', `${Key}?uploads`, hold], ['PUT', 'copy', { ...hold, 'x-amz-copy-source': `/${Bucket}/${Key}` }],
    // This does not name a retention, and must not remove the one that is there.
    ['PUT', `${Key}?retention`, { 'x-amz-bypass-governance-retention': 'true' }, '<Retention><EventHold>ON</EventHold><EventHoldDuration><Days>1</Days></EventHoldDuration></Retention>'],
    ['PUT', '?object-lock', {}, '<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><DefaultEventHold><Days>1</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>'],
  ]) {
    const { status, text } = await s3.raw(method, `/${Bucket}/${path}`.replace('/?', '?'), { headers, body });
    assert.deepEqual([status, errorCode(text)], [501, 'NotImplemented'], `${method} ${path}`);
  }
  assert.equal((await s3.run('GetObjectRetention', { Bucket, Key })).Retention.Mode, 'GOVERNANCE');
  assert.equal((await s3.get(Bucket, Key)).bytes.toString(), 'first line');
  assert.equal((await s3.raw('PUT', `/${Bucket}/other`, { headers: { 'x-amz-object-lock-event-hold': 'OFF' }, body: 'x' })).status, 200);
});

test('part requests use the generation selected before an unversioned overwrite', async () => {
  const Bucket = await s3.bucket();
  const first = Buffer.alloc(5 * mib, 7);
  const tail = Buffer.from('tail');
  for (const operation of ['HeadObject', 'GetObject', 'GetObjectAttributes']) {
    const Key = operation;
    const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key, ChecksumAlgorithm: 'SHA256' });
    const Parts = [];
    for (const [index, Body] of [first, tail].entries()) {
      const PartNumber = index + 1;
      const { ETag, ChecksumSHA256 } = await s3.run('UploadPart', { Bucket, Key, UploadId, PartNumber, Body, ChecksumAlgorithm: 'SHA256' });
      Parts.push({ PartNumber, ETag, ChecksumSHA256 });
    }
    const completed = await s3.run('CompleteMultipartUpload', { Bucket, Key, UploadId, MultipartUpload: { Parts } });
    // Place the replacement between the storage lookup and HTTP response construction.
    const method = operation === 'GetObject' ? 'openObject' : 'getObject';
    const original = s3.store[method];
    let replaced = false;
    s3.store[method] = async function (address) {
      const snapshot = await original.call(this, address);
      if (!replaced && address.key === Key) {
        replaced = true;
        await s3.put(Bucket, Key, 'new');
      }
      return snapshot;
    };
    try {
      if (operation === 'GetObjectAttributes') {
        const result = await s3.run(operation, { Bucket, Key, ObjectAttributes: ['ObjectSize', 'ObjectParts'] });
        assert.equal(result.ObjectSize, first.length + tail.length);
        assert.deepEqual(result.ObjectParts.Parts.map(part => part.Size), [first.length, tail.length]);
      } else {
        const result = await s3.run(operation, { Bucket, Key, PartNumber: 1 });
        assert.equal(result.ETag, completed.ETag);
        assert.equal(result.PartsCount, 2);
        assert.equal(result.ContentLength, first.length);
        if (result.Body) assert.ok(first.equals(await result.Body.transformToByteArray()));
      }
      assert.equal(replaced, true);
    } finally { delete s3.store[method]; }
    assert.equal((await s3.get(Bucket, Key)).bytes.toString(), 'new');
  }
});

test('multipart uploads assemble, list and give up parts', async () => {
  const Bucket = await s3.bucket();
  const [first, second] = [randomBytes(5 * mib), randomBytes(1000)];
  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'big', ContentType: 'text/plain', Metadata: { a: 'b' }, ChecksumAlgorithm: 'SHA256', StorageClass: 'STANDARD_IA' });
  const address = { Bucket, Key: 'big', UploadId };
  const upload = (PartNumber, Body, more = {}) => s3.run('UploadPart', { ...address, PartNumber, Body, ChecksumAlgorithm: 'SHA256', ...more });
  const complete = (Parts, more = {}) => s3.run('CompleteMultipartUpload', { ...address, MultipartUpload: { Parts }, ...more });
  const parts = [];
  for (const [number, body] of [[2, second], [5, first], [9, second]]) {
    const { ETag, ChecksumSHA256 } = await upload(number, body);
    assert.equal(ETag, `"${md5(body)}"`);
    parts.push({ PartNumber: number, ETag, ChecksumSHA256 });
  }
  const listed = await s3.run('ListParts', { ...address, MaxParts: 2 });
  assert.deepEqual([listed.Parts.map(({ PartNumber, Size }) => [PartNumber, Size]), listed.IsTruncated, listed.NextPartNumberMarker, listed.StorageClass], [[[2, 1000], [5, 5 * mib]], true, '5', 'STANDARD_IA']);
  assert.equal((await s3.run('ListParts', { ...address, PartNumberMarker: '5' })).Parts.length, 1);
  assert.deepEqual((await s3.run('ListMultipartUploads', { Bucket })).Uploads.map((item) => [item.Key, item.UploadId, item.ChecksumAlgorithm]), [['big', UploadId, 'SHA256']]);
  await assert.rejects(complete(parts), fails(400, 'EntityTooSmall'));
  await assert.rejects(complete([parts[2], parts[1]]), fails(400, 'InvalidPartOrder'));
  await assert.rejects(complete([{ ...parts[1], ETag: '"wrong"' }]), fails(400, 'InvalidPart'));
  await assert.rejects(complete([]), fails(400, 'MalformedXML'));
  await assert.rejects(upload(0, 'x'), invalid);
  await assert.rejects(upload(10_001, 'x'), invalid);
  await assert.rejects(upload(1, 'x', { UploadId: 'nonsense' }), fails(404, 'NoSuchUpload'));
  await assert.rejects(complete(parts.slice(1), { MpuObjectSize: 5 }), badRequest);
  const done = await complete(parts.slice(1));
  assert.match(done.ETag, /^"[0-9a-f]{32}-2"$/u);
  assert.equal((await complete(parts.slice(1))).ETag, done.ETag);
  await assert.rejects(s3.run('ListParts', address), fails(404, 'NoSuchUpload'));
  const whole = await s3.get(Bucket, 'big', { ChecksumMode: 'ENABLED' });
  assert.ok(whole.bytes.equals(Buffer.concat([first, second])));
  assert.deepEqual([whole.Metadata, whole.ContentType, whole.ChecksumType], [{ a: 'b' }, 'text/plain', 'COMPOSITE']);
  const part = await s3.get(Bucket, 'big', { PartNumber: 9 });
  assert.deepEqual([part.bytes.equals(second), part.PartsCount, part.ContentRange], [true, 2, `bytes ${5 * mib}-${5 * mib + 999}/${5 * mib + 1000}`]);
  await assert.rejects(s3.get(Bucket, 'big', { PartNumber: 3 }), fails(416, 'InvalidPartNumber'));
  await assert.rejects(s3.get(Bucket, 'big', { PartNumber: 1, Range: 'bytes=0-1' }), badRequest);
  const attributes = await s3.run('GetObjectAttributes', { Bucket, Key: 'big', ObjectAttributes: ['ETag', 'Checksum', 'ObjectParts', 'StorageClass', 'ObjectSize'], MaxParts: 1 });
  assert.deepEqual([attributes.ObjectSize, attributes.ObjectParts.TotalPartsCount, attributes.ObjectParts.Parts.length, attributes.ObjectParts.IsTruncated], [5 * mib + 1000, 2, 1, true]);
  await assert.rejects(s3.run('GetObjectAttributes', { Bucket, Key: 'big', ObjectAttributes: ['Color'] }), invalid);

  const copied = await s3.run('CreateMultipartUpload', { Bucket, Key: 'copy' });
  const target = { Bucket, Key: 'copy', UploadId: copied.UploadId };
  const piece = await s3.run('UploadPartCopy', { ...target, PartNumber: 1, CopySource: `${Bucket}/big`, CopySourceRange: 'bytes=10-19' });
  await assert.rejects(s3.run('UploadPartCopy', { ...target, PartNumber: 1, CopySource: `${Bucket}/big`, CopySourceRange: 'bytes=0-99999999' }), fails(416, 'InvalidRange'));
  await s3.run('CompleteMultipartUpload', { ...target, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: piece.CopyPartResult.ETag }] } });
  assert.ok((await s3.get(Bucket, 'copy')).bytes.equals(first.subarray(10, 20)));
  const { UploadId: abandoned } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'gone' });
  await s3.run('AbortMultipartUpload', { Bucket, Key: 'gone', UploadId: abandoned });
  await assert.rejects(s3.run('AbortMultipartUpload', { Bucket, Key: 'gone', UploadId: abandoned }), fails(404, 'NoSuchUpload'));
});

test('encrypts with managed keys, named keys and customer keys', async () => {
  const Bucket = await s3.bucket();
  const bytes = randomBytes(200_000);
  const managed = await s3.put(Bucket, 'managed', bytes, { ServerSideEncryption: 'AES256' });
  assert.deepEqual([managed.ServerSideEncryption, managed.ETag], ['AES256', `"${md5(bytes)}"`]);
  const named = await s3.put(Bucket, 'named', bytes, { ServerSideEncryption: 'aws:kms', SSEKMSKeyId: 'my-key', BucketKeyEnabled: true, SSEKMSEncryptionContext: Buffer.from('{"a":"b"}').toString('base64') });
  assert.deepEqual([named.SSEKMSKeyId, named.BucketKeyEnabled], ['my-key', true]);
  assert.notEqual(named.ETag, `"${md5(bytes)}"`);
  const secret = randomBytes(32);
  const customer = (key = secret, prefix = '') => ({
    [prefix + 'SSECustomerAlgorithm']: 'AES256', [prefix + 'SSECustomerKey']: key.toString('base64'), [prefix + 'SSECustomerKeyMD5']: createHash('md5').update(key).digest('base64'),
  });
  await s3.put(Bucket, 'customer', bytes, customer());
  assert.ok((await s3.get(Bucket, 'customer', customer())).bytes.equals(bytes));
  await assert.rejects(s3.get(Bucket, 'customer'), badRequest);
  await assert.rejects(s3.get(Bucket, 'customer', customer(randomBytes(32))), denied);
  await assert.rejects(s3.run('HeadObject', { Bucket, Key: 'customer' }), fails(400));
  await assert.rejects(s3.get(Bucket, 'managed', customer()), badRequest);
  for (const key of ['managed', 'named']) {
    assert.ok((await s3.get(Bucket, key)).bytes.equals(bytes), key);
    assert.ok((await s3.get(Bucket, key, { Range: 'bytes=65530-65540' })).bytes.equals(bytes.subarray(65_530, 65_541)), key);
  }
  await s3.run('CopyObject', { Bucket, Key: 'opened', CopySource: `${Bucket}/customer`, ...customer(secret, 'CopySource') });
  const opened = await s3.get(Bucket, 'opened');
  assert.deepEqual([opened.bytes.equals(bytes), opened.SSECustomerAlgorithm], [true, undefined]);
  await s3.run('CopyObject', { Bucket, Key: 'managed', CopySource: `${Bucket}/managed`, ServerSideEncryption: 'aws:kms' });
  assert.match((await s3.get(Bucket, 'managed')).SSEKMSKeyId, /^arn:aws:kms:us-east-1:\d+:alias\/aws\/s3$/u);

  const { UploadId } = await s3.run('CreateMultipartUpload', { Bucket, Key: 'parts', ...customer() });
  const upload = (more) => s3.run('UploadPart', { Bucket, Key: 'parts', UploadId, PartNumber: 1, Body: bytes, ...more });
  await assert.rejects(upload(), badRequest);
  await assert.rejects(upload(customer(randomBytes(32))), badRequest);
  const { ETag } = await upload(customer());
  await s3.run('CompleteMultipartUpload', { Bucket, Key: 'parts', UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag }] } });
  assert.ok((await s3.get(Bucket, 'parts', customer())).bytes.equals(bytes));

  const kms = { ServerSideEncryption: 'aws:kms' };
  for (const [more, check] of [
    [{ ServerSideEncryption: 'ROT13' }, invalid], [{ SSEKMSKeyId: 'my-key' }, invalid], [{ ServerSideEncryption: 'AES256', SSEKMSKeyId: 'my-key' }, invalid], [{ ...kms, SSEKMSKeyId: 'unknown' }, fails(400, 'KMS.NotFoundException')],
    [{ ...customer(), ...kms }, invalid], [{ ...customer(), SSECustomerAlgorithm: 'DES' }, fails(400, 'InvalidEncryptionAlgorithmError')], 
    [customer(randomBytes(16)), invalid], [{ SSECustomerAlgorithm: 'AES256' }, invalid], [{ ...kms, SSEKMSEncryptionContext: 'x' }, invalid],
  ]) await assert.rejects(s3.put(Bucket, 'x', '', more), check, JSON.stringify(Object.keys(more)));

  // The SDK computes the digest of the key itself, so a wrong one has to be sent without it.
  const headers = { 'x-amz-server-side-encryption-customer-algorithm': 'AES256', 'x-amz-server-side-encryption-customer-key': secret.toString('base64'), 'x-amz-server-side-encryption-customer-key-md5': 'x' };
  assert.equal(errorCode((await s3.raw('PUT', `/${Bucket}/x`, { headers })).text), 'InvalidArgument');

  await s3.run('PutBucketEncryption', { Bucket, ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' }, BlockedEncryptionTypes: { EncryptionType: ['SSE-C'] } }] } });
  assert.equal((await s3.put(Bucket, 'default', bytes)).ServerSideEncryption, 'AES256');
  await assert.rejects(s3.put(Bucket, 'x', '', customer()), denied);
  const secure = await startServer();
  try { await assert.rejects(secure.put(await secure.bucket(), 'x', '', customer()), badRequest); } finally { await secure.stop(); }
});

test('archived objects have to be restored before they can be read', async () => {
  const Bucket = await s3.bucket();
  await s3.put(Bucket, 'a', 'cold', { StorageClass: 'GLACIER' });
  const unreadable = fails(403, 'InvalidObjectState');
  await assert.rejects(s3.get(Bucket, 'a'), unreadable);
  await assert.rejects(s3.run('CopyObject', { Bucket, Key: 'b', CopySource: `${Bucket}/a` }), unreadable);
  await s3.run('HeadObject', { Bucket, Key: 'a' });
  const restore = (RestoreRequest, Key = 'a') => s3.run('RestoreObject', { Bucket, Key, RestoreRequest });
  await assert.rejects(restore({ Days: 0 }), invalid);
  assert.equal((await restore({ Days: 2 })).$metadata.httpStatusCode, 202);
  assert.equal((await restore({ Days: 3 })).$metadata.httpStatusCode, 200);
  const { bytes, Restore } = await s3.get(Bucket, 'a');
  assert.equal(bytes.toString(), 'cold');
  assert.match(Restore, /^ongoing-request="false", expiry-date="/u);
  assert.match((await s3.raw('GET', `/${Bucket}`, { headers: { 'x-amz-optional-object-attributes': 'RestoreStatus' } })).text, /<RestoreStatus><IsRestoreInProgress>false/u);
  await s3.put(Bucket, 'warm');
  await assert.rejects(restore({ Days: 1 }, 'warm'), fails(403, 'InvalidObjectState'));
  await assert.rejects(restore({ Type: 'SELECT' }), fails(501, 'NotImplemented'));
});

test('unusual keys survive a round trip', async () => {
  const Bucket = await s3.bucket();
  const keys = ['with space', 'plus+sign', 'percent%41', 'a//b', './dot', 'slash/', 'ünïcödé/日本語/🙂', 'q?x=1&y', '#hash', "quote'\"", '\u0001control', 'line\nbreak'];
  for (const key of keys) await s3.put(Bucket, key, key);
  for (const key of keys) assert.equal((await s3.get(Bucket, key)).bytes.toString(), key);
  const listed = await s3.run('ListObjectsV2', { Bucket, EncodingType: 'url' });
  assert.deepEqual(new Set(listed.Contents.map(({ Key }) => decodeURIComponent(Key.replaceAll('+', ' ')))), new Set(keys));
  const { Deleted } = await s3.run('DeleteObjects', { Bucket, Delete: { Objects: keys.map((Key) => ({ Key })) } });
  assert.equal(Deleted.length, keys.length);
});

test('replacing an object frees the space of the old one', async () => {
  const Bucket = await s3.bucket();
  for (let index = 0; index < 5; index++) await s3.put(Bucket, 'a', randomBytes(200_000));
  assert.deepEqual(await s3.store.bucketUsage(Bucket), { objects: 1, bytes: 200_000 });
  await eventually(async () => assert.deepEqual(await s3.store.verify(), { ...await s3.store.verify(), damaged: [], orphans: [] }));
  await s3.run('DeleteObject', { Bucket, Key: 'a' });
  assert.deepEqual(await s3.store.bucketUsage(Bucket), { objects: 0, bytes: 0 });
});
