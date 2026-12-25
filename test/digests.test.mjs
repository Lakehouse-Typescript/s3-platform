import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { checksumAlgorithms as algorithms, createChecksum } from '../dist/protocol/checksums.js';
import { digestStream } from '../dist/protocol/digest-stream.js';
import { maximumPieceBytes, Md5, md5Lanes, updateTogether } from '../dist/protocol/md5.js';
import { errorCode, eventually, startServer, users } from './support/server.mjs';
import { chunked, sha256, sign } from './support/signer.mjs';

const hex = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');

/** Sends the bytes in uneven pieces and ends sections at the given places. */
async function send(stream, bytes, ends, seen) {
  const cuts = [...new Set([...ends, ...Array.from({ length: Math.ceil(bytes.length / 61_001) }, (_, index) => index * 61_001), bytes.length])].sort((a, b) => a - b);
  let from = 0;
  for (const cut of cuts) {
    if (cut > from) await stream.update(bytes.subarray(from, cut));
    for (const end of ends) if (end === cut) stream.endSection((digest) => { seen.push(digest); });
    from = cut;
  }
}

test('small and large streams get the same digests', async () => {
  for (const size of [0, 1, 100_000, 262_143, 262_144, 262_145, 3_000_000]) {
    const bytes = randomBytes(size);
    // Sections of any length, empty ones, and ones that end exactly with a piece.
    const ends = [0, 1, 65_536, 262_144, 262_144, 524_288, 1_000_000, size].filter((end) => end <= size).sort((a, b) => a - b);
    const expected = ends.map((end, index) => hex('sha256', bytes.subarray(ends[index - 1] ?? 0, end)));
    for (const known of [size, undefined]) {
      const stream = digestStream({ size: known, algorithms, sections: true });
      const seen = [];
      await send(stream, bytes, ends, seen);
      const values = await stream.finish();
      stream.close();
      assert.deepEqual(seen, expected);
      for (const algorithm of algorithms) {
        const checksum = createChecksum(algorithm);
        checksum.update(bytes);
        assert.deepEqual(values.get(algorithm), checksum.digest(), `${algorithm} of ${size} bytes`);
      }
    }
  }
});

test('MD5 of several streams at once is the MD5 of each', () => {
  assert.equal(md5Lanes, 4);
  // Every length around the end of a block, and pieces of very different sizes next to each other.
  const lengths = [...Array.from({ length: 131 }, (_, index) => index), 1000, 70_001, maximumPieceBytes - 1, maximumPieceBytes, maximumPieceBytes + 1, 900_000];
  for (const together of [1, 2, 3, 4]) {
    const waiting = lengths.map((length, index) => ({ bytes: randomBytes(length), md5: new Md5(), sent: 0, step: [maximumPieceBytes, 63, 64, 65, 4099][index % 5] }));
    const active = waiting.splice(0, together);
    while (active.length) {
      const pieces = active.map(({ bytes, md5, sent, step }) => ({ md5, bytes: bytes.subarray(sent, sent + step), last: sent + step >= bytes.length }));
      updateTogether(pieces);
      for (const [index, piece] of [...pieces.entries()].reverse()) {
        const stream = active[index];
        stream.sent += piece.bytes.length;
        if (!piece.last) continue;
        assert.equal(Buffer.from(stream.md5.state).toString('hex'), hex('md5', stream.bytes), `${stream.bytes.length} bytes in steps of ${stream.step}`);
        active.splice(index, 1, ...waiting.splice(0, 1));
      }
    }
  }
});

test('many large streams at once do not mix', async () => {
  await Promise.all(Array.from({ length: 24 }, async (_, index) => {
    const bytes = randomBytes(300_000 + index * 77_777);
    const stream = digestStream({ size: bytes.length, algorithms: ['md5'], sections: false });
    await send(stream, bytes, [], []);
    // Some senders disappear.
    if (index % 5 !== 4) assert.equal((await stream.finish()).get('md5').toString('hex'), hex('md5', bytes));
    stream.close();
  }));
});

test('a failed check or thread ends the stream and nothing else', async () => {
  const bytes = randomBytes(2_000_000);
  const refused = digestStream({ size: bytes.length, algorithms: ['md5'], sections: true });
  await refused.update(bytes.subarray(0, 300_000));
  refused.endSection(() => { throw new Error('wrong signature'); });
  await assert.rejects(async () => { await refused.update(bytes.subarray(300_000)); await refused.finish(); }, /wrong signature/u);
  refused.close();

  const broken = digestStream({ size: bytes.length, algorithms: ['unknown'], sections: false });
  await assert.rejects(async () => { await broken.update(bytes); await broken.finish(); }, /unknown|not supported/iu);
  broken.close();
  for (let index = 0; index < 4; index++) {
    const next = digestStream({ size: bytes.length, algorithms: ['md5'], sections: false });
    await next.update(bytes);
    assert.equal((await next.finish()).get('md5').toString('hex'), hex('md5', bytes));
    next.close();
  }
});

test('large uploads are refused as a whole when any part of them is wrong', async (t) => {
  const s3 = await startServer();
  t.after(() => s3.stop());
  const Bucket = await s3.bucket();
  const bytes = randomBytes(5_000_000);
  const chunks = Array.from({ length: Math.ceil(bytes.length / 65_536) }, (_, index) => bytes.subarray(index * 65_536, (index + 1) * 65_536));
  const base64 = (algorithm, value) => createHash(algorithm).update(value).digest('base64');
  const name = 'x-amz-checksum-sha256';
  const send = (key, payloadHash, { trailers, corrupt, body, headers = {} } = {}) => {
    const path = `/${Bucket}/${key}`;
    const signed = sign({ method: 'PUT', path, payloadHash, credentials: users.owner, headers: {
      host: `127.0.0.1:${s3.port}`, ...headers,
      ...(payloadHash.startsWith('STREAMING') ? { 'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': bytes.length } : {}), ...(trailers ? { 'x-amz-trailer': name } : {}),
    } });
    const encoded = payloadHash.startsWith('STREAMING') ? chunked(chunks, { ...(payloadHash.includes('AWS4') ? { signed } : {}), trailers, corrupt }) : body ?? bytes;
    return s3.raw('PUT', path, { user: null, headers: { ...signed.headers, 'content-length': encoded.length }, body: encoded });
  };
  const trailers = { [name]: base64('sha256', bytes) };
  const [signedChunks, unsignedChunks] = ['STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'];
  const good = [
    ['whole', sha256(bytes)], ['signed', signedChunks], ['trailer', signedChunks + '-TRAILER', { trailers }], ['unsigned', unsignedChunks, { trailers }],
    ['checked', 'UNSIGNED-PAYLOAD', { headers: { 'content-md5': base64('md5', bytes), 'x-amz-checksum-sha1': base64('sha1', bytes) } }],
  ];
  for (const [key, ...upload] of good) {
    const answer = await send(key, ...upload);
    assert.deepEqual([key, answer.status, answer.headers.etag], [key, 200, `"${hex('md5', bytes)}"`]);
    assert.ok((await s3.get(Bucket, key)).bytes.equals(bytes), key);
  }
  const changed = Buffer.from(bytes);
  changed[changed.length - 1] ^= 1;
  const bad = [
    ['XAmzContentSHA256Mismatch', sha256(bytes), { body: changed }],
    ['SignatureDoesNotMatch', signedChunks, { corrupt: 0 }], ['SignatureDoesNotMatch', signedChunks, { corrupt: chunks.length - 1 }],
    ['SignatureDoesNotMatch', signedChunks, { corrupt: chunks.length }], ['SignatureDoesNotMatch', signedChunks + '-TRAILER', { trailers, corrupt: 'trailer' }],
    ['BadDigest', unsignedChunks, { trailers: { [name]: base64('sha256', changed) } }],
    ['BadDigest', 'UNSIGNED-PAYLOAD', { headers: { 'content-md5': base64('md5', changed) } }],
  ];
  for (const [code, ...upload] of bad) {
    const answer = await send('bad', ...upload);
    assert.deepEqual([answer.status >= 400, errorCode(answer.text)], [true, code], JSON.stringify(upload.slice(0, 1)));
    assert.equal((await s3.raw('GET', `/${Bucket}/bad`)).status, 404);
  }
  await eventually(async () => assert.deepEqual(await s3.store.verify(), { objects: good.length, bytes: good.length * bytes.length, damaged: [], orphans: [] }));
  assert.deepEqual(s3.errors, []);
});

test('large streams get the right digests on old processors', async () => {
  const program = `
    import { createHash } from 'node:crypto';
    import { digestStream } from ${JSON.stringify(new URL('../dist/protocol/digest-stream.js', import.meta.url).href)};
    import { md5Lanes } from ${JSON.stringify(new URL('../dist/protocol/md5.js', import.meta.url).href)};
    const digests = await Promise.all([1, 2, 3].map(async (value) => {
      const bytes = Buffer.alloc(600_000 + value, value);
      const stream = digestStream({ size: bytes.length, algorithms: ['md5'], sections: false });
      await stream.update(bytes);
      const digest = (await stream.finish()).get('md5').toString('hex');
      stream.close();
      return digest === createHash('md5').update(bytes).digest('hex');
    }));
    console.log(md5Lanes, digests.join());`;
  const old = process.arch === 'x64' ? ['--no-enable-sse4-1', '--no-enable-ssse3', '--no-enable-sse3'] : [];
  const { stdout } = await promisify(execFile)(process.execPath, [...old, '--input-type=module', '--eval', program], { timeout: 10_000 });
  assert.equal(stdout, `${old.length ? 0 : 4} true,true,true\n`);
});

test('hash threads do not keep a program running', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 's3-platform-digests-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const program = `
    import { FileObjectStore, objectBody } from ${JSON.stringify(new URL('../dist/index.js', import.meta.url).href)};
    const store = await FileObjectStore.open({ directory: ${JSON.stringify(directory)} });
    await store.createBucket({ name: 'large', owner: 'me' });
    const { etag, metadata } = await store.putObject({ bucket: 'large', key: 'k', owner: 'me' }, objectBody(Buffer.alloc(3_000_000, 1)));
    await store.close();
    console.log(etag, JSON.stringify(metadata));`;
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '--eval', program], { timeout: 10_000 });
  assert.equal(stdout, `${hex('md5', Buffer.alloc(3_000_000, 1))} {"userMetadata":{}}\n`);
});

test('a thread for hashing that never got any data does not keep the process running', async () => {
  // As when an upload breaks off before its first byte.
  const program = `import { digestStream } from ${JSON.stringify(new URL('../dist/protocol/digest-stream.js', import.meta.url).href)};
    digestStream({ size: 10_000_000, algorithms: ['md5'], sections: false }).close();
    console.log('closed');`;
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '--eval', program], { timeout: 10_000 });
  assert.equal(stdout, 'closed\n');
});
