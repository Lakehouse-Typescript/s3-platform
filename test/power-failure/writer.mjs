// Changes a store in every way there is, and reports each change that was acknowledged, until someone kills it.
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { FileObjectStore, objectBody } from '../../dist/index.js';

const [directory, name] = process.argv.slice(2);
const store = await FileObjectStore.open({ directory });
const common = { bucket: 'durable', owner: 'owner' };
const origin = { events: ['ObjectCreated:Put'], targets: ['arn:aws:sqs:us-east-1:111111111111:queue'] };
const say = (message) => new Promise((resolve) => { process.send(message, resolve); });
const md5 = (bytes) => createHash('md5').update(bytes).digest('hex');
const sizes = [0, 100, 5000, 70_000, 300_000, 1_500_000];

const steps = {
  async put(key) {
    const bytes = randomBytes(sizes[randomInt(sizes.length)]);
    await say({ type: 'start', key, md5: md5(bytes) });
    await store.putObject({ ...common, key, origin }, objectBody(bytes));
  },
  async copy(key) {
    const bytes = randomBytes(sizes[randomInt(sizes.length)]);
    const from = `${key}-source`;
    await say({ type: 'start', key, md5: md5(bytes) });
    await store.putObject({ ...common, key: from }, objectBody(bytes));
    const source = await store.openObject({ bucket: 'durable', key: from });
    try { await store.copyObject({ ...common, key, source, origin }); } finally { await source.close(); }
    await store.deleteObject({ ...common, key: from });
  },
  async upload(key) {
    const parts = [randomBytes(5 * 1024 ** 2), randomBytes(1000)];
    await say({ type: 'start', key, md5: md5(Buffer.concat(parts)) });
    const { uploadId } = await store.createUpload({ ...common, key, initiator: 'owner' });
    const done = await Promise.all(parts.map((bytes, index) => store.putPart({ bucket: 'durable', key, uploadId }, index + 1, objectBody(bytes))));
    await store.completeUpload({ bucket: 'durable', key, uploadId, parts: done, origin });
  },
  async remove(key) {
    await say({ type: 'start', key });
    await store.deleteObject({ ...common, key });
  },
};

async function work(id) {
  for (;;) {
    const key = `${id}/${randomInt(12)}`;
    const choice = randomInt(100);
    await steps[choice < 60 ? 'put' : choice < 75 ? 'copy' : choice < 80 ? 'upload' : 'remove'](key);
    await say({ type: 'done', key });
  }
}
if (name === 'new') {
  await store.createBucket({ name: 'durable', owner: 'owner' });
  await steps.put('first');
  await say({ type: 'done', key: 'first' });
}
await Promise.all(Array.from({ length: 8 }, (_, index) => work(`${name}-${index}`)));
