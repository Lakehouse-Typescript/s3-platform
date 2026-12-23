// Writes to a store as fast as it can and reports each write that was acknowledged, until someone kills it.
import { createHash, randomBytes } from 'node:crypto';
import { FileObjectStore, objectBody } from '../../dist/index.js';

const [directory, mode, name] = process.argv.slice(2);
const store = await FileObjectStore.open({ directory });
const common = { bucket: 'durable', owner: 'owner', metadata: { userMetadata: {} } };
const say = (message) => new Promise((resolve) => { process.send(message, resolve); });

if (mode === 'race') {
  await say({ type: 'ready' });
  await new Promise((resolve) => { process.once('message', resolve); });
  let won = 0;
  for (let index = 0; index < 50; index++) {
    try { await store.putObject({ ...common, key: `race/${index}`, conditions: { ifNoneMatch: '*' } }, objectBody(name)); won += 1; }
    catch (error) { if (error.code !== 'PreconditionFailed') throw error; }
  }
  await store.close();
  await say({ type: 'result', won });
  process.disconnect();
} else if (mode === 'events') {
  const origin = { events: ['ObjectCreated:Put'], targets: ['arn:aws:sqs:us-east-1:111111111111:queue'] };
  const worker = async (id) => {
    for (let index = 0; ; index++) {
      const key = `${id}/${index}`;
      await store.putObject({ ...common, key, origin }, objectBody(randomBytes(index % 5 ? 1000 : 100_000)));
      await say({ key });
    }
  };
  await Promise.all(Array.from({ length: 8 }, (_, index) => worker(`${name}-${index}`)));
} else {
  const worker = async (id) => {
    for (let index = 0; ; index++) {
      const key = `${id}/${index % 20}`;
      const bytes = randomBytes(index % 3 === 0 ? 200_000 : 2000);
      const md5 = createHash('md5').update(bytes).digest('hex');
      await say({ type: 'start', key, md5 });
      if (index % 7 === 6) {
        await store.deleteObject({ bucket: 'durable', key, owner: 'owner' });
        await say({ type: 'deleted', key });
      } else if (index % 5 === 4) {
        const { uploadId } = await store.createUpload({ ...common, key, initiator: 'owner' });
        const part = await store.putPart({ bucket: 'durable', key, uploadId }, 1, objectBody(bytes));
        await store.completeUpload({ bucket: 'durable', key, uploadId, parts: [part] });
        await say({ type: 'written', key, md5 });
      } else {
        await store.putObject({ ...common, key }, objectBody(bytes));
        await say({ type: 'written', key, md5 });
      }
    }
  };
  await Promise.all(Array.from({ length: 8 }, (_, index) => worker(`${name}-${index}`)));
}
