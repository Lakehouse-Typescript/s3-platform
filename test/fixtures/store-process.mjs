import { FileObjectStore } from '../../dist/index.js';

const [directory] = process.argv.slice(2);
const store = await FileObjectStore.open({ directory });
const metadata = { userMetadata: {} };
const bytes = (value) => (async function* () { yield Buffer.from(value); })();
process.send({ type: 'ready' });

process.on('message', async ({ operation, key, value }) => {
  if (operation === 'stage') {
    const body = (async function* () {
      yield Buffer.from('partial');
      process.send({ type: 'staged' });
      await new Promise(() => {});
    })();
    await store.putObject('durable-bucket', key, body, metadata, {});
    return;
  }
  if (operation === 'commit-and-exit') {
    await store.putObject('durable-bucket', key, bytes(value), metadata, {});
    process.kill(process.pid, 'SIGKILL');
    return;
  }
  try {
    await store.putObject('durable-bucket', key, bytes(value), metadata, { ifNoneMatch: '*' });
    process.send({ type: 'result', success: true });
  } catch (error) {
    process.send({ type: 'result', success: false, code: error.code, message: error.message });
  } finally {
    await store.close();
    process.disconnect();
  }
});
