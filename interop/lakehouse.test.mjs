import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CreateBucketCommand, S3Client } from '@aws-sdk/client-s3';
import { createS3Server, FileObjectStore } from '../dist/index.js';

const root = resolve(process.env.S3_PLATFORM_LAKEHOUSE_ROOT ?? fileURLToPath(new URL('../../', import.meta.url)));
const load = (path) => import(pathToFileURL(join(root, path)).href);
const credentials = { accessKeyId: 'LAKEHOUSE', secretAccessKey: 'lakehouse-test-secret' };
const region = 'us-east-1';
let directory;
let store;
let server;
let client;
let endpoint;
const errors = [];

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 's3-platform-lakehouse-'));
  store = await FileObjectStore.open({ directory, onError: (error) => errors.push(error) });
  server = createS3Server({ store, region, resolveCredential: (id) => id === credentials.accessKeyId ? credentials : undefined,
    authorize: () => true, onError: (error) => errors.push(error) });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  endpoint = `http://127.0.0.1:${server.address().port}`;
  client = new S3Client({ endpoint, region, forcePathStyle: true, credentials });
  await client.send(new CreateBucketCommand({ Bucket: 'lakehouse' }));
});

after(async () => {
  client?.destroy();
  if (server) await new Promise((resolveClose) => server.close(resolveClose));
  await store?.close();
  if (directory) await rm(directory, { recursive: true, force: true });
  assert.deepEqual(errors, []);
});

test('Iceberg file IO creates immutable files and streams multipart writes', async () => {
  const { createS3FileIO } = await load('iceberg-typescript/dist/entrypoints/s3.js');
  const io = createS3FileIO({ endpoint, region, credentials, pathStyle: true, multipart: { partSizeBytes: 5 * 1024 ** 2 } });
  try {
    const location = 's3://lakehouse/iceberg/immutable';
    const bytes = Uint8Array.of(1, 2, 3, 4);
    await io.write(location, bytes);
    await assert.rejects(io.write(location, Uint8Array.of(0)), (error) => error.$metadata?.httpStatusCode === 412);
    assert.deepEqual(await io.readRange(location, 1n, 2), Uint8Array.of(2, 3));
    const stagedLocation = 's3://lakehouse/iceberg/multipart';
    const writer = await io.createWriter(stagedLocation);
    assert.ok(writer);
    try {
      const part = Buffer.alloc(5 * 1024 ** 2, 7);
      await writer.append(part);
      await writer.append(Uint8Array.of(8, 9));
      await assert.rejects(io.size(stagedLocation), (error) => error.$metadata?.httpStatusCode === 404);
      await writer.finish();
      assert.equal(await io.size(stagedLocation), BigInt(part.length + 2));
      assert.deepEqual(await io.readRange(stagedLocation, BigInt(part.length - 1), 3), Uint8Array.of(7, 8, 9));
    } catch (error) { await writer.abort(); throw error; }
  } finally { io.destroy(); }
});

test('Iceberg catalog creates, appends and scans Parquet tables in object storage', async () => {
  const { createS3FileIO } = await load('iceberg-typescript/dist/entrypoints/s3.js');
  const { RestCatalog } = await load('iceberg-typescript/dist/catalog/rest/catalog.js');
  const { bearerToken, createSQLiteCatalogServer } = await load('iceberg-catalog/dist/index.js');
  const token = 'lakehouse-catalog-token-0123456789abcdef';
  const io = createS3FileIO({ endpoint, region, credentials, pathStyle: true, multipart: true });
  let catalogServer;
  try {
    catalogServer = await createSQLiteCatalogServer({ database: join(directory, 'catalog.sqlite'),
      warehouse: 's3://lakehouse/warehouse', fileIO: io, authenticate: bearerToken(token), logger: () => {} });
    const { port } = await catalogServer.listen(0, '127.0.0.1');
    const catalog = await RestCatalog.connect(`http://127.0.0.1:${port}`, {
      token, s3: { endpoint, region, credentials, pathStyle: true, multipart: true },
    });
    const id = { namespace: ['analytics'], name: 'events' };
    await catalog.createNamespace(id.namespace);
    const table = await catalog.createTable(id, { type: 'struct', 'schema-id': 0, fields: [
      { id: 1, name: 'id', required: true, type: 'long' },
    ] });
    const updated = await table.append([{ id: 1n }, { id: 2n }]);
    const rows = [];
    for await (const row of updated.scan()) rows.push(row.id);
    assert.deepEqual(rows, [1n, 2n]);
    assert.equal(await updated.countRows(), 2n);
  } finally { await catalogServer?.close(); io.destroy(); }
});

test('Delta commits and reads Parquet data with conditional log publication', async () => {
  const { S3Storage } = await load('delta typescript/dist/s3.js');
  const { createTable, openTable } = await load('delta typescript/dist/index.js');
  const storage = new S3Storage({ bucket: 'lakehouse', prefix: 'delta', endpoint, region, credentials, forcePathStyle: true });
  try {
    const schema = { type: 'struct', fields: [{ name: 'id', type: 'integer', nullable: false, metadata: {} }] };
    let table = await createTable(storage, schema, { rows: [{ id: 1 }] });
    table = await table.append([{ id: 2 }]);
    const reopened = await openTable(storage);
    assert.deepEqual((await reopened.read()).map((row) => row.id).sort(), [1, 2]);
    assert.equal(await storage.create('_delta_log/00000000000000000000.json', Uint8Array.of(0)), false);
  } finally { storage.client.destroy(); }
});

test('Lance writes, appends and scans a dataset through S3', async () => {
  const { S3LanceStorage } = await load('lance-typescript/dist/s3.js');
  const { createLanceDataset, appendLanceDataset, LanceDataset } = await load('lance-typescript/dist/index.js');
  const require = createRequire(join(root, 'lance-typescript/package.json'));
  const { S3Client: LanceS3Client } = require('@aws-sdk/client-s3');
  const { Int32, tableFromArrays, vectorFromArray } = await load('lance-typescript/node_modules/apache-arrow/Arrow.node.mjs');
  const lanceClient = new LanceS3Client({ endpoint, region, credentials, forcePathStyle: true });
  const storage = new S3LanceStorage({ client: lanceClient, bucket: 'lakehouse', prefix: 'lance' });
  const table = (ids) => tableFromArrays({ id: vectorFromArray(ids, new Int32()) });
  try {
    await createLanceDataset(storage, table([1, 2]));
    await appendLanceDataset(storage, table([3]));
    const dataset = await LanceDataset.open(storage);
    assert.equal(await dataset.countRows(), 3n);
    const ids = [];
    for await (const value of dataset.scanPrimitiveColumn(dataset.schema.find((field) => field.name === 'id').id)) ids.push(value);
    assert.deepEqual(ids, [1, 2, 3]);
    assert.equal(await storage.writeIfAbsent('probe', Uint8Array.of(1)), true);
    assert.equal(await storage.mutateIfUnchanged('probe', Uint8Array.of(1), Uint8Array.of(2)), true);
    assert.equal(await storage.mutateIfUnchanged('probe', Uint8Array.of(1)), false);
  } finally { lanceClient.destroy(); }
});
