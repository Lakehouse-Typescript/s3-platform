#!/usr/bin/env node
import { once } from 'node:events';
import { readFile, stat } from 'node:fs/promises';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createHttpServer } from 'node:http';
import { parseArgs } from 'node:util';
import { createStaticAuthenticator, type StaticAccessKey } from './auth/static.js';
import { createS3RequestHandler } from './http/server.js';
import { FileObjectStore } from './storage/file-store.js';

const usage = `Usage
  s3-platform serve [options]

Options
  --data-dir <path>              Storage directory (default ./data)
  --host <address>               Listen address (default 127.0.0.1)
  --port <number>                Listen port (default 9000)
  --region <name>                Signing region (default us-east-1)
  --credentials-file <path>      JSON array of access keys and grants
  --virtual-host-suffix <name>   Bucket host suffix, such as s3.example.com
  --tls-cert <path>              TLS certificate
  --tls-key <path>               TLS private key
  --help                         Show this help
  --version                      Show the package version

Without a credentials file, set S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY.
The environment also supports S3_DATA_DIR, S3_HOST, S3_PORT, S3_REGION,
and S3_CREDENTIALS_FILE.
`;

async function credentialsFile(path: string): Promise<readonly StaticAccessKey[]> {
  const details = await stat(path);
  if (!details.isFile() || process.platform !== 'win32' && (details.mode & 0o077) !== 0) {
    throw new Error('The credentials file must be a private regular file');
  }
  const source = await readFile(path, 'utf8');
  try {
    const value: unknown = JSON.parse(source);
    if (!Array.isArray(value)) throw new Error();
    return value as StaticAccessKey[];
  } catch {
    throw new Error('The credentials file must contain a JSON array');
  }
}

async function main(): Promise<void> {
  const [command, ...args] = process.argv.slice(2);
  if (command === '--help' || command === '-h' || command === undefined) {
    console.log(usage);
    return;
  }
  if (command === '--version') {
    const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    console.log(manifest.version);
    return;
  }
  if (command !== 'serve') throw new Error('Unknown command. Run s3-platform --help for usage');
  const { values } = parseArgs({
    args, strict: true, allowPositionals: false,
    options: {
      'data-dir': { type: 'string' }, host: { type: 'string' }, port: { type: 'string' },
      region: { type: 'string' }, 'credentials-file': { type: 'string' }, 'virtual-host-suffix': { type: 'string' },
      'tls-cert': { type: 'string' }, 'tls-key': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) { console.log(usage); return; }
  const portString = values.port ?? process.env.S3_PORT ?? '9000';
  if (!/^\d+$/u.test(portString) || Number(portString) > 65535) throw new Error('Invalid listen port');
  const region = values.region ?? process.env.S3_REGION ?? 'us-east-1';
  if (!/^[a-z0-9-]+$/u.test(region)) throw new Error('Invalid S3 region');
  const cert = values['tls-cert'];
  const key = values['tls-key'];
  if (Boolean(cert) !== Boolean(key)) throw new Error('Provide both TLS certificate and key');
  const path = values['credentials-file'] ?? process.env.S3_CREDENTIALS_FILE;
  let keys: readonly StaticAccessKey[];
  if (path) keys = await credentialsFile(path);
  else {
    const accessKeyId = process.env.S3_ACCESS_KEY_ID;
    const secretAccessKey = process.env.S3_SECRET_ACCESS_KEY;
    if (!accessKeyId || !secretAccessKey) throw new Error('Configure a credentials file or set the access key environment variables');
    keys = [{ accessKeyId, secretAccessKey, grants: [{ bucket: '*', actions: ['*'] }] }];
  }
  const auth = createStaticAuthenticator(keys);
  const tls = cert && key ? { cert: await readFile(cert), key: await readFile(key) } : undefined;
  const report = (error: unknown) => console.error(error instanceof Error ? error.message : 'Storage operation failed');
  const store = await FileObjectStore.open({ directory: values['data-dir'] ?? process.env.S3_DATA_DIR ?? './data', onError: report });
  let runtime: {
    handler: ReturnType<typeof createS3RequestHandler>;
    server: ReturnType<typeof createHttpServer> | ReturnType<typeof createHttpsServer>;
  };
  try {
    const handler = createS3RequestHandler({
      store, region, resolveCredential: auth.resolveCredential, authorize: auth.authorize,
      ...(values['virtual-host-suffix'] ? { virtualHostSuffix: values['virtual-host-suffix'] } : {}),
      onError: (error, id) => { console.error(`Request ${id} failed`); report(error); },
    });
    const server = tls ? createHttpsServer(tls, handler) : createHttpServer(handler);
    server.listen(Number(portString), values.host ?? process.env.S3_HOST ?? '127.0.0.1');
    await once(server, 'listening');
    runtime = { handler, server };
  } catch (error) {
    await store.close();
    throw error;
  }
  const { handler, server } = runtime;
  let stopping = false;
  const shutdown = () => {
    if (stopping) return;
    stopping = true;
    const force = setTimeout(() => server.closeAllConnections(), 30_000);
    force.unref();
    void (async () => {
      try {
        try {
          await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
        } finally {
          await handler.waitForIdle();
          await store.close();
        }
      } finally { clearTimeout(force); }
    })().catch((error: unknown) => { report(error); process.exitCode = 1; });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  const address = server.address();
  if (address && typeof address !== 'string') {
    const host = address.address.includes(':') ? '[' + address.address + ']' : address.address;
    console.log(`S3 endpoint listening on ${tls ? 'https' : 'http'}://${host}:${address.port}`);
  }
}

void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Startup failed');
  process.exitCode = 1;
});
