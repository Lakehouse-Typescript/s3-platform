#!/usr/bin/env node
import { cliName } from './cli-name.js';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { CommandOptions, loadCluster, usage } from './cli/configuration.js';
import { report, serve } from './cli/serve.js';
import { resyncCluster } from './cluster/node.js';
import { managedKeyId } from './crypto/key-provider.js';
import { FileObjectStore } from './storage/file-store.js';

// File operations run on this pool, and four threads leave a fast disk idle. It has to be set before the first of them.
process.env.UV_THREADPOOL_SIZE ??= '16';

async function verify(options: CommandOptions): Promise<void> {
  const store = await FileObjectStore.open({ directory: options.text('data-dir') ?? './data', inspect: true, onError: report });
  try {
    const { objects, bytes, damaged, orphans } = await store.verify();
    for (const { bucket, key, versionId, reason } of damaged) console.log(`damaged ${JSON.stringify({ bucket, key, versionId, reason })}`);
    for (const file of orphans) console.log(`orphan ${file}`);
    console.log(`${objects} object versions, ${bytes} bytes, ${damaged.length} damaged, ${orphans.length} orphan files`);
    if (damaged.length) process.exitCode = 2;
  } finally { await store.close(); }
}

async function resync(options: CommandOptions): Promise<void> {
  const bucket = options.text('bucket');
  if (bucket === undefined) throw new Error('Name the bucket with --bucket');
  const cluster = await loadCluster(options);
  let targets: readonly string[];
  if (cluster) targets = await resyncCluster(cluster, bucket);
  else {
    const store = await FileObjectStore.open({ directory: options.text('data-dir') ?? './data', onError: report });
    try { targets = await store.replicateAgain(bucket); } finally { await store.close(); }
  }
  if (!targets.length) throw new Error(`Bucket ${bucket} has no enabled replication rules`);
  console.log(`The server sends all versions in ${bucket} to ${targets.join(' and ')}`);
}

const commands: Readonly<Record<string, (options: CommandOptions) => Promise<void>>> = { serve, verify, resync };

async function main(): Promise<void> {
  const [command, ...args] = process.argv.slice(2);
  if (command === undefined || command === '--help' || command === '-h') { console.log(usage); return; }
  if (command === '--version') {
    const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    console.log(manifest.version);
    return;
  }
  if (command === 'generate-key') {
    if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
      console.log(`Usage: ${cliName} generate-key\n\nPrint a new encryption keys file as JSON. Store the output securely.`);
      return;
    }
    if (args.length) throw new Error(`Unexpected argument ${args[0]}. Run ${cliName} generate-key --help for usage.`);
    console.log(JSON.stringify({ [managedKeyId]: randomBytes(32).toString('base64') }, null, 2));
    return;
  }
  const run = Object.hasOwn(commands, command) ? commands[command] : undefined;
  if (!run) throw new Error(`Unknown command ${JSON.stringify(command)}. Run ${cliName} --help for usage.`);
  const options = new CommandOptions(args, process.env);
  if (options.help) { console.log(usage); return; }
  await run(options);
}

void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Startup failed');
  process.exitCode = 1;
});
