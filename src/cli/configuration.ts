import { cliName } from '../cli-name.js';
import { readFile, stat } from 'node:fs/promises';
import { parseArgs, type ParseArgsConfig } from 'node:util';
import { LocalKeyProvider } from '../crypto/key-provider.js';
import type { S3ServerOptions } from '../http/options.js';
import { TokenVerifier } from '../iam/web-identity.js';
import type { EventTarget } from '../services/events.js';
import { splitAddress, type ClusterConfiguration } from '../cluster/transport.js';
import type { ReplicationTarget } from '../services/replication.js';
import { assertFields, type StaticAccessKey, type StaticAuthenticator, type StaticConfiguration } from '../iam/static.js';

export const usage = `Usage:
  ${cliName} serve [options]     Run the server
  ${cliName} verify [options]    Read every object and check it against its checksum
  ${cliName} resync [options]    Send all versions in a bucket to its replication destinations
                                  again, for example to a new machine. The server may be running
  ${cliName} generate-key        Print a new encryption keys file

Storage
  --data-dir <path>               Storage directory (default ./data)
  --bucket <name>                 The bucket to resync
  --cluster-file <path>           JSON file that names all nodes of a cluster, which have the
                                  same data. The same on every node
  --cluster-node <name>           The name of this node in it
  --cluster-host <address>        Address on which the other nodes reach this one, if it is not
                                  the one in the file

Network
  --host <address>                Listen address (default 127.0.0.1)
  --port <number>                 Listen port (default 9000)
  --tls-cert <path>               TLS certificate
  --tls-key <path>                TLS private key
  --virtual-host-suffix <name>    Host suffix for bucket hosts, such as s3.example.com. Repeatable
  --website-host-suffix <name>    Host suffix that serves static websites. Repeatable
  --trust-proxy                   Take client address and protocol from X-Forwarded headers
  --workers <number>              Processes that answer requests (default 1). More of them
                                  use more cores. Start with half the number of cores

Access
  --region <name>                 Signing region (default us-east-1)
  --credentials-file <path>       JSON file with access keys, or with accounts, keys and roles
  --token-issuer <url>            OpenID Connect provider, such as https://keycloak.example.com/realms/main,
                                  whose tokens accounts may accept for their roles. Repeatable
  --encryption-keys-file <path>   JSON file that maps key IDs to 32 byte keys in base64
  --bucket-defaults <mode>        secure (default) blocks public access and turns off
                                  access control lists on new buckets. legacy does not
  --signature-v2 <mode>           links (default) accepts AWS Signature Version 2 in presigned
                                  URLs and upload forms, all also in headers, none nowhere
  --allow-insecure-customer-keys  Accept customer encryption keys without TLS

Services
  --event-targets-file <path>     JSON file that maps ARNs to webhooks for bucket notifications
  --replication-targets-file <path>
                                  JSON file that maps bucket ARNs to other S3 servers, with an
                                  endpoint, accessKeyId and secretAccessKey for each of them
  --lifecycle-interval <seconds>  Time between lifecycle runs (default 3600)
  --lifecycle-day <seconds>       Shorten a lifecycle day, to test rules
  --access-log-interval <seconds> Time between deliveries of bucket access logs (default 300)
  --scrub-interval <hours>        Time between checks of all data files against their CRCs,
                                  which repair damaged files in a cluster (default 168, 0 never)
  --scrub-rate <MiB/s>            How fast those checks read (default 64)
  --admin-port <number>           Serve /health and /metrics on this port of the listen address,
                                  and /leader, which only answers 200 on the leader of a cluster
  --request-log                   Write every request to standard output as a line of JSON

  --help                          Show this help
  --version                       Show the package version

Without a credentials file, set S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY.
Every option can also come from the environment: --data-dir from S3_DATA_DIR,
--trust-proxy from S3_TRUST_PROXY=true, and so on. Options win over the environment.
`;

const optionTypes = {
  'data-dir': { type: 'string' }, host: { type: 'string' }, port: { type: 'string' }, 'tls-cert': { type: 'string' }, 'tls-key': { type: 'string' },
  'virtual-host-suffix': { type: 'string', multiple: true }, 'website-host-suffix': { type: 'string', multiple: true }, 'trust-proxy': { type: 'boolean' },
  region: { type: 'string' }, 'credentials-file': { type: 'string' }, 'token-issuer': { type: 'string', multiple: true }, 'encryption-keys-file': { type: 'string' }, 'bucket-defaults': { type: 'string' },
  'signature-v2': { type: 'string' }, 'allow-insecure-customer-keys': { type: 'boolean' },
  bucket: { type: 'string' }, 'cluster-file': { type: 'string' }, 'cluster-node': { type: 'string' }, 'cluster-host': { type: 'string' }, 'event-targets-file': { type: 'string' }, 'replication-targets-file': { type: 'string' }, 'lifecycle-interval': { type: 'string' }, 'lifecycle-day': { type: 'string' }, 'access-log-interval': { type: 'string' }, 'scrub-interval': { type: 'string' }, 'scrub-rate': { type: 'string' },
  'admin-port': { type: 'string' }, workers: { type: 'string' }, 'request-log': { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
} as const satisfies NonNullable<ParseArgsConfig['options']>;

type OptionName = keyof typeof optionTypes;

/** Reads options from the command line, and the ones that are missing there from the environment. */
export class CommandOptions {
  private readonly values: Partial<Record<OptionName, string | boolean | string[]>>;
  readonly help: boolean;

  constructor(args: readonly string[], private readonly environment: NodeJS.ProcessEnv) {
    this.values = parseArgs({ args: [...args], strict: true, allowPositionals: false, options: optionTypes }).values;
    this.help = this.values.help === true;
  }

  private variable(name: OptionName): string | undefined {
    return this.environment['S3_' + name.toUpperCase().replaceAll('-', '_')] || undefined;
  }

  text(name: OptionName): string | undefined { return this.values[name] as string | undefined ?? this.variable(name); }

  list(name: OptionName): string[] {
    return this.values[name] as string[] | undefined ?? this.variable(name)?.split(',').map((value) => value.trim()).filter(Boolean) ?? [];
  }

  number(name: OptionName, minimum: number, maximum: number): number | undefined {
    const value = this.text(name);
    if (value === undefined) return;
    if (!/^\d+(?:\.\d+)?$/u.test(value) || Number(value) < minimum || Number(value) > maximum) throw new Error(`--${name} must be between ${minimum} and ${maximum}`);
    return Number(value);
  }

  flag(name: OptionName): boolean {
    if (this.values[name] !== undefined) return this.values[name] === true;
    const value = this.variable(name)?.toLowerCase();
    if (value === undefined || value === 'false' || value === '0') return false;
    if (value === 'true' || value === '1') return true;
    throw new Error(`S3_${name.toUpperCase().replaceAll('-', '_')} must be true or false`);
  }
}

/** Reads a JSON file that holds secrets. Other users of the machine must not be able to read it. */
async function privateJson(path: string, name: string, shape: string): Promise<unknown> {
  const details = await stat(path);
  if (!details.isFile() || process.platform !== 'win32' && (details.mode & 0o077) !== 0) {
    throw new Error(`The ${name} file must be a private regular file. Run chmod 600 ${path}`);
  }
  try { return JSON.parse(await readFile(path, 'utf8')); } catch { throw new Error(`The ${name} file must contain ${shape}`); }
}

export async function loadCredentials(options: CommandOptions, environment: NodeJS.ProcessEnv): Promise<StaticConfiguration> {
  const path = options.text('credentials-file');
  if (path) {
    const expected = 'a JSON array of keys, or an object with keys and accounts';
    const value = await privateJson(path, 'credentials', expected);
    const shape = value as { readonly keys?: unknown } | null;
    if (!Array.isArray(value) && !Array.isArray(shape?.keys)) throw new Error('The credentials file must contain ' + expected);
    return Array.isArray(value) ? { keys: value as StaticAccessKey[] } : value as StaticConfiguration;
  }
  const { S3_ACCESS_KEY_ID: accessKeyId, S3_SECRET_ACCESS_KEY: secretAccessKey } = environment;
  if (!accessKeyId || !secretAccessKey) throw new Error('Configure a credentials file or set the access key environment variables');
  return { keys: [{ accessKeyId, secretAccessKey }] };
}

/** Reads which nodes a cluster has. */
export async function loadCluster(options: CommandOptions): Promise<Omit<ClusterConfiguration, 'name'> & { readonly name?: string } | undefined> {
  const [path, name, host] = [options.text('cluster-file'), options.text('cluster-node'), options.text('cluster-host')];
  if (path === undefined) {
    if (name !== undefined || host !== undefined) throw new Error('Name the nodes of the cluster with --cluster-file');
    return;
  }
  const shape = 'an object with a secret, and with nodes as addresses by name';
  const value = await privateJson(path, 'cluster', shape) as Partial<ClusterConfiguration> | null;
  const { secret, nodes } = value ?? {};
  if (typeof secret !== 'string' || typeof nodes !== 'object' || nodes === null || !Object.values(nodes).every((address) => typeof address === 'string')) {
    throw new Error(`The cluster file must contain ${shape}`);
  }
  assertFields(value!, 'the cluster file', ['secret', 'nodes']);
  if (secret.length < 32) throw new Error('The secret of the cluster must have at least 32 characters. Create one with: openssl rand -hex 32');
  const names = Object.keys(nodes);
  if (![3, 5, 7].includes(names.length)) throw new Error('A cluster has 3, 5 or 7 nodes');
  const odd = names.find((node) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/u.test(node));
  if (odd !== undefined) throw new Error(`${JSON.stringify(odd)} is not a name for a node of a cluster`);
  for (const address of Object.values(nodes)) splitAddress(address);
  if (new Set(Object.values(nodes)).size !== names.length) throw new Error('Two nodes of the cluster have the same address');
  if (name !== undefined && !names.includes(name)) throw new Error(`The cluster file does not name the node ${JSON.stringify(name)}`);
  return { secret, nodes, ...(name === undefined ? {} : { name }), ...(host === undefined ? {} : { host }) };
}

export interface Listener {
  readonly host: string;
  readonly port: number;
  readonly tls?: { readonly cert: Buffer; readonly key: Buffer };
}

export async function loadListener(options: CommandOptions): Promise<Listener> {
  const port = options.text('port') ?? '9000';
  if (!/^\d+$/u.test(port) || Number(port) > 65_535) throw new Error('Invalid listen port');
  const [cert, key] = [options.text('tls-cert'), options.text('tls-key')];
  if (Boolean(cert) !== Boolean(key)) throw new Error('Provide both TLS certificate and key');
  return {
    host: options.text('host') ?? '127.0.0.1', port: Number(port),
    ...(cert && key ? { tls: { cert: await readFile(cert), key: await readFile(key) } } : {}),
  };
}

/** Reads a file that maps ARNs to objects which have certain texts, and maybe other fields. */
async function loadTargets<T extends object>(
  path: string | undefined, name: string, fields: readonly (keyof T & string)[], others: readonly (keyof T & string)[],
): Promise<Readonly<Record<string, T>> | undefined> {
  if (path === undefined) return;
  const value = await privateJson(path, name, 'a JSON object');
  const valid = typeof value === 'object' && value !== null && !Array.isArray(value) &&
    Object.values(value).every((target: unknown) => fields.every((field) => typeof (target as T | null)?.[field] === 'string'));
  if (!valid) throw new Error(`The ${name} file must map ARNs to objects with ${fields.join(', ').replace(/, (?=[^,]*$)/u, ' and ')}`);
  for (const [arn, target] of Object.entries(value as Readonly<Record<string, T>>)) assertFields(target, `${name} for ${arn}`, [...fields, ...others]);
  return value as Readonly<Record<string, T>>;
}

/** Finds the accounts that may use each target. With several accounts on a server, a target has to name them. */
function withAccounts<T extends { readonly accounts?: readonly string[] }>(
  targets: Readonly<Record<string, T>> | undefined, name: string, { accounts, accountsInUse }: StaticAuthenticator,
): Readonly<Record<string, T>> | undefined {
  return targets && Object.fromEntries(Object.entries(targets).map(([arn, target]) => {
    // Otherwise each account could use what the file gives to the others.
    if (!target.accounts && accountsInUse.length > 1) throw new Error(`${name} target ${arn} must list the accounts that may use it, since this server has several`);
    if (target.accounts !== undefined && !Array.isArray(target.accounts)) throw new Error(`The accounts of ${name.toLowerCase()} target ${arn} must be a list`);
    const names = target.accounts?.map((id) => {
      const account = accounts.byId(id) ?? accounts.byCanonicalId(id);
      if (!account) throw new Error(`${name} target ${arn} names the unknown account ${JSON.stringify(id)}`);
      return account.canonicalId;
    });
    return [arn, { ...target, ...(names ? { accounts: names } : {}) }];
  }));
}

export async function loadEventTargets(options: CommandOptions, authenticator: StaticAuthenticator): Promise<Readonly<Record<string, EventTarget>> | undefined> {
  return withAccounts(await loadTargets<EventTarget>(options.text('event-targets-file'), 'event targets', ['url'], ['headers', 'accounts']), 'Event', authenticator);
}

export async function loadReplicationTargets(
  options: CommandOptions, authenticator: StaticAuthenticator,
): Promise<Readonly<Record<string, ReplicationTarget>> | undefined> {
  const targets = await loadTargets<ReplicationTarget>(
    options.text('replication-targets-file'), 'replication targets', ['endpoint', 'accessKeyId', 'secretAccessKey'], ['region', 'bucket', 'accounts', 'sessionToken']);
  return withAccounts(targets, 'Replication', authenticator);
}

/** Everything the request handler needs apart from the store and the identities. */
export async function loadServerOptions(options: CommandOptions): Promise<Omit<S3ServerOptions, 'store' | 'resolveCredential'>> {
  const region = options.text('region') ?? 'us-east-1';
  if (!/^[a-z0-9-]+$/u.test(region)) throw new Error('Invalid S3 region');
  const bucketDefaults = options.text('bucket-defaults') ?? 'secure';
  if (bucketDefaults !== 'secure' && bucketDefaults !== 'legacy') throw new Error('Bucket defaults must be secure or legacy');
  const signatureV2 = options.text('signature-v2') ?? 'links';
  if (signatureV2 !== 'links' && signatureV2 !== 'all' && signatureV2 !== 'none') throw new Error('Signature V2 must be links, all or none');
  const keysPath = options.text('encryption-keys-file');
  const keys = keysPath === undefined ? undefined : await privateJson(keysPath, 'encryption keys', 'a JSON object');
  if (keys !== undefined && (typeof keys !== 'object' || keys === null || Array.isArray(keys))) throw new Error('The encryption keys file must contain a JSON object');
  return {
    region, bucketDefaults, virtualHostSuffix: options.list('virtual-host-suffix'),
    websiteHostSuffix: options.list('website-host-suffix'), trustProxy: options.flag('trust-proxy'),
    tokenVerifier: new TokenVerifier(options.list('token-issuer')), signatureV2, allowInsecureCustomerKeys: options.flag('allow-insecure-customer-keys'),
    ...(keys ? { keyProvider: new LocalKeyProvider(keys as Record<string, string>) } : {}),
  };
}
