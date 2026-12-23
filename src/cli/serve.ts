import cluster from 'node:cluster';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { availableParallelism } from 'node:os';
import type { RequestRecord, S3ServerOptions } from '../http/options.js';
import { attachS3Handler, createS3RequestHandler } from '../http/server.js';
import { createStaticAuthenticator, type StaticConfiguration } from '../iam/static.js';
import { limitDigestThreads } from '../protocol/digest-stream.js';
import { limitQueryThreads } from '../select/query-threads.js';
import { AccessLogWriter } from '../services/access-logs.js';
import { acceptsEvents, EventDispatcher, type EventTarget } from '../services/events.js';
import { InventoryWorker } from '../services/inventory.js';
import { LifecycleWorker } from '../services/lifecycle.js';
import { Metrics } from '../services/metrics.js';
import { Replicator, type ReplicationTarget } from '../services/replication.js';
import { FileObjectStore } from '../storage/file-store.js';
import type { EventTargets } from '../storage/notifications.js';
import {
  loadCredentials, loadEventTargets, loadListener, loadReplicationTargets, loadServerOptions, type CommandOptions, type Listener,
} from './configuration.js';
import { PoolConnection, WorkerPool } from './worker-pool.js';

export function report(error: unknown): void {
  const cause = error instanceof Error && error.cause instanceof Error ? `: ${error.cause.message}` : '';
  console.error(error instanceof Error ? error.message + cause : 'Storage operation failed');
}

async function listen(server: Server, port: number, host: string): Promise<string> {
  server.listen(port, host);
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') return host;
  return `${address.address.includes(':') ? `[${address.address}]` : address.address}:${address.port}`;
}

/** Stops accepting connections and waits for the requests that are under way. */
async function close(server: Server): Promise<void> {
  if (!server.listening) return;
  const closed = new Promise<void>((resolve, reject) => { server.close((error) => { if (error) reject(error); else resolve(); }); });
  server.closeIdleConnections();
  await closed;
}

function requestLine({ principal, ...record }: RequestRecord): string {
  return JSON.stringify({ time: new Date(record.startedAt).toISOString(), ...record, ...(principal ? { principal: principal.arn } : {}) });
}

interface Configuration {
  readonly listener: Listener;
  readonly credentials: StaticConfiguration;
  readonly settings: Omit<S3ServerOptions, 'store' | 'resolveCredential'>;
  readonly targets: Readonly<Record<string, EventTarget>> | undefined;
  readonly eventTargets: EventTargets | undefined;
  readonly replicationTargets: Readonly<Record<string, ReplicationTarget>> | undefined;
  readonly directory: string;
  readonly workers: number;
  readonly adminPort: number | undefined;
  readonly requestLog: boolean;
  readonly lifecycleIntervalMs: number | undefined;
  readonly lifecycleDayMs: number | undefined;
  readonly accessLogIntervalMs: number | undefined;
}

async function loadConfiguration(options: CommandOptions): Promise<Configuration> {
  const milliseconds = (name: 'lifecycle-interval' | 'lifecycle-day' | 'access-log-interval') => {
    const value = options.number(name, 0.1, 86_400 * 7);
    return value === undefined ? undefined : value * 1000;
  };
  const workers = options.number('workers', 1, 256) ?? 1;
  if (!Number.isInteger(workers)) throw new Error('--workers must be a whole number');
  const credentials = await loadCredentials(options, process.env);
  const authenticator = createStaticAuthenticator(credentials);
  const targets = await loadEventTargets(options, authenticator);
  return {
    listener: await loadListener(options), credentials, settings: await loadServerOptions(options),
    targets, eventTargets: targets && { has: (arn, owner) => acceptsEvents(targets, arn, owner) },
    replicationTargets: await loadReplicationTargets(options, authenticator),
    directory: options.text('data-dir') ?? './data', workers, adminPort: options.number('admin-port', 0, 65_535), requestLog: options.flag('request-log'),
    lifecycleIntervalMs: milliseconds('lifecycle-interval'), lifecycleDayMs: milliseconds('lifecycle-day'), accessLogIntervalMs: milliseconds('access-log-interval'),
  };
}

/** Something that runs until it is told to stop. */
interface Service {
  start(): Promise<void> | void;
  stop(): Promise<void>;
  /** Ends connections of clients that take too long. */
  force?(): void;
}

/** Stops services in order. One that fails must not keep the store from being closed. */
async function stopAll(steps: readonly (() => Promise<void>)[]): Promise<void> {
  for (const step of steps) try { await step(); } catch (error) { report(error); process.exitCode = 1; }
}

function createReplicator({ replicationTargets: targets, settings: { keyProvider } }: Configuration, store: FileObjectStore): Replicator | undefined {
  return targets && new Replicator({ store, targets, onError: report, ...(keyProvider ? { keyProvider } : {}) });
}

/** Answers S3 requests, and writes the access logs of the buckets they were for. */
class Endpoint implements Service {
  readonly metrics = new Metrics();
  address = '';
  private readonly server: Server;
  private readonly handler: ReturnType<typeof createS3RequestHandler>;
  private readonly accessLogs: AccessLogWriter;

  constructor(private readonly configuration: Configuration, store: FileObjectStore, onEvent: () => void, replicationTargets?: Replicator) {
    const { listener, credentials, settings, eventTargets, accessLogIntervalMs, requestLog } = configuration;
    const { accounts, defaultAccount, identities, resolveCredential, sessions } = createStaticAuthenticator(credentials, { store });
    const limits = { maxHeaderSize: 65_536 };
    this.server = listener.tls ? createTlsServer({ ...limits, ...listener.tls }) : createServer(limits);
    this.accessLogs = new AccessLogWriter({
      store, accounts, defaultAccount, region: settings.region, onError: report, ...(eventTargets ? { eventTargets, onEvent } : {}), ...(accessLogIntervalMs === undefined ? {} : { intervalMs: accessLogIntervalMs }),
      ...(settings.keyProvider ? { keyProvider: settings.keyProvider } : {}),
    });
    this.handler = createS3RequestHandler({
      ...settings, store, accounts, defaultAccount, resolveCredential, sessions, ...(identities ? { identities } : {}), ...(eventTargets ? { eventTargets } : {}), ...(replicationTargets ? { replicationTargets } : {}),
      ...(eventTargets || replicationTargets ? { onEvent } : {}),
      onRequest: (record) => {
        this.metrics.record(record);
        this.accessLogs.record(record);
        if (requestLog) console.log(requestLine(record));
      },
      onError: (error, id) => { console.error(`Request ${id} failed`); report(error); },
    });
    attachS3Handler(this.server, this.handler);
  }

  async start(): Promise<void> {
    const { host, port } = this.configuration.listener;
    this.address = await listen(this.server, port, host);
    this.accessLogs.start();
  }

  async stop(): Promise<void> {
    const force = setTimeout(() => { this.force(); }, 30_000);
    await stopAll([() => close(this.server), () => this.handler.waitForIdle(), () => this.accessLogs.stop()]);
    clearTimeout(force);
  }

  force(): void { this.server.closeAllConnections(); }
}

/** The health check and metrics, on a port that need not be reachable for clients. */
class AdminServer implements Service {
  private readonly server: Server;

  constructor(
    private readonly configuration: Configuration, store: FileObjectStore, check: () => Promise<unknown>, metrics: () => Promise<Metrics>, replicator?: Replicator,
  ) {
    this.server = createServer((request, response) => {
      void (async () => {
        const path = request.url?.replace(/\?.*$/u, '');
        if (path === '/health') { await store.check(); await check(); response.setHeader('content-type', 'text/plain').end('ok\n'); }
        else if (path === '/metrics') { const text = await (await metrics()).render(store, replicator?.progress()); response.setHeader('content-type', 'text/plain; version=0.0.4').end(text); }
        else { response.statusCode = 404; response.end('Not found\n'); }
      })().catch((error: unknown) => { report(error); response.statusCode = 503; response.end('failed\n'); });
    });
  }

  async start(): Promise<void> {
    if (this.configuration.adminPort === undefined) return;
    console.log(`Health and metrics on http://${await listen(this.server, this.configuration.adminPort, this.configuration.listener.host)}`);
  }

  stop(): Promise<void> { return close(this.server); }
}

/** Runs services in the order given until the process gets a signal, and stops them in the same order. */
async function run(store: FileObjectStore, services: readonly Service[], started: () => void): Promise<void> {
  let stopping: Promise<void> | undefined;
  const stop = () => stopping ??= stopAll([...services.map((service) => () => service.stop()), () => store.close()]);
  // Before anyone can see that the server runs, and so before anyone can want to stop it.
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.on(signal, () => {
      // Whoever asks twice does not want to wait for clients.
      if (stopping) for (const service of services) service.force?.();
      void stop();
    });
  }
  try { for (const service of services) if (!stopping) await service.start(); }
  catch (error) {
    if (stopping) return;
    await stop();
    throw error;
  }
  if (!stopping) started();
}

async function serveAsWorker(configuration: Configuration): Promise<void> {
  // The main process decides when to stop. A terminal sends its signals to every process.
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => {});
  try {
    const store = await FileObjectStore.open({ directory: configuration.directory, onError: report });
    const pool = new PoolConnection();
    // The main process sends the replicas. This one only has to know the destinations.
    const endpoint = new Endpoint(configuration, store, () => { pool.event(); }, createReplicator(configuration, store));
    pool.listen({ check: () => store.check(), metrics: () => endpoint.metrics.snapshot() },
      () => stopAll([() => endpoint.stop(), () => store.close()]), () => { endpoint.force(); });
    await endpoint.start();
    pool.listening(endpoint.address);
  } catch (error) {
    report(error);
    // The connection to the main process would keep this one alive.
    process.exit(1);
  }
}

async function serveWithStore(configuration: Configuration, store: FileObjectStore): Promise<void> {
  const { listener, settings, targets, eventTargets, workers, lifecycleIntervalMs, lifecycleDayMs } = configuration;
  const { accounts, defaultAccount } = createStaticAuthenticator(configuration.credentials, { store });
  const events = targets ? new EventDispatcher({ store, region: settings.region, targets, onError: report }) : undefined;
  const replicator = createReplicator(configuration, store);
  const onEvent = () => { events?.wake(); replicator?.wake(); };
  const lifecycle = new LifecycleWorker({
    store, onEvent, onError: report, ...(eventTargets ? { eventTargets } : {}), ...(lifecycleIntervalMs === undefined ? {} : { intervalMs: lifecycleIntervalMs }),
    ...(lifecycleDayMs === undefined ? {} : { dayMs: lifecycleDayMs }),
  });
  const inventory = new InventoryWorker({
    store, region: settings.region, accounts, defaultAccount, onEvent, onError: report, ...(eventTargets ? { eventTargets } : {}), ...(settings.keyProvider ? { keyProvider: settings.keyProvider } : {}),
  });
  let address = '';
  let front: Service;
  let admin: AdminServer;
  if (workers > 1) {
    const pool = new WorkerPool({ count: workers, onEvent, onError: report });
    front = { start: async () => { address = await pool.start(); }, stop: () => pool.stop(), force: () => { pool.force(); } };
    admin = new AdminServer(configuration, store, () => pool.query('check'), async () => Metrics.merge(await pool.query('metrics')), replicator);
  } else {
    const endpoint = new Endpoint(configuration, store, onEvent, replicator);
    front = { start: async () => { await endpoint.start(); address = endpoint.address; }, stop: () => endpoint.stop(), force: () => { endpoint.force(); } };
    admin = new AdminServer(configuration, store, () => Promise.resolve(), () => Promise.resolve(endpoint.metrics), replicator);
  }
  const background: Service = {
    start: () => { events?.start(); replicator?.start(); lifecycle.start(); inventory.start(); },
    stop: () => stopAll([() => lifecycle.stop(), () => inventory.stop(), ...[events, replicator].map((service) => async () => { await service?.stop(); })]),
  };
  await run(store, [front, background, admin], () => { console.log(`S3 endpoint listening on ${listener.tls ? 'https' : 'http'}://${address}`); });
}

/** Runs the endpoint with all its services until the process is told to stop. */
export async function serve(options: CommandOptions): Promise<void> {
  const configuration = await loadConfiguration(options);
  limitDigestThreads(Math.floor(availableParallelism() / 2 / configuration.workers));
  limitQueryThreads(Math.floor(availableParallelism() / 2 / configuration.workers));
  if (cluster.isWorker) return serveAsWorker(configuration);
  const store = await FileObjectStore.open({ directory: configuration.directory, onError: report });
  try { await serveWithStore(configuration, store); }
  catch (error) {
    await store.close();
    throw error;
  }
}
