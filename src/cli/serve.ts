import cluster from 'node:cluster';
import { once } from 'node:events';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { availableParallelism } from 'node:os';
import { join } from 'node:path';
import type { ClusterNode, Leadership } from '../cluster/node.js';
import { clientOf, Gateway } from '../cluster/gateway.js';
import type { ClusterConfiguration } from '../cluster/transport.js';
import type { RequestRecord, S3ServerOptions } from '../http/options.js';
import { attachS3Handler, createS3RequestHandler, type S3RequestHandler } from '../http/server.js';
import { createStaticAuthenticator, type StaticConfiguration } from '../iam/static.js';
import { limitDigestThreads } from '../protocol/digest-stream.js';
import { limitCrcThreads } from '../storage/block-check.js';
import { limitQueryThreads } from '../select/query-threads.js';
import { AccessLogWriter } from '../services/access-logs.js';
import { findBucket } from '../services/deliveries.js';
import { acceptsEvents, EventDispatcher, type EventTarget } from '../services/events.js';
import { InventoryWorker } from '../services/inventory.js';
import { LifecycleWorker } from '../services/lifecycle.js';
import { Metrics } from '../services/metrics.js';
import { Replicator, type ReplicationTarget } from '../services/replication.js';
import { Schedule } from '../services/schedule.js';
import { FileObjectStore } from '../storage/file-store.js';
import type { EventTargets } from '../storage/notifications.js';
import {
  loadCluster, loadCredentials, loadEventTargets, loadListener, loadReplicationTargets, loadServerOptions, type CommandOptions, type Listener,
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
  readonly cluster: ClusterConfiguration | undefined;
  readonly workers: number;
  readonly adminPort: number | undefined;
  readonly requestLog: boolean;
  readonly lifecycleIntervalMs: number | undefined;
  readonly lifecycleDayMs: number | undefined;
  readonly accessLogIntervalMs: number | undefined;
  readonly scrubIntervalMs: number;
  readonly scrubBytesPerSecond: number;
}

async function loadConfiguration(options: CommandOptions): Promise<Configuration> {
  const milliseconds = (name: 'lifecycle-interval' | 'lifecycle-day' | 'access-log-interval') => {
    const value = options.number(name, 0.1, 86_400 * 7);
    return value === undefined ? undefined : value * 1000;
  };
  const workers = options.number('workers', 1, 256) ?? 1;
  if (!Number.isInteger(workers)) throw new Error('--workers must be a whole number');
  const cluster = await loadCluster(options);
  if (cluster && cluster.name === undefined) throw new Error('Say which node of the cluster this is with --cluster-node');
  if (cluster && workers > 1) throw new Error('A node of a cluster has one process, so --workers must be 1');
  const credentials = await loadCredentials(options, process.env);
  const authenticator = createStaticAuthenticator(credentials);
  const targets = await loadEventTargets(options, authenticator);
  return {
    listener: await loadListener(options), credentials, settings: await loadServerOptions(options),
    targets, eventTargets: targets && { has: (arn, owner) => acceptsEvents(targets, arn, owner) },
    replicationTargets: await loadReplicationTargets(options, authenticator),
    directory: options.text('data-dir') ?? './data', cluster: cluster as ClusterConfiguration | undefined, workers, adminPort: options.number('admin-port', 0, 65_535), requestLog: options.flag('request-log'),
    lifecycleIntervalMs: milliseconds('lifecycle-interval'), lifecycleDayMs: milliseconds('lifecycle-day'), accessLogIntervalMs: milliseconds('access-log-interval'),
    scrubIntervalMs: (options.number('scrub-interval', 0, 24 * 24) ?? 168) * 3_600_000, scrubBytesPerSecond: (options.number('scrub-rate', 1, 1_000_000) ?? 64) * 1024 ** 2,
  };
}

/** The first scrub starts this long after the server, unless they are meant to be closer together. */
const firstScrubMs = 3_600_000;

/** How often the scrub notes where it is, so that it goes on from there after a restart. */
const scrubNoteMs = 60_000;

/**
 * Compares the data files with their CRCs now and then, slowly, and has damaged ones repaired. Every node of a cluster checks
 * its own, and of processes that share a directory only one.
 */
class Scrubber implements Service {
  private readonly stopping = new AbortController();
  private readonly schedule: Schedule;
  private readonly file: string;
  private saving: Promise<void> = Promise.resolve();

  constructor(private readonly store: FileObjectStore, private readonly intervalMs: number, private readonly bytesPerSecond: number) {
    this.file = join(store.directory, 'scrub.json');
    this.schedule = new Schedule(() => this.pass(), intervalMs, report);
  }

  /** Where the last pass stopped and where it was to end, or when it ended. */
  private async state(): Promise<ScrubState> {
    try {
      const { after, until, finished } = JSON.parse(await readFile(this.file, 'utf8')) as { after?: unknown; until?: unknown; finished?: unknown };
      return {
        ...(typeof after === 'string' ? { after } : {}), ...(typeof until === 'string' ? { until } : {}), ...(typeof finished === 'number' ? { finished } : {}),
      };
    } catch { return {}; }
  }

  private save(state: ScrubState): Promise<void> {
    return this.saving = this.saving.then(async () => {
      await writeFile(`${this.file}.new`, JSON.stringify(state), { mode: 0o600 });
      await rename(`${this.file}.new`, this.file);
    }).catch(report);
  }

  private async pass(): Promise<void> {
    const claim = this.store.claim('scrub');
    if (!claim) return;
    try {
      const saved = await this.state();
      const { after } = saved;
      // A pass that goes on after a restart keeps its end.
      const until = after !== undefined && saved.until !== undefined ? saved.until : this.store.lastScrubFile();
      let [noted, last] = [Date.now(), after];
      const progress = (file: string) => {
        last = file;
        if (Date.now() - noted < scrubNoteMs) return;
        noted = Date.now();
        void this.save({ after: file, ...(until === undefined ? {} : { until }) });
      };
      try {
        await this.store.scrub({ bytesPerSecond: this.bytesPerSecond, signal: this.stopping.signal, progress, until, ...(after === undefined ? {} : { after }) });
      } catch (error) {
        if (!this.stopping.signal.aborted) throw error;
        if (last !== undefined) await this.save({ after: last, ...(until === undefined ? {} : { until }) });
        return;
      }
      await this.save({ finished: Date.now() });
    } finally { claim.release(); }
  }

  async start(): Promise<void> {
    if (this.intervalMs <= 0) return;
    const { after, finished } = await this.state();
    const due = after === undefined && finished !== undefined ? finished + this.intervalMs - Date.now() : 0;
    // A clock that went back must not put it off further.
    this.schedule.start(Math.min(this.intervalMs, Math.max(due, Math.min(this.intervalMs, firstScrubMs))));
  }

  async stop(): Promise<void> {
    this.stopping.abort();
    await this.schedule.stop();
    await this.saving;
  }
}

interface ScrubState { readonly after?: string; readonly until?: string; readonly finished?: number }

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
class Application {
  readonly handler: S3RequestHandler;
  readonly accessLogs: AccessLogWriter;

  /** @param logs Takes the records of requests in place of the access log writer. */
  constructor(configuration: Configuration, store: FileObjectStore, metrics: Metrics, onEvent: () => void, replicationTargets?: Replicator, logs?: { record(record: RequestRecord): void }) {
    const { credentials, settings, eventTargets, accessLogIntervalMs, requestLog } = configuration;
    const { accounts, defaultAccount, identities, resolveCredential, sessions } = createStaticAuthenticator(credentials, { store });
    this.accessLogs = new AccessLogWriter({
      store, accounts, defaultAccount, region: settings.region, onError: report, ...(eventTargets ? { eventTargets, onEvent } : {}), ...(accessLogIntervalMs === undefined ? {} : { intervalMs: accessLogIntervalMs }),
      ...(settings.keyProvider ? { keyProvider: settings.keyProvider } : {}),
    });
    this.handler = createS3RequestHandler({
      ...settings, store, clientOf, accounts, defaultAccount, resolveCredential, sessions, ...(identities ? { identities } : {}), ...(eventTargets ? { eventTargets } : {}), ...(replicationTargets ? { replicationTargets } : {}),
      ...(eventTargets || replicationTargets ? { onEvent } : {}),
      onRequest: (record) => {
        metrics.record(record);
        (logs ?? this.accessLogs).record(record);
        if (requestLog) console.log(requestLine(record));
      },
      onError: (error, id) => { console.error(`Request ${id} failed`); report(error); },
    });
  }
}

/** The server that clients talk to. */
class Endpoint implements Service {
  address = '';
  private readonly server: Server;

  constructor(private readonly listener: Listener, private readonly handler: S3RequestHandler) {
    const limits = { maxHeaderSize: 65_536 };
    this.server = listener.tls ? createTlsServer({ ...limits, ...listener.tls }) : createServer(limits);
    attachS3Handler(this.server, handler);
  }

  async start(): Promise<void> { this.address = await listen(this.server, this.listener.port, this.listener.host); }

  async stop(): Promise<void> {
    const force = setTimeout(() => { this.force(); }, 30_000);
    await stopAll([() => close(this.server), () => this.handler.waitForIdle()]);
    clearTimeout(force);
  }

  force(): void { this.server.closeAllConnections(); }
}

function scrubMetrics(store: FileObjectStore): string {
  const { scrubbedBytes, damagedFiles, repairedFiles } = store.scrubCounts();
  return [
    '# HELP s3_scrubbed_bytes_total Bytes of data files compared with their CRCs, by the scrub and by checks of damaged and fetched files.', '# TYPE s3_scrubbed_bytes_total counter', `s3_scrubbed_bytes_total ${scrubbedBytes}`,
    '# HELP s3_damaged_files_total Damaged data files that the scrub found, or in a cluster also a read.', '# TYPE s3_damaged_files_total counter', `s3_damaged_files_total ${damagedFiles}`,
    '# HELP s3_repaired_files_total Damaged data files that this node of a cluster replaced with good copies.', '# TYPE s3_repaired_files_total counter', `s3_repaired_files_total ${repairedFiles}`,
  ].join('\n') + '\n';
}

/** The health check and metrics, on a port that need not be reachable for clients. */
class AdminServer implements Service {
  private readonly server: Server;

  constructor(
    private readonly configuration: Configuration, store: FileObjectStore, check: () => Promise<unknown>, metrics: () => Promise<Metrics>, replicator: () => Replicator | undefined,
    details: () => Promise<string> = () => Promise.resolve(''),
  ) {
    this.server = createServer((request, response) => {
      void (async () => {
        const path = request.url?.replace(/\?.*$/u, '');
        if (path === '/health') { await store.check(); await check(); response.setHeader('content-type', 'text/plain').end('ok\n'); }
        else if (path === '/metrics') {
          const text = await (await metrics()).render(store, replicator()?.progress()) + scrubMetrics(store) + await details();
          response.setHeader('content-type', 'text/plain; version=0.0.4').end(text);
        }
        else if (path === '/leader' && store.cluster) {
          response.statusCode = store.cluster.leads ? 200 : 503;
          response.setHeader('content-type', 'text/plain').end(`${store.cluster.leader ?? 'nobody'}\n`);
        } else { response.statusCode = 404; response.end('Not found\n'); }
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
    const metrics = new Metrics();
    const { handler, accessLogs } = new Application(configuration, store, metrics, () => { pool.event(); }, createReplicator(configuration, store));
    const endpoint = new Endpoint(configuration.listener, handler);
    pool.listen({ check: () => store.check(), metrics: () => metrics.snapshot() },
      () => stopAll([() => endpoint.stop(), () => accessLogs.stop(), () => store.close()]), () => { endpoint.force(); });
    await endpoint.start();
    accessLogs.start();
    pool.listening(endpoint.address);
  } catch (error) {
    report(error);
    // The connection to the main process would keep this one alive.
    process.exit(1);
  }
}

/** Everything that goes on without a request. */
class BackgroundServices implements Service {
  readonly onEvent: () => void;
  readonly replicator: Replicator | undefined;
  private readonly services: readonly { start(): void; stop(): Promise<void> }[];

  constructor(configuration: Configuration, store: FileObjectStore) {
    const { settings, targets, eventTargets, lifecycleIntervalMs, lifecycleDayMs } = configuration;
    const { accounts, defaultAccount } = createStaticAuthenticator(configuration.credentials, { store });
    const events = targets ? new EventDispatcher({ store, region: settings.region, targets, onError: report }) : undefined;
    const replicator = this.replicator = createReplicator(configuration, store);
    const onEvent = this.onEvent = () => { events?.wake(); replicator?.wake(); };
    const lifecycle = new LifecycleWorker({
      store, onEvent, onError: report, ...(eventTargets ? { eventTargets } : {}), ...(lifecycleIntervalMs === undefined ? {} : { intervalMs: lifecycleIntervalMs }),
      ...(lifecycleDayMs === undefined ? {} : { dayMs: lifecycleDayMs }),
    });
    const inventory = new InventoryWorker({
      store, region: settings.region, accounts, defaultAccount, onEvent, onError: report, ...(eventTargets ? { eventTargets } : {}), ...(settings.keyProvider ? { keyProvider: settings.keyProvider } : {}),
    });
    // What the first two still do causes events and replicas.
    this.services = [lifecycle, inventory, ...(events ? [events] : []), ...(replicator ? [replicator] : [])];
  }

  start(): void { for (const service of this.services) service.start(); }
  stop(): Promise<void> { return stopAll(this.services.map((service) => () => service.stop())); }
}

async function serveWithStore(configuration: Configuration, store: FileObjectStore): Promise<void> {
  const { listener, workers } = configuration;
  const background = new BackgroundServices(configuration, store);
  const { onEvent, replicator } = background;
  let address = '';
  let front: Service;
  let admin: AdminServer;
  if (workers > 1) {
    const pool = new WorkerPool({ count: workers, onEvent, onError: report });
    front = { start: async () => { address = await pool.start(); }, stop: () => pool.stop(), force: () => { pool.force(); } };
    admin = new AdminServer(configuration, store, () => pool.query('check'), async () => Metrics.merge(await pool.query('metrics')), () => replicator);
  } else {
    const metrics = new Metrics();
    const { handler, accessLogs } = new Application(configuration, store, metrics, onEvent, replicator);
    const endpoint = new Endpoint(listener, handler);
    front = {
      start: async () => { await endpoint.start(); address = endpoint.address; accessLogs.start(); },
      stop: () => stopAll([() => endpoint.stop(), () => accessLogs.stop()]), force: () => { endpoint.force(); },
    };
    admin = new AdminServer(configuration, store, () => Promise.resolve(), () => Promise.resolve(metrics), () => replicator);
  }
  const scrubber = new Scrubber(store, configuration.scrubIntervalMs, configuration.scrubBytesPerSecond);
  await run(store, [front, background, scrubber, admin], () => { console.log(`S3 endpoint listening on ${listener.tls ? 'https' : 'http'}://${address}`); });
}

const maximumRecordBytes = 16 * 1024 ** 2;

/** Hands the records of requests for access logs to the node that leads. */
class RecordSender {
  private waiting: string[] = [];
  private bytes = 0;
  private lost = false;
  private readonly schedule = new Schedule(() => this.flush(), 500, report);

  constructor(private readonly store: FileObjectStore, private readonly node: ClusterNode) {}

  start(): void { this.schedule.start(); }
  async stop(): Promise<void> {
    await this.schedule.stop();
    await this.flush();
    this.warn(this.waiting.length > 0);
  }

  private warn(lost: boolean): void {
    if (lost && !this.lost) report(new Error('Some lines of access logs are lost, because no node takes them in time'));
    this.lost = lost;
  }

  record(record: RequestRecord): void {
    if (record.bucket === undefined) return;
    void findBucket(this.store, record.bucket).then((bucket) => {
      if (!bucket?.configuration.logging) return;
      // The policies of a user can be long, and no line has them.
      const { principal, ...rest } = record;
      const text = JSON.stringify({ ...rest, ...(principal ? { principal: { type: principal.type, arn: principal.arn, ...(principal.account ? { account: { canonicalId: principal.account.canonicalId } } : {}) } } : {}) });
      if (this.bytes + text.length > maximumRecordBytes) { this.warn(true); return; }
      this.waiting.push(text);
      this.bytes += text.length;
    }).catch(report);
  }

  private async flush(): Promise<void> {
    if (!this.waiting.length) return;
    const count = this.waiting.length;
    // It may be this node by now, or nobody. Then there is another attempt later.
    try { await this.node.sendRecords(`[${this.waiting.join()}]`); } catch { return; }
    for (const text of this.waiting.splice(0, count)) this.bytes -= text.length;
    this.warn(false);
  }
}

/** Answers requests, and runs the services while this node of a cluster leads. */
class ClusterServices implements Service {
  readonly metrics = new Metrics();
  handler: S3RequestHandler | undefined;
  background: BackgroundServices | undefined;
  private accessLogs: AccessLogWriter | undefined;
  private wanted: number | undefined;
  private work: Promise<void> = Promise.resolve();
  private unwatch: () => void = () => {};
  private leader: string | undefined;
  private readonly records: RecordSender;
  private reading: { handler?: S3RequestHandler } | undefined;

  constructor(private readonly configuration: Configuration, private readonly store: FileObjectStore, private readonly node: ClusterNode) {
    this.records = new RecordSender(store, node);
    node.recorder = (records) => {
      const { accessLogs } = this;
      if (accessLogs) for (const record of JSON.parse(records) as RequestRecord[]) accessLogs.record(record);
      return accessLogs !== undefined;
    };
  }

  /** Answers reads while another node leads. */
  get reader(): S3RequestHandler | undefined {
    if (!this.reading) {
      const reading: { handler?: S3RequestHandler } = this.reading = {};
      // As below, the secret of the cluster has to be here first.
      this.node.catchUp().then(() => {
        const { configuration, store } = this;
        // Only the leader sends replicas. This one has to know the destinations.
        reading.handler = new Application(configuration, store, this.metrics, () => {}, createReplicator(configuration, store), this.records).handler;
      }).catch(() => { this.reading = undefined; });
    }
    return this.reading.handler;
  }

  start(): void {
    this.unwatch = this.node.watch((leadership) => { this.change(leadership); });
    this.records.start();
  }

  private change({ role, leader, term }: Leadership): void {
    if (leader !== undefined && leader !== this.leader) console.log(leader === this.node.name ? `This node leads the cluster in term ${term}` : `The cluster is led by ${leader} in term ${term}`);
    this.leader = leader;
    const wanted = role === 'leader' ? term : undefined;
    if (wanted === this.wanted) return;
    this.wanted = wanted;
    this.handler = undefined;
    this.work = this.work.then(async () => {
      await this.end();
      if (wanted === undefined || this.wanted !== wanted) return;
      // Everything from before has to be here first, such as the secret behind session tokens.
      try { await this.node.confirm(); } catch { return; }
      if (this.wanted !== wanted) return;
      const { configuration, store } = this;
      const background = this.background = new BackgroundServices(configuration, store);
      const { handler, accessLogs } = new Application(configuration, store, this.metrics, background.onEvent, background.replicator);
      this.accessLogs = accessLogs;
      this.handler = handler;
      accessLogs.start();
      background.start();
    }).catch(report);
  }

  private async end(): Promise<void> {
    this.handler = undefined;
    const { background, accessLogs } = this;
    this.background = this.accessLogs = undefined;
    await stopAll([async () => { await accessLogs?.stop(); }, async () => { await background?.stop(); }]);
  }

  async stop(): Promise<void> {
    this.unwatch();
    this.wanted = undefined;
    await this.work;
    await this.records.stop();
    await this.end();
  }
}

async function clusterMetrics(node: ClusterNode, store: FileObjectStore): Promise<string> {
  const { term, commit, applied, followers } = await node.status();
  const family = (name: string, help: string, samples: readonly (readonly [labels: string, value: number])[]) =>
    samples.length ? [`# HELP ${name} ${help}`, `# TYPE ${name} gauge`, ...samples.map(([labels, value]) => `${name}${labels} ${value}`)] : [];
  return [
    ...family('s3_cluster_leader', 'Whether this node leads the cluster.', [['', Number(node.leads)]]),
    ...family('s3_cluster_has_leader', 'Whether this node knows who leads.', [['', Number(node.leader !== undefined)]]),
    ...family('s3_cluster_term', 'Goes up with each election.', [['', term]]),
    ...family('s3_cluster_applied_entries', 'Changes that this node has made since the cluster started.', [['', applied]]),
    ...family('s3_cluster_unapplied_entries', 'Changes that this node knows to be decided and has not made yet.', [['', commit - applied]]),
    ...family('s3_cluster_missing_files', 'Data files that this node still has to fetch from another one.', [['', store.missingFiles()]]),
    ...family('s3_cluster_follower_behind_entries', 'Changes that another node does not have yet.', followers.map(({ node: name, behind }) => [`{node="${name}"}`, behind])),
    ...family('s3_cluster_follower_silent_seconds', 'Time since another node was heard.', followers.map(({ node: name, silentMs }) => [`{node="${name}"}`, silentMs / 1000])),
  ].join('\n') + '\n';
}

async function serveInCluster(configuration: Configuration, store: FileObjectStore, node: ClusterNode): Promise<void> {
  const services = new ClusterServices(configuration, store, node);
  const gateway = new Gateway(node, () => services.handler, () => services.reader, report);
  const endpoint = new Endpoint(configuration.listener, gateway.listener);
  const admin = new AdminServer(configuration, store, () => {
    if (node.leader === undefined) throw new Error('This node does not know who leads the cluster');
    return Promise.resolve();
  }, () => Promise.resolve(services.metrics), () => services.background?.replicator, () => clusterMetrics(node, store));
  void store.breakdown().then((error) => {
    // The other nodes go on without this one. It must not pass on requests or answer votes with half of its parts.
    report(error);
    process.exit(1);
  });
  // When the server stops, the cluster still works for the requests that are under way.
  const scrubber = new Scrubber(store, configuration.scrubIntervalMs, configuration.scrubBytesPerSecond);
  await run(store, [{ start: () => {}, stop: () => gateway.leave() }, endpoint, services, scrubber, admin], () => { console.log(`S3 endpoint listening on ${configuration.listener.tls ? 'https' : 'http'}://${endpoint.address}`); });
}

/** Runs the endpoint with all its services until the process is told to stop. */
export async function serve(options: CommandOptions): Promise<void> {
  const configuration = await loadConfiguration(options);
  limitDigestThreads(Math.floor(availableParallelism() / 2 / configuration.workers));
  limitCrcThreads(Math.floor(availableParallelism() / 2 / configuration.workers));
  limitQueryThreads(Math.floor(availableParallelism() / 2 / configuration.workers));
  if (cluster.isWorker) return serveAsWorker(configuration);
  const { directory, cluster: nodes } = configuration;
  const store = await FileObjectStore.open({ directory, onError: report, ...(nodes ? { cluster: nodes } : {}) });
  try { await (store.cluster ? serveInCluster(configuration, store, store.cluster) : serveWithStore(configuration, store)); }
  catch (error) {
    await store.close();
    throw error;
  }
}
