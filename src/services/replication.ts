import { createHash } from 'node:crypto';
import { openManagedKey } from '../crypto/managed-keys.js';
import type { KeyProvider } from '../crypto/key-provider.js';
import type { ChecksumAlgorithm } from '../protocol/checksums.js';
import { metadataHeaders } from '../protocol/object-headers.js';
import { replicaHeaders } from '../protocol/replica-headers.js';
import { S3Error } from '../protocol/errors.js';
import { xmlDocument, xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childText, parseXml } from '../protocol/xml-input.js';
import { snapshotParts } from '../storage/parts.js';
import {
  jobKind, refusedJobKind, replicationRule, scanKind, type ReplicationJob, type ReplicationResult, type ReplicationRule, type ReplicationScan,
  type ReplicationTargets,
} from '../storage/replication.js';
import { nullVersion, sequencedId } from '../storage/records.js';
import type { ObjectPart, ObjectVersion, OpenObject, ReplicatedAttribute } from '../storage/types.js';
import type { ReplicationStore } from './documents.js';
import { QueueService } from './queue-service.js';
import { ConnectionError, ResponseError, S3Client, type ClientRequest, type ClientResponse, type S3Endpoint } from './s3-client.js';

/** A server that receives replicas: another s3-platform server, or any other one that speaks S3. */
export interface ReplicationTarget extends S3Endpoint {
  /** Name of the bucket there. By default it is the one in the ARN. */
  readonly bucket?: string;
  /** Canonical IDs of the accounts whose buckets may use this destination, with the access key given here. By default all may. */
  readonly accounts?: readonly string[];
}

/** Settings of the replicator. */
export interface ReplicatorOptions {
  readonly store: ReplicationStore;
  /** Destinations by the bucket ARN that replication rules name. A * at the end stands for any ending, as in arn:aws:s3:::*. */
  readonly targets: Readonly<Record<string, ReplicationTarget>>;
  /** Reads objects that a key of this server encrypts. */
  readonly keyProvider?: KeyProvider;
  /** How many versions to send to a server at the same time. The default is 16. */
  readonly concurrency?: number;
  /** How often to look for changes of other processes. One second by default. */
  readonly intervalMs?: number;
  /** How long a refused version waits before it is tried again. The time doubles with each attempt, up to an hour. One minute by default. */
  readonly retryMs?: number;
  readonly onError?: (error: unknown) => void;
}

/** How far replication to one destination has come. */
export interface ReplicationProgress {
  readonly target: string;
  /** Versions that wait for their first attempt, or for the destination to answer again. */
  readonly waiting: number;
  /** Versions that the destination refused, and that are tried again later. */
  readonly refused: number;
  /** How long the first of the waiting versions has been waiting. */
  readonly lagMs: number;
  /** Whether a bucket is still being searched for versions from before its rule. */
  readonly searching: boolean;
}

const kindPrefixes = [jobKind(''), refusedJobKind(''), scanKind('')];
const windowSize = 500;
const scanSize = 1000;
const parallelParts = 4;
/** Enough for a restart of the destination that takes a few minutes. */
const partAttempts = 10;
/** How long the destination may take to forget an upload that failed. */
const abortMs = 3000;
/** After so many failures while the destination answers, a version waits for another time. */
const patience = 5;
/** Answers that may say something about the destination as a whole. Trying the next version is pointless until it has been asked. */
const targetCodes = new Set(['InvalidAccessKeyId', 'SignatureDoesNotMatch', 'RequestTimeTooSkewed', 'ExpiredToken', 'InvalidToken', 'NoSuchBucket',
  'InvalidBucketState', 'AuthorizationHeaderMalformed', 'SlowDown', 'AccountProblem']);

/** The destination cannot take replicas at all. */
class UnsuitableTarget extends Error {}

/** Whether every version may fail like this one. */
function mayConcernAll(error: unknown): boolean {
  if (error instanceof ConnectionError || error instanceof UnsuitableTarget) return true;
  if (error instanceof S3Error) return error.status >= 500;
  // Servers answer with status 501 to what they do not know, such as a storage class.
  return error instanceof ResponseError && (error.status >= 500 && error.status !== 501 || error.status === 429 || error.status < 400 || targetCodes.has(error.code));
}

const isMissing = (error: unknown): boolean => (error instanceof ResponseError || error instanceof S3Error) && error.status === 404;

/** Limits what goes on at the same time. */
class Slots {
  private readonly queue: (() => void)[] = [];
  constructor(private free: number) {}

  async take(): Promise<void> {
    if (this.free > 0) { this.free -= 1; return; }
    await new Promise<void>((resolve) => { this.queue.push(resolve); });
  }
  give(): void { const next = this.queue.shift(); if (next) next(); else this.free += 1; }
}

/** The bucket on the other server. */
class Destination {
  private nature: Promise<{ readonly peer: boolean }> | undefined;

  constructor(readonly client: S3Client, readonly slots: Slots, private readonly bucket: string, private readonly signal: AbortSignal) {}

  send(method: string, key: string | undefined, request: Omit<ClientRequest, 'method' | 'path'> = {}, signal = this.signal): Promise<ClientResponse> {
    return this.client.send({ method, path: key === undefined ? `/${this.bucket}` : `/${this.bucket}/${key}`, ...request }, signal);
  }

  /** Whether another s3-platform server is there. It keeps version IDs, and with them the order of the versions. */
  async describe(): Promise<{ readonly peer: boolean }> {
    this.nature ??= (async () => {
      const { headers, body } = await this.send('GET', undefined, { query: { versioning: '' } });
      if (childText(parseXml(body, 'VersioningConfiguration'), 'Status') !== 'Enabled') throw new UnsuitableTarget('The destination bucket must have versioning enabled');
      return { peer: headers[replicaHeaders.accepted] !== undefined };
    })();
    try { return await this.nature; } catch (error) { this.forget(); throw error; }
  }

  /** The destination may come back as another one after a failure. */
  forget(): void { this.nature = undefined; }
}

const attributeQueries: Readonly<Record<ReplicatedAttribute, string>> = { tags: 'tagging', retention: 'retention', legalHold: 'legal-hold' };

/** The request body that sets an attribute to its present value. Undefined when there is nothing to set any more. */
function attributeXml(version: ObjectVersion, name: ReplicatedAttribute): string | undefined {
  if (name === 'tags') {
    const tags = Object.entries(version.tags ?? {}).map(([key, value]) => xmlWrap('Tag', xmlElement('Key', key) + xmlElement('Value', value))).join('');
    return xmlDocument('Tagging', xmlWrap('TagSet', tags));
  }
  if (name === 'legalHold') return xmlDocument('LegalHold', xmlElement('Status', version.legalHold ? 'ON' : 'OFF'));
  const { retention } = version;
  if (!retention) return xmlDocument('Retention', '');
  return retention.until <= Date.now() ? undefined
    : xmlDocument('Retention', xmlElement('Mode', retention.mode) + xmlElement('RetainUntilDate', new Date(retention.until).toISOString()));
}

/** The version ID for a replica. Versions from before versioning have none, and always get the same one here. */
function replicaId({ versionId, lastModified, etag }: ObjectVersion): string {
  return versionId === nullVersion ? sequencedId(lastModified * 1000, createHash('sha256').update(etag).digest('hex').slice(0, 18)) : versionId;
}

function identityHeaders(version: ObjectVersion): Record<string, string> {
  return { [replicaHeaders.version]: replicaId(version), [replicaHeaders.modified]: String(version.lastModified) };
}

/** Everything about a version that its headers can say. */
function versionHeaders(version: ObjectVersion, rule: ReplicationRule, peer: boolean): Record<string, string> {
  const { tags = {}, retention, legalHold, encryption } = version;
  const storageClass = rule.destination.storageClass ?? version.storageClass;
  return {
    ...metadataHeaders(version.metadata), ...(storageClass === 'STANDARD' ? {} : { 'x-amz-storage-class': storageClass }),
    ...(Object.keys(tags).length ? { 'x-amz-tagging': new URLSearchParams(tags).toString() } : {}),
    ...(retention && retention.until > Date.now()
      ? { 'x-amz-object-lock-mode': retention.mode, 'x-amz-object-lock-retain-until-date': new Date(retention.until).toISOString() } : {}),
    ...(legalHold ? { 'x-amz-object-lock-legal-hold': 'ON' } : {}),
    ...(encryption?.algorithm === 'AES256' ? { 'x-amz-server-side-encryption': 'AES256' } : {}),
    ...(encryption && encryption.algorithm !== 'AES256' ? {
      'x-amz-server-side-encryption': encryption.algorithm, 'x-amz-server-side-encryption-aws-kms-key-id': rule.destination.kmsKeyId!,
    } : {}),
    ...(peer ? identityHeaders(version) : {}),
  };
}

/** Parts can have a second checksum, of the algorithm that the client used. */
function checksumHeaders(checksums: ObjectVersion['checksums'] = {}, algorithm: string | undefined = Object.keys(checksums)[0]): Record<string, string> {
  const value = checksums[algorithm as ChecksumAlgorithm];
  return value === undefined ? {} : { ['x-amz-checksum-' + algorithm]: value };
}

/** The entity tag, if it is the MD5 digest of the data. Every server checks that, also one that ignores a checksum it does not know. */
function digestHeaders(etag: string, encryption: ObjectVersion['encryption']): Record<string, string> {
  const digest = /^[0-9a-f]{32}$/u.test(etag) && (!encryption || encryption.algorithm === 'AES256');
  return digest ? { 'content-md5': Buffer.from(etag, 'hex').toString('base64') } : {};
}

/** Whether a server may have refused a request because it does not know a checksum algorithm. Then the request is worth another try without it. */
function refusesArgument(error: unknown): boolean {
  return error instanceof ResponseError && ['InvalidArgument', 'InvalidRequest', 'NotImplemented'].includes(error.code);
}

function writtenVersion({ headers }: ClientResponse): string {
  const versionId = headers['x-amz-version-id'];
  if (typeof versionId !== 'string') throw new UnsuitableTarget('The destination bucket must have versioning enabled');
  return versionId;
}

/**
 * Sends new versions of objects to other S3 servers, as the replication rules of the buckets ask. The store
 * queues a version in the same transaction that creates it, so none is forgotten, and it leaves the queue once
 * the destination has it. Between s3-platform servers version IDs and times stay the same. Both sides can then
 * take writes, and in the end they agree on the current version. Of all processes on a directory one does the work.
 */
export class Replicator extends QueueService implements ReplicationTargets {
  private readonly destinations = new Map<string, Destination>();
  private readonly servers = new Map<ReplicationTarget, { readonly client: S3Client; readonly slots: Slots }>();
  private readonly complaints = new Map<string, number>();

  constructor(private readonly options: ReplicatorOptions) {
    super('replication', options.store, options.intervalMs, options.onError);
    const { concurrency = 16 } = options;
    if (!Number.isInteger(concurrency) || concurrency < 1) throw new TypeError('The concurrency must be a positive whole number');
    for (const [arn, target] of Object.entries(options.targets)) {
      if (!/^arn:[^:]*:s3:::[^:*]*\*?$/u.test(arn)) throw new TypeError(`Replication target ${JSON.stringify(arn)} is not the ARN of a bucket`);
      if (target.bucket !== undefined && arn.endsWith('*')) throw new TypeError(`Replication target ${arn} stands for many buckets, so it cannot name one`);
      if (!target.accessKeyId || !target.secretAccessKey) throw new TypeError(`Replication target ${arn} needs an access key`);
      this.servers.set(target, { client: new S3Client(target), slots: new Slots(concurrency) });
    }
  }

  /** Whether replication rules may name this destination. Pass the replicator to the server as its replicationTargets. */
  has(arn: string, owner?: string): boolean {
    const found = this.find(arn);
    return found !== undefined && (owner === undefined || !found.target.accounts || found.target.accounts.includes(owner));
  }

  /** Fails with an S3Error unless the destination exists and keeps versions. */
  async check(arn: string): Promise<void> {
    const refuse = (message: string) => { throw new S3Error('InvalidRequest', message); };
    const destination = this.destination(arn);
    if (!destination) return refuse('Destination bucket must exist.');
    destination.forget();
    try { await destination.describe(); }
    catch (error) {
      if (error instanceof UnsuitableTarget) return refuse('Destination bucket must have versioning enabled.');
      if (error instanceof ResponseError && error.code === 'NoSuchBucket') return refuse('Destination bucket must exist.');
      this.report(new Error(`Replication target ${arn} cannot be used`, { cause: error }));
      return refuse('The destination bucket cannot be reached.');
    }
  }

  /** What still has to be done, for each destination that has got something or still will. */
  progress(): ReplicationProgress[] {
    const { store } = this.options;
    return [...new Set([...this.known(), ...this.destinations.keys()])].map((target) => {
      const [first] = store.documents(jobKind(target), 1);
      return {
        target, waiting: store.documentCount(jobKind(target)), refused: store.documentCount(refusedJobKind(target)),
        lagMs: first ? Math.max(0, Date.now() - Number(first.name) / 1000) : 0, searching: store.documentCount(scanKind(target)) > 0,
      };
    });
  }

  override async stop(): Promise<void> {
    await super.stop();
    for (const { client } of this.servers.values()) client.close();
  }

  private find(arn: string): { readonly target: ReplicationTarget; readonly bucket: string } | undefined {
    const bucket = /^arn:[^:]*:s3:::([^:*/]+)$/u.exec(arn)?.[1];
    if (bucket === undefined) return;
    const { targets } = this.options;
    const [name] = Object.keys(targets).filter((name) => name === arn || name.endsWith('*') && arn.startsWith(name.slice(0, -1)))
      .sort((a, b) => Number(b === arn) - Number(a === arn) || b.length - a.length);
    const target = name === undefined ? undefined : targets[name]!;
    return target && { target, bucket: target.bucket ?? bucket };
  }

  private destination(arn: string): Destination | undefined {
    let destination = this.destinations.get(arn);
    const found = destination ? undefined : this.find(arn);
    if (found) {
      const { client, slots } = this.servers.get(found.target)!;
      this.destinations.set(arn, destination = new Destination(client, slots, found.bucket, this.signal));
    }
    return destination;
  }

  private known(): string[] {
    return [...new Set(kindPrefixes.flatMap((prefix) => this.options.store.documentKinds(prefix).map((kind) => kind.slice(prefix.length))))];
  }

  protected waiting(): string[] {
    const { store } = this.options;
    return this.known().filter((target) => {
      if (!this.has(target)) {
        this.complain(target, new Error(`Object versions wait for ${target}, which is not among the replication targets`), 3_600_000);
        return false;
      }
      return store.documents(jobKind(target), 1).length || store.documents(scanKind(target), 1).length || this.due(target, 1).length;
    });
  }

  /** Refused jobs whose time has come. */
  private due(target: string, limit: number): string[] {
    return this.options.store.documents(refusedJobKind(target), limit).map(({ name }) => name).filter((name) => Number(name) <= Date.now() * 1000);
  }

  /** Reports a problem that may concern many versions, but only once in a while. */
  private complain(target: string, error: Error, everyMs = 60_000): void {
    if ((this.complaints.get(target) ?? -Infinity) > performance.now() - everyMs) return;
    this.complaints.set(target, performance.now());
    this.report(error);
  }

  protected async drain(target: string): Promise<void> {
    /** What is under way, by object. The versions of an object go one after the other. */
    const busy = new Map<string, Promise<void>>();
    // Also after a failure, nobody else may begin before these have ended.
    try { await this.work(target, busy); } finally { await Promise.all(busy.values()); }
  }

  private async work(target: string, busy: Map<string, Promise<void>>): Promise<void> {
    const { store } = this.options;
    const destination = this.destination(target)!;
    /** How often versions have failed while the destination answered. */
    const troubles = new Map<string, number>();
    /** Objects that take a break after a failure, and until when. */
    const resting = new Map<string, number>();
    let progress = 0;
    let failure: { readonly error: unknown } | undefined;
    let failed: { readonly object: string; readonly name: string; readonly job: ReplicationJob; readonly error: unknown }[] = [];
    const refuse = (name: string, job: ReplicationJob, error: unknown) => {
      troubles.delete(name);
      this.complain(target, new Error(`${target} did not accept ${JSON.stringify(job.key)} from bucket ${job.bucket}`, { cause: error }));
      return store.settleReplication(target, name, { status: 'FAILED', retryAt: Date.now() + Math.min(3_600_000, (this.options.retryMs ?? 60_000) * 2 ** job.attempts) });
    };
    const run = async (object: string, name: string, job: ReplicationJob) => {
      let result: ReplicationResult;
      try {
        const versionId = await this.replicate(target, destination, job);
        result = versionId === undefined ? { status: 'DROPPED' } : { status: 'COMPLETED', versionId };
        progress += 1;
        troubles.delete(name);
      } catch (error) {
        if (this.signal.aborted) return;
        if (!mayConcernAll(error)) { await refuse(name, job, error); return; }
        failed.push({ object, name, job, error });
        failure ??= { error };
        return;
      }
      await store.settleReplication(target, name, result);
    };
    for (let failures = 0, reached = 0; ;) {
      for (const name of this.due(target, windowSize)) await store.resumeReplication(target, name);
      for (const [object, until] of resting) if (until <= performance.now()) resting.delete(object);
      const lanes = new Map<string, { readonly name: string; readonly job: ReplicationJob }[]>();
      // Any number of versions of one object can wait for their turn, before the first one of another object.
      for (let after: string | undefined = ''; after !== undefined && !lanes.size;) {
        const waiting = store.documents(jobKind(target), windowSize, after);
        after = waiting.length < windowSize ? undefined : waiting.at(-1)!.name;
        for (const { name, value } of waiting) {
          const job = { id: name, ...JSON.parse(value) as Partial<ReplicationJob> } as ReplicationJob;
          const object = `${job.bucket}/${job.key}`;
          if (busy.has(object) || resting.has(object)) continue;
          const lane = lanes.get(object);
          if (lane) lane.push({ name, job }); else lanes.set(object, [{ name, job }]);
        }
      }
      // Those that have failed before come last, or they would take all the turns.
      const trouble = (jobs: readonly { readonly name: string }[]) => troubles.get(jobs[0]!.name) ?? 0;
      for (const [object, jobs] of [...lanes].sort(([, a], [, b]) => trouble(a) - trouble(b))) {
        await destination.slots.take();
        if (failure || this.signal.aborted) { destination.slots.give(); break; }
        const work = async () => { for (const { name, job } of jobs) if (!failure && !this.signal.aborted) await run(object, name, job); };
        busy.set(object, work().catch((error: unknown) => { failure ??= { error }; }).finally(() => { busy.delete(object); destination.slots.give(); }));
      }
      if (this.signal.aborted) return;
      if (failure) {
        failures = progress > reached ? 1 : failures + 1;
        reached = progress;
        // Connections break now and then. Only what lasts is worth a report.
        if (failures > 1) this.complain(target, new Error(`Replication to ${target} waits`, { cause: (failure as { readonly error: unknown }).error }));
        // What is still under way goes on. A large object can take hours, and the others should not wait for it.
        const versions = failed;
        failed = [];
        destination.forget();
        const answers = versions.length > 0 && await destination.describe().then(() => true, () => false);
        if (this.signal.aborted) continue;
        if (answers) {
          // It is these versions that have a problem. They must not stop the others, however many they are.
          for (const { object, name, job, error } of versions) {
            const count = (troubles.get(name) ?? 0) + 1;
            troubles.set(name, count);
            if (count >= patience || resting.size > windowSize / 2) { await refuse(name, job, error); resting.delete(object); }
            else resting.set(object, performance.now() + Math.min(500, this.options.retryMs ?? 500) * 2 ** count);
          }
        }
        // It may also be too busy for everything but such a small question.
        await this.pause(answers ? Math.min(500, 50 * 2 ** failures) : Math.min(60_000, 500 * 2 ** failures));
        failure = failed[0];
      } else if (!lanes.size && !await this.scan(target)) {
        if (!busy.size && !resting.size) return;
        const next = Math.min(...resting.values());
        await Promise.race([...busy.values(), this.news(target), ...(resting.size ? [this.pause(Math.max(0, next - performance.now()))] : [])]);
      }
    }
  }

  /** Queues some of the versions that were there before their rule. Tells whether there was anything to search. */
  private async scan(target: string): Promise<boolean> {
    const { store } = this.options;
    const [scan] = store.documents(scanKind(target), 1);
    if (!scan) return false;
    const { verify, ...marker } = JSON.parse(scan.value) as ReplicationScan;
    const page = await store.listVersions({ bucket: scan.name, limit: scanSize, ...marker }).catch((error: unknown) => {
      if (isMissing(error)) return { entries: [], truncated: false };
      throw error;
    });
    let versions = page.entries.flatMap(({ item }) => item ? [item] : []);
    let next: ReplicationScan | undefined;
    if (page.truncated && versions.length) {
      const last = versions.at(-1)!;
      // The versions of a key belong together, since the oldest one goes first.
      const start = versions.findIndex(({ key }) => key === last.key);
      next = start > 0 ? { keyMarker: versions[start - 1]!.key } : { keyMarker: last.key, versionIdMarker: last.versionId };
      if (start > 0) versions = versions.slice(0, start);
    }
    // The listing has the newest version of a key first.
    const groups = new Map<string, ObjectVersion[]>();
    for (const version of versions) { const group = groups.get(version.key); if (group) group.unshift(version); else groups.set(version.key, [version]); }
    await store.queueReplication({
      target, bucket: scan.name, versions: [...groups.values()].flat().map(({ key, versionId }) => ({ key, versionId })),
      ...(verify ? { verify } : {}), ...(next ? { next: { ...next, ...(verify ? { verify } : {}) } } : {}),
    });
    return true;
  }

  /** Brings a version to its destination and gives its ID there, or nothing if there is no reason to do so any more. */
  private async replicate(target: string, destination: Destination, job: ReplicationJob): Promise<string | undefined> {
    const { store } = this.options;
    const address = { bucket: job.bucket, key: job.key, versionId: job.versionId };
    const found = await Promise.all([store.getBucket(job.bucket), store.getObject(address)]).catch((error: unknown) => {
      if (!isMissing(error)) throw error;
    });
    const rule = found && replicationRule(...found, target);
    if (!found || !rule) return;
    const [bucket, version] = found;
    if (!this.has(target, bucket.owner)) throw new Error('The account that has the bucket may not use this destination any more');
    const { peer } = await destination.describe();
    let versionId = job.verify ? undefined : version.replication?.[target]?.versionId;
    if (version.deleteMarker) {
      return versionId ?? writtenVersion(await destination.send('DELETE', version.key, { headers: peer ? identityHeaders(version) : {} }));
    }
    // An earlier attempt may have brought it there, and so may the server that it came from.
    if (versionId === undefined && peer && (job.verify || job.attempts || version.replica || version.partCount !== undefined)) {
      versionId = await this.arrived(destination, version);
    }
    if (versionId !== undefined && await this.sendChanges(destination, version, versionId)) return versionId;
    // The server that wrote it has deleted it since, which is not to be undone from here.
    if (version.replica && !job.verify) return;
    if (!peer && !version.isLatest && await this.overtaken(target, version, address.bucket)) {
      throw new Error('The destination already has a newer version, and would take this one for the current one');
    }
    const opened = await store.openObject({ ...address, includeParts: true });
    try {
      // Rules can depend on tags that changed while contacting the destination.
      const current = replicationRule(bucket, opened.info, target);
      if (!current || opened.info.deleteMarker) return;
      return await this.sendVersion(destination, opened, versionHeaders(opened.info, current, peer), address.bucket);
    } finally { await opened.close(); }
  }

  private async arrived(destination: Destination, version: ObjectVersion): Promise<string | undefined> {
    const versionId = replicaId(version);
    try { await destination.send('HEAD', version.key, { query: { versionId } }); return versionId; }
    catch (error) {
      // Sending a version twice does no harm, so without the permission to look it is just sent.
      if (error instanceof ResponseError && error.status >= 400 && error.status < 500 && !mayConcernAll(error)) return;
      throw error;
    }
  }

  /** Other servers put versions in the order of their arrival. */
  private async overtaken(target: string, { key }: ObjectVersion, bucket: string): Promise<boolean> {
    const current = await this.options.store.getObject({ bucket, key });
    return current.replication?.[target]?.versionId !== undefined;
  }

  /** Sends the tags and locks that have changed since the version was written. Fails to do so if the version is not there. */
  private async sendChanges(destination: Destination, version: ObjectVersion, versionId: string): Promise<boolean> {
    for (const [name, at] of Object.entries(version.changed ?? {}) as [ReplicatedAttribute, number][]) {
      const body = attributeXml(version, name);
      if (body === undefined) continue;
      const headers = { [replicaHeaders.changed]: String(at), ...(name === 'retention' ? { 'x-amz-bypass-governance-retention': 'true' } : {}) };
      try { await destination.send('PUT', version.key, { query: { [attributeQueries[name]]: '', versionId }, headers, body }); }
      catch (error) {
        if (error instanceof ResponseError && error.code !== 'NoSuchBucket' && error.status === 404) return false;
        throw error;
      }
    }
    return true;
  }

  private async sendVersion(
    destination: Destination, opened: OpenObject, headers: Record<string, string>, bucket: string,
  ): Promise<string> {
    const { info: version } = opened;
    const { key, size, encryption, checksums, checksumType } = version;
    const dataKey = encryption && await openManagedKey(this.options.keyProvider, encryption, bucket, key);
    if (version.partCount === undefined) {
      const put = (checksum: Record<string, string>) => destination.send('PUT', key, {
        headers: { ...headers, ...digestHeaders(version.etag, encryption), ...checksum }, body: { size, data: opened.read(undefined, dataKey) },
      });
      const checksum = checksumType === 'FULL_OBJECT' ? checksumHeaders(checksums) : {};
      return writtenVersion(await put(checksum).catch((error: unknown) => {
        if (!Object.keys(checksum).length || !refusesArgument(error)) throw error;
        return put({});
      }));
    }
    // With the same parts, the entity tag and the checksum stay the same.
    const parts = snapshotParts(opened.info);
    let [algorithm] = Object.keys(checksums ?? {});
    let known = true;
    const create = () => destination.send('POST', key, { query: { uploads: '' }, headers: {
      ...headers, ...(algorithm ? { 'x-amz-checksum-algorithm': algorithm.toUpperCase(), 'x-amz-checksum-type': checksumType! } : {}),
    } });
    const created = await create().catch((error: unknown) => {
      if (!algorithm || !refusesArgument(error)) throw error;
      algorithm = undefined;
      known = false;
      return create();
    });
    const uploadId = childText(parseXml(created.body, 'InitiateMultipartUploadResult'), 'UploadId', true);
    try {
      const etags = new Map<number, string>();
      const send = async (part: ObjectPart) => {
        const response = await this.persistently(() => destination.send('PUT', key, {
          query: { uploadId, partNumber: String(part.partNumber) }, headers: { ...digestHeaders(part.etag, encryption), ...(known ? checksumHeaders(part.checksums, algorithm) : {}) },
          body: { size: part.size, data: opened.read({ start: part.offset, end: part.offset + part.size }, dataKey) },
        }));
        etags.set(part.partNumber, String(response.headers.etag));
      };
      const remaining = parts.values();
      let failure: { readonly error: unknown } | undefined;
      await Promise.all(Array.from({ length: Math.min(parallelParts, parts.length) }, async () => {
        // All of them have to end before the source is closed.
        for (const part of remaining) if (!failure) await send(part).catch((error: unknown) => { failure ??= { error }; });
      }));
      if (failure) throw (failure as { readonly error: unknown }).error;
      const list = parts.map(({ partNumber, checksums: values }) => xmlWrap('Part', xmlElement('PartNumber', partNumber) + xmlElement('ETag', etags.get(partNumber)!) +
        (algorithm ? xmlOptional('Checksum' + algorithm.toUpperCase(), values?.[algorithm as ChecksumAlgorithm]) : ''))).join('');
      const completed = await destination.send('POST', key, {
        query: { uploadId }, headers: algorithm && checksumType === 'FULL_OBJECT' ? checksumHeaders(checksums) : {},
        body: xmlDocument('CompleteMultipartUpload', list),
      });
      // S3 may report a failure after it has started to answer with a success.
      if (parseXml(completed.body, ['CompleteMultipartUploadResult', 'Error']).name === 'Error') throw ResponseError.from({ ...completed, status: 500 });
      return writtenVersion(completed);
    } catch (error) {
      // Also when the service stops, since nobody would remember the upload.
      await destination.send('DELETE', key, { query: { uploadId } }, AbortSignal.timeout(abortMs)).catch(() => {});
      throw error;
    }
  }

  /** Repeats a part after a broken connection, since starting the whole object again could take hours. */
  private async persistently<T>(action: () => Promise<T>): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      try { return await action(); }
      catch (error) {
        const temporary = error instanceof ConnectionError || error instanceof ResponseError && (error.status >= 500 || error.status === 429);
        if (!temporary || attempt >= partAttempts || this.signal.aborted) throw error;
        await this.pause(Math.min(60_000, 500 * 2 ** attempt));
      }
    }
  }
}
