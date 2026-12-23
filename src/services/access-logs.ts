import { randomBytes } from 'node:crypto';
import { createWriteKey } from '../http/encryption.js';
import { acceptsLogs, type LoggingConfiguration } from '../http/logging-config.js';
import type { BucketEncryption } from '../http/encryption.js';
import type { ObjectEvent, RequestRecord, S3ServerOptions } from '../http/options.js';
import { createAccount, defaultAccountId } from '../iam/static.js';
import { objectBody } from '../protocol/body.js';
import { S3Error } from '../protocol/errors.js';
import { changeOrigin } from '../storage/notifications.js';
import type { BucketInfo, ObjectStore } from '../storage/types.js';
import { Schedule } from './schedule.js';

/** Settings of the access log writer. Use the same accounts, region and keys as for the server. */
export interface AccessLogWriterOptions extends Pick<S3ServerOptions, 'accounts' | 'defaultAccount' | 'eventTargets' | 'keyProvider' | 'region'> {
  readonly store: ObjectStore;
  /** How often collected lines become log objects. Five minutes by default. */
  readonly intervalMs?: number;
  readonly onEvent?: (event: ObjectEvent) => void;
  readonly onError?: (error: unknown) => void;
}

const maximumBytes = 4 * 1024 ** 2;
const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const operations: Readonly<Record<string, string>> = {
  GetObject: 'REST.GET.OBJECT', HeadObject: 'REST.HEAD.OBJECT', PutObject: 'REST.PUT.OBJECT', PostObject: 'REST.POST.OBJECT', DeleteObject: 'REST.DELETE.OBJECT',
  CopyObject: 'REST.COPY.OBJECT', DeleteObjects: 'REST.POST.MULTI_OBJECT_DELETE', CreateMultipartUpload: 'REST.POST.UPLOADS', UploadPart: 'REST.PUT.PART',
  UploadPartCopy: 'REST.COPY.PART', CompleteMultipartUpload: 'REST.POST.UPLOAD', AbortMultipartUpload: 'REST.DELETE.UPLOAD', ListParts: 'REST.GET.UPLOAD',
  ListMultipartUploads: 'REST.GET.UPLOADS', ListObjects: 'REST.GET.BUCKET', ListObjectsV2: 'REST.GET.BUCKET', HeadBucket: 'REST.HEAD.BUCKET',
  CreateBucket: 'REST.PUT.BUCKET', DeleteBucket: 'REST.DELETE.BUCKET', ListObjectVersions: 'REST.GET.BUCKETVERSIONS', PreflightRequest: 'REST.OPTIONS.PREFLIGHT',
  RestoreObject: 'REST.POST.RESTORE', GetObjectAttributes: 'REST.GET.OBJECT_ATTRIBUTES', WebsiteGet: 'WEBSITE.GET.OBJECT',
};

function operationName({ operation, method }: RequestRecord): string {
  const known = operations[operation];
  if (known) return known;
  const resource = operation.replace(/^(?:Get|Put|Delete|List)/u, '').replace(/^Bucket|Configurations?$/gu, '');
  return `REST.${method}.${resource.replace(/([a-z])([A-Z])/gu, '$1_$2').toUpperCase() || 'UNKNOWN'}`;
}

const quoted = (value: string | undefined) => value === undefined ? '"-"' : `"${value.replace(/["\\\u0000-\u001F]/gu, (character) => '\\x' + character.charCodeAt(0).toString(16).padStart(2, '0'))}"`;
const encodedKey = (key: string) => key.split('/').map((part) => encodeURIComponent(encodeURIComponent(part))).join('/');
const two = (value: number) => String(value).padStart(2, '0');

/** One line in the format of S3 server access logs. */
export function accessLogLine(record: RequestRecord, operation = operationName(record)): string {
  const at = new Date(record.startedAt);
  const time = `[${two(at.getUTCDate())}/${months[at.getUTCMonth()]}/${at.getUTCFullYear()}:${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())} +0000]`;
  const { principal } = record;
  const requester = !principal ? '-' : principal.type === 'root' ? principal.account!.canonicalId : principal.arn;
  return [
    record.bucketOwner ?? '-', record.bucket ?? '-', time, record.remoteAddress || '-', requester, record.requestId, operation,
    record.key === undefined ? '-' : encodedKey(record.key), quoted(`${record.method} ${record.target} HTTP/1.1`), record.status, record.errorCode ?? '-',
    record.bytesSent || '-', record.objectSize ?? '-', Math.round(record.durationMs), Math.round(record.turnaroundMs) || '-', quoted(record.referer),
    quoted(record.userAgent), record.versionId === undefined || record.versionId === 'null' ? '-' : record.versionId, record.hostId,
    record.signatureVersion === undefined ? '-' : record.signatureVersion === 'AWS' ? 'SigV2' : 'SigV4', record.cipher ?? '-',
    record.authenticationType === undefined ? '-' : record.authenticationType === 'REST-HEADER' ? 'AuthHeader' : 'QueryString', record.host ?? '-',
    record.tlsVersion ?? '-', '-', record.aclRequired ? 'Yes' : '-',
  ].join(' ') + '\n';
}

interface Batch { readonly configuration: LoggingConfiguration; lines: string[]; bytes: number; readonly startedAt: number }

/** Collects access log lines and delivers them to the buckets that asked for them. */
export class AccessLogWriter {
  private readonly batches = new Map<string, Batch>();
  private readonly schedule: Schedule;
  private readonly flights = new Set<Promise<void>>();

  constructor(private readonly options: AccessLogWriterOptions) {
    this.schedule = new Schedule(() => this.flush(), options.intervalMs ?? 300_000, options.onError);
  }

  start(): void { this.schedule.start(); }

  async stop(): Promise<void> {
    await this.schedule.stop();
    await Promise.allSettled([...this.flights]);
    await this.flush();
  }

  record(record: RequestRecord): void {
    if (record.bucket === undefined) return;
    this.queue(record.bucket, record);
    // Like S3, a batch deletion also gets a line for each object, and a copy one in the logs of its source.
    for (const { role, size, ...object } of record.related ?? []) {
      const { versionId: _version, errorCode: _code, objectSize: _size, ...request } = record;
      this.queue(object.bucket, { ...request, ...object, ...(size === undefined ? {} : { objectSize: size }), bytesSent: 0 },
        role === 'deletion' ? 'BATCH.DELETE.OBJECT' : 'REST.COPY.OBJECT_GET');
    }
  }

  private queue(bucket: string, record: RequestRecord, operation?: string): void {
    const flight = this.add(bucket, record, operation).catch((error: unknown) => this.options.onError?.(error)).finally(() => this.flights.delete(flight));
    this.flights.add(flight);
  }

  private async bucket(name: string): Promise<BucketInfo | undefined> {
    try { return await this.options.store.getBucket(name); }
    catch (error) {
      if (error instanceof S3Error && error.code === 'NoSuchBucket') return;
      throw error;
    }
  }

  private async add(name: string, record: RequestRecord, operation?: string): Promise<void> {
    const bucket = await this.bucket(name);
    const configuration = bucket?.configuration.logging as LoggingConfiguration | undefined;
    if (!bucket || !configuration) return;
    // A request that failed to authenticate was refused before anyone looked at the bucket.
    const line = accessLogLine({ ...record, bucketOwner: bucket.owner }, operation);
    let batch = this.batches.get(name);
    if (batch && JSON.stringify(batch.configuration) !== JSON.stringify(configuration)) {
      this.batches.delete(name);
      await this.deliver(name, batch);
      batch = undefined;
    }
    if (!batch) this.batches.set(name, batch = { configuration, lines: [], bytes: 0, startedAt: record.startedAt });
    batch.lines.push(line);
    batch.bytes += line.length;
    if (batch.bytes < maximumBytes) return;
    this.batches.delete(name);
    await this.deliver(name, batch);
  }

  /** Delivers everything collected so far. */
  async flush(): Promise<void> {
    const batches = [...this.batches];
    this.batches.clear();
    for (const [name, batch] of batches) {
      try { await this.deliver(name, batch); } catch (error) { this.options.onError?.(error); }
    }
  }

  private async deliver(source: string, { configuration, lines, startedAt }: Batch): Promise<void> {
    const { store, region, keyProvider } = this.options;
    const [sourceBucket, target] = [await this.bucket(source), await this.bucket(configuration.bucket)];
    if (!sourceBucket || !target) return;
    const account = this.options.accounts?.byCanonicalId(sourceBucket.owner) ?? this.options.defaultAccount ?? createAccount({ id: defaultAccountId });
    const at = new Date(configuration.partitioned === 'EventTime' ? startedAt : Date.now());
    const [year, month, day] = [at.getUTCFullYear(), two(at.getUTCMonth() + 1), two(at.getUTCDate())];
    const folder = configuration.partitioned ? `${account.id}/${region}/${source}/${year}/${month}/${day}/` : '';
    const key = `${configuration.prefix}${folder}${year}-${month}-${day}-${two(at.getUTCHours())}-${two(at.getUTCMinutes())}-${two(at.getUTCSeconds())}-${
      randomBytes(8).toString('hex').toUpperCase()}`;
    if (!acceptsLogs(target, sourceBucket, account.id, key)) return;
    const encryption = target.configuration.encryption as BucketEncryption | undefined;
    const writeKey = await createWriteKey({ settings: { region, account, ...(keyProvider ? { keyProvider } : {}) } }, encryption ? { managed: encryption } : undefined, target.name, key);
    const stored = await store.putObject({ bucket: target.name, key, owner: target.owner, metadata: { contentType: 'text/plain', userMetadata: {} }, ...writeKey,
      ...changeOrigin(target, this.options.eventTargets, ['ObjectCreated:Put']) }, objectBody(lines.join('')));
    this.options.onEvent?.({ name: 'ObjectCreated:Put', bucket: target.name, key, versionId: stored.versionId, size: stored.size, etag: stored.etag, at: Date.now() });
  }
}
