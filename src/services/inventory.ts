import { createHash, randomUUID } from 'node:crypto';
import { pipeline, Readable } from 'node:stream';
import { createGzip } from 'node:zlib';
import { deliver, findBucket, owningAccount, type DeliveryOptions } from './deliveries.js';
import type { DocumentStore } from './documents.js';
import { parquetFile, parquetSchema, type ParquetColumn, type ParquetValue } from './parquet.js';
import { Schedule } from './schedule.js';
import { effectiveOwnership } from '../http/bucket-access.js';
import { inventorySetting, type InventoryConfiguration } from '../http/inventory-config.js';
import { bucketLifecycle, currentExpiration } from '../http/lifecycle-rules.js';
import { listedSettings } from '../http/listed-settings.js';
import { serviceDecision } from '../http/service-access.js';
import { privateAcl } from '../iam/acl.js';
import { objectBody } from '../protocol/body.js';
import { S3Error } from '../protocol/errors.js';
import { listingEncode } from '../protocol/request.js';
import { replicationStatus } from '../storage/replication.js';
import type { BucketInfo, ObjectVersion } from '../storage/types.js';

/** Settings of the inventory worker. */
export interface InventoryWorkerOptions extends DeliveryOptions {
  readonly store: DocumentStore;
  /** How often to look for reports that are due. Five minutes by default. */
  readonly intervalMs?: number;
  /** Rows of a file, rounded up to full thousands. One million by default. */
  readonly rowsPerFile?: number;
  readonly onError?: (error: unknown) => void;
}

/** A report that was written. */
export interface InventoryReport {
  readonly bucket: string;
  readonly id: string;
  /** The key of the manifest in the destination bucket. */
  readonly manifest: string;
  readonly files: number;
  readonly rows: number;
}

const service = 's3.amazonaws.com';
const stateKind = 'inventory';
const pageRows = 1000;
const dayMs = 86_400_000;

interface Column extends ParquetColumn {
  /** The name in a CSV file and in the configuration. */
  readonly field: string;
  readonly value: (version: ObjectVersion, bucket: BucketInfo) => ParquetValue;
}

const encryptionNames = { AES256: 'SSE-S3', 'aws:kms': 'SSE-KMS', 'aws:kms:dsse': 'DSSE-KMS', 'SSE-C': 'SSE-C' } as const;

function accessControlList({ acl, owner }: ObjectVersion, bucket: BucketInfo): string {
  const { grants } = effectiveOwnership(bucket) === 'BucketOwnerEnforced' ? privateAcl(bucket.owner) : acl ?? privateAcl(owner);
  return Buffer.from(JSON.stringify({
    version: '2022-11-10', status: 'AVAILABLE',
    grants: grants.map(({ grantee, permission }) => ({ ...(grantee.type === 'Group' ? { uri: grantee.uri } : { canonicalId: grantee.id }), type: grantee.type, permission })),
  })).toString('base64');
}

function expirationDate(version: ObjectVersion, bucket: BucketInfo): number | undefined {
  const configuration = bucketLifecycle(bucket);
  return configuration && version.isLatest ? currentExpiration(configuration, version)?.at : undefined;
}

const identity: readonly Column[] = [
  { field: 'Bucket', name: 'bucket', type: 'string', required: true, value: (_version, bucket) => bucket.name },
  { field: 'Key', name: 'key', type: 'string', required: true, value: ({ key }) => key },
];
const versioned: readonly Column[] = [
  { field: 'VersionId', name: 'version_id', type: 'string', value: ({ versionId }) => versionId === 'null' ? undefined : versionId },
  { field: 'IsLatest', name: 'is_latest', type: 'boolean', value: ({ isLatest }) => isLatest },
  { field: 'IsDeleteMarker', name: 'is_delete_marker', type: 'boolean', value: ({ deleteMarker }) => deleteMarker },
];
/** Delete markers only have a time and an owner. */
const ofData = (value: Column['value']): Column['value'] => (version, bucket) => version.deleteMarker ? undefined : value(version, bucket);
const optional: readonly Column[] = [
  { field: 'Size', name: 'size', type: 'integer', value: ofData(({ size }) => size) },
  { field: 'LastModifiedDate', name: 'last_modified_date', type: 'time', value: ({ lastModified }) => lastModified },
  { field: 'ETag', name: 'e_tag', type: 'string', value: ofData(({ etag }) => etag) },
  { field: 'StorageClass', name: 'storage_class', type: 'string', value: ofData(({ storageClass }) => storageClass) },
  { field: 'IsMultipartUploaded', name: 'is_multipart_uploaded', type: 'boolean', value: ofData(({ partCount }) => partCount !== undefined) },
  { field: 'ReplicationStatus', name: 'replication_status', type: 'string', value: replicationStatus },
  { field: 'EncryptionStatus', name: 'encryption_status', type: 'string', value: ofData(({ encryption }) => encryption ? encryptionNames[encryption.algorithm] : 'NOT-SSE') },
  { field: 'ObjectLockRetainUntilDate', name: 'object_lock_retain_until_date', type: 'time', value: ({ retention }) => retention?.until },
  { field: 'ObjectLockMode', name: 'object_lock_mode', type: 'string', value: ({ retention }) => retention?.mode },
  { field: 'ObjectLockLegalHoldStatus', name: 'object_lock_legal_hold_status', type: 'string', value: ofData(({ legalHold }) => legalHold ? 'On' : 'Off') },
  // The data never moves, so such an object always stays in the first tier.
  { field: 'IntelligentTieringAccessTier', name: 'intelligent_tiering_access_tier', type: 'string', value: ofData(({ storageClass }) => storageClass === 'INTELLIGENT_TIERING' ? 'FREQUENT' : undefined) },
  { field: 'BucketKeyStatus', name: 'bucket_key_status', type: 'string', value: ofData(({ encryption }) => encryption?.algorithm !== 'aws:kms' ? undefined : encryption.bucketKey ? 'ENABLED' : 'DISABLED') },
  { field: 'ChecksumAlgorithm', name: 'checksum_algorithm', type: 'string', value: ({ checksums }) => Object.keys(checksums ?? {}).join(' ').toUpperCase() || undefined },
  { field: 'ObjectAccessControlList', name: 'object_access_control_list', type: 'string', value: ofData(accessControlList) },
  { field: 'ObjectOwner', name: 'object_owner', type: 'string', value: ({ owner }) => owner },
  { field: 'LifecycleExpirationDate', name: 'lifecycle_expiration_date', type: 'time', value: ofData(expirationDate) },
];

const reportColumns = ({ versions, fields }: InventoryConfiguration): Column[] =>
  [...identity, ...(versions === 'All' ? versioned : []), ...optional.filter(({ field }) => fields.includes(field))];

function csvValue({ field, type }: Column, value: ParquetValue): string {
  const text = value === undefined ? '' : field === 'Key' ? listingEncode(String(value)) : type === 'time' ? new Date(Number(value)).toISOString() : String(value);
  return `"${text.replaceAll('"', '""')}"`;
}

/** The number of the day or week that a time belongs to. Weeks begin on Sunday, and the first day of 1970 was a Thursday. */
const period = (at: number, frequency: InventoryConfiguration['frequency']) => {
  const day = Math.floor(at / dayMs);
  return frequency === 'Daily' ? day : Math.floor((day + 4) / 7);
};

interface State { readonly at: number; readonly configuration: InventoryConfiguration }
interface Rows { readonly page: () => Promise<readonly ObjectVersion[] | undefined> }

/** Writes the inventories that buckets ask for: lists of their objects, as files in another bucket. */
export class InventoryWorker {
  private readonly schedule: Schedule;
  /** Why a report was refused the last time, so that the same reason is only told once. */
  private readonly refusals = new Map<string, string>();
  private stopping = false;

  constructor(private readonly options: InventoryWorkerOptions) {
    this.schedule = new Schedule(() => this.run(), options.intervalMs ?? 300_000, options.onError);
  }

  start(): void { this.schedule.start(Math.min(this.options.intervalMs ?? 300_000, 10_000)); }

  async stop(): Promise<void> {
    this.stopping = true;
    await this.schedule.stop();
  }

  /** Writes every report that is due: once per day or week, and right away for a new or changed configuration. */
  async run(now = Date.now()): Promise<InventoryReport[]> {
    const { store, onError } = this.options;
    // With several processes on one directory, a single one does this.
    const claim = store.claim(stateKind);
    if (!claim) return [];
    try {
      const states = new Map(store.documents(stateKind).map(({ name, value }) => [name, JSON.parse(value) as State]));
      const reports: InventoryReport[] = [];
      for (const bucket of await store.listBuckets({})) {
        for (const [id, configuration] of listedSettings<InventoryConfiguration>(bucket, inventorySetting)) {
          const name = `${bucket.name}/${id}`;
          const state = states.get(name);
          states.delete(name);
          if (this.stopping || !configuration.enabled || state && period(state.at, configuration.frequency) >= period(now, configuration.frequency) &&
            JSON.stringify(state.configuration) === JSON.stringify(configuration)) continue;
          try {
            reports.push(await this.write(bucket, id, configuration, now));
            await store.putDocument(stateKind, name, JSON.stringify({ at: now, configuration } satisfies State));
            this.refusals.delete(name);
          } catch (error) {
            const reason = String(error);
            if (this.stopping || this.refusals.get(name) === reason) continue;
            this.refusals.set(name, reason);
            onError?.(new Error(`The inventory ${id} of the bucket ${bucket.name} could not be written. It is tried again until it can.`, { cause: error }));
          }
        }
      }
      // What is left belongs to configurations that are gone.
      if (!this.stopping) for (const name of states.keys()) { await store.deleteDocument(stateKind, name); this.refusals.delete(name); }
      return reports;
    } finally { claim.release(); }
  }

  /** The bucket that a report goes to, once it is clear that its owner wants it there. */
  private async destination(source: BucketInfo, { destination: { bucket, account, encryption } }: InventoryConfiguration, folder: string, key: string): Promise<BucketInfo> {
    const target = await findBucket(this.options.store, bucket);
    if (!target) throw new S3Error('InvalidS3DestinationBucket', `The destination bucket ${bucket} does not exist`);
    if (account !== undefined && owningAccount(this.options, target).id !== account) throw new S3Error('InvalidS3DestinationBucket', `The destination bucket ${bucket} belongs to another account than ${account}`);
    const decision = serviceDecision(service, target, source, owningAccount(this.options, source).id, key, {
      's3:x-amz-acl': 'bucket-owner-full-control', 's3:x-amz-server-side-encryption': encryption?.algorithm,
      's3:x-amz-server-side-encryption-aws-kms-key-id': encryption?.algorithm === 'aws:kms' ? encryption.keyId : undefined,
    });
    // The name of the file is new each time. With it, every attempt would look like another failure.
    if (decision !== 'allow') throw new S3Error('AccessDenied', `The policy of the bucket ${bucket} does not allow ${service} to do s3:PutObject for every file below ${folder}`);
    return target;
  }

  /** Goes through the bucket page by page. */
  private rows(bucket: BucketInfo, { versions, prefix = '' }: InventoryConfiguration): Rows {
    const { store } = this.options;
    let last: ObjectVersion | undefined;
    let done = false;
    return {
      page: async () => {
        if (done) return;
        if (this.stopping) throw new Error('The server is stopping');
        const page = versions === 'All'
          ? await store.listVersions({ bucket: bucket.name, prefix, limit: pageRows, ...(last ? { keyMarker: last.key, versionIdMarker: last.versionId } : {}) })
          : await store.listObjects({ bucket: bucket.name, prefix, limit: pageRows, ...(last ? { after: last.key } : {}) });
        const items = page.entries.flatMap(({ item }) => item ? [item] : []);
        last = items.at(-1);
        done = !page.truncated || !last;
        return items;
      },
    };
  }

  /** Removes what there is of a report that failed. Each new attempt writes files with new names, so they would pile up. */
  private async discard(bucket: string, written: readonly ObjectVersion[]): Promise<void> {
    for (const { key, versionId, owner } of written) {
      // Files that a lock protects stay, and so does everything if the store itself is what failed.
      await this.options.store.deleteObject({ bucket, key, versionId, owner }).catch(() => {});
    }
  }

  private async write(bucket: BucketInfo, id: string, configuration: InventoryConfiguration, now: number): Promise<InventoryReport> {
    const { destination: { format, prefix, encryption }, destination } = configuration;
    const folder = `${prefix === undefined ? '' : prefix + '/'}${bucket.name}/${id}/`;
    const stamp = new Date(now).toISOString().slice(0, 16).replace(':', '-');
    const manifest = `${folder}${stamp}Z/manifest.json`;
    const checksum = `${folder}${stamp}Z/manifest.checksum`;
    const symlinks = `${folder}hive/dt=${stamp.replace('T', '-')}/symlink.txt`;
    const dataFile = () => `${folder}data/${randomUUID()}.${format === 'CSV' ? 'csv.gz' : 'parquet'}`;
    const written: ObjectVersion[] = [];
    const put = async (key: string, contentType: string, body: ReturnType<typeof objectBody>) => {
      const target = await this.destination(bucket, configuration, folder, key);
      const stored = await deliver(this.options, { source: bucket, target, key, contentType, ...(encryption ? { encryption } : {}) }, body);
      written.push(stored);
      return stored;
    };
    // Before the bucket is read at all.
    for (const key of [dataFile(), symlinks, manifest, checksum]) await this.destination(bucket, configuration, folder, key);
    const columns = reportColumns(configuration);
    const rows = this.rows(bucket, configuration);
    const pages = Math.ceil((this.options.rowsPerFile ?? 1_000_000) / pageRows);
    const files: { key: string; size: number; MD5checksum: string }[] = [];
    let count = 0;
    let page = await rows.page();
    const batches = async function* () {
      for (let index = 0; page && index < pages; index += 1) {
        count += page.length;
        yield page.map((version) => columns.map(({ value }) => value(version, bucket)));
        page = await rows.page();
      }
    };
    const root = 's3.inventory';
    const writeFile = async () => {
      const key = dataFile();
      const lines = async function* () {
        for await (const batch of batches()) yield batch.map((row) => row.map((value, index) => csvValue(columns[index]!, value)).join(',') + '\n').join('');
      };
      // A failure of the source reaches the reader of the stream too.
      const body = objectBody(format === 'CSV' ? pipeline(Readable.from(lines()), createGzip(), () => {}) : parquetFile(root, columns, batches()));
      const { size } = await put(key, format === 'CSV' ? 'application/x-gzip' : 'application/vnd.apache.parquet', body);
      files.push({ key, size, MD5checksum: body.digests().md5 });
    };
    const manifestText = () => JSON.stringify({
      sourceBucket: bucket.name, destinationBucket: 'arn:aws:s3:::' + destination.bucket, version: '2016-11-30', creationTimestamp: String(now), fileFormat: format,
      fileSchema: format === 'CSV' ? columns.map(({ field }) => field).join(', ') : parquetSchema(root, columns), files,
    }, null, 2);
    try {
      do await writeFile(); while (page);
      await put(symlinks, 'text/plain', objectBody(files.map(({ key }) => `s3://${destination.bucket}/${key}`).join('\n') + '\n'));
      const text = manifestText();
      await put(manifest, 'application/json', objectBody(text));
      // Whoever waits for a report looks for the checksum, so it comes last.
      await put(checksum, 'text/plain', objectBody(createHash('md5').update(text).digest('hex')));
    } catch (error) {
      await this.discard(destination.bucket, written);
      throw error;
    }
    return { bucket: bucket.name, id, manifest, files: files.length, rows: count };
  }
}
