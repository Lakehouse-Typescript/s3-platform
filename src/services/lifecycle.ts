import { isDeepStrictEqual } from 'node:util';
import type { ObjectEvent } from '../http/options.js';
import {
  bucketLifecycle, currentExpiration, dueAfter, matchesFilter, tooSmall, uploadExpiration, type LifecycleConfiguration, type LifecycleRule,
} from '../http/lifecycle-rules.js';
import { S3Error } from '../protocol/errors.js';
import { changeOrigin, type EventTargets } from '../storage/notifications.js';
import { awaitsReplication } from '../storage/replication.js';
import type { BucketInfo, DeleteObjectInput, ObjectStore, ObjectVersion } from '../storage/types.js';
import { Schedule } from './schedule.js';

/** Settings of the lifecycle worker. */
export interface LifecycleWorkerOptions {
  readonly store: ObjectStore;
  /** How often to look for work. One hour by default. */
  readonly intervalMs?: number;
  /** Length of a lifecycle day. Shorten it only to test rules. */
  readonly dayMs?: number;
  /** The destinations of bucket notifications. Without them, the changes of this worker cause none. */
  readonly eventTargets?: EventTargets;
  readonly onEvent?: (event: ObjectEvent) => void;
  readonly onError?: (error: unknown) => void;
}

/** What one run of the lifecycle worker did. */
export interface LifecycleReport { expired: number; transitioned: number; abortedUploads: number }

/** From warm to cold. Objects only ever move towards the end of this list. */
const temperature = ['STANDARD', 'REDUCED_REDUNDANCY', 'STANDARD_IA', 'INTELLIGENT_TIERING', 'ONEZONE_IA', 'GLACIER_IR', 'GLACIER', 'DEEP_ARCHIVE'];
const batchSize = 500;

/** The owner has changed the rules in the meantime. */
class OutdatedRules extends Error {}

interface Pending { readonly input: DeleteObjectInput; readonly marker: boolean }

/** Applies the lifecycle rules of every bucket: expirations, transitions and abandoned uploads. */
export class LifecycleWorker {
  private readonly schedule: Schedule;
  private stopping = false;

  constructor(private readonly options: LifecycleWorkerOptions) {
    this.schedule = new Schedule(() => this.run(), options.intervalMs ?? 3_600_000, options.onError);
  }

  start(): void { this.schedule.start(Math.min(this.options.intervalMs ?? 3_600_000, 10_000)); }

  async stop(): Promise<void> {
    this.stopping = true;
    await this.schedule.stop();
  }

  /** Goes through all buckets once. */
  async run(now = Date.now()): Promise<LifecycleReport> {
    const report: LifecycleReport = { expired: 0, transitioned: 0, abortedUploads: 0 };
    for (const { name } of await this.options.store.listBuckets({})) {
      if (this.stopping) break;
      try {
        // A run can take long. The rules may have changed since it began.
        const bucket = await this.options.store.getBucket(name);
        const configuration = bucketLifecycle(bucket);
        if (!configuration) continue;
        await this.applyToObjects(bucket, configuration, now, report);
        await this.abortUploads(bucket, configuration, now, report);
      } catch (error) {
        if (!(error instanceof OutdatedRules || error instanceof S3Error && error.code === 'NoSuchBucket')) this.options.onError?.(error);
      }
    }
    return report;
  }

  /** Ends the work on a bucket whose rules are not the same any more. The next run follows the new ones. */
  private async confirm(bucket: BucketInfo): Promise<void> {
    const current = await this.options.store.getBucket(bucket.name);
    const same = current.createdAt === bucket.createdAt && current.versioning === bucket.versioning && isDeepStrictEqual(bucketLifecycle(current), bucketLifecycle(bucket));
    if (!same) throw new OutdatedRules();
  }

  private async applyToObjects(bucket: BucketInfo, configuration: LifecycleConfiguration, now: number, report: LifecycleReport): Promise<void> {
    const rules = configuration.rules.filter((rule) => rule.enabled);
    if (!rules.some((rule) => rule.expiration || rule.transitions || rule.noncurrentExpiration || rule.noncurrentTransitions)) return;
    let pending: Pending[] = [];
    let marker: { keyMarker?: string; versionIdMarker?: string } = {};
    // Versions of a key arrive together, newest first.
    let newer: ObjectVersion | undefined;
    let position = 0;
    const flush = async () => {
      if (pending.length) { await this.confirm(bucket); await this.remove(bucket, pending, report); }
      pending = [];
    };
    const expire = (version: ObjectVersion, permanent: boolean) => pending.push({
      marker: !permanent && bucket.versioning !== undefined,
      input: {
        bucket: bucket.name, key: version.key, owner: bucket.owner, replicate: false,
        ...changeOrigin(bucket, this.options.eventTargets, ['LifecycleExpiration']), ...(permanent ? { versionId: version.versionId }
          // The object may have been replaced since it was listed.
          : { conditions: { ifMatch: version.etag, ifLastModified: version.lastModified } }),
      },
    });
    for (;;) {
      const page = await this.options.store.listVersions({ bucket: bucket.name, limit: 1000, ...marker });
      await this.confirm(bucket);
      const versions = page.entries.flatMap(({ item }) => item ? [item] : []);
      for (let index = 0; index < versions.length; index += 1) {
        const version = versions[index]!;
        if (newer?.key !== version.key) { newer = undefined; position = 0; } else position += 1;
        if (awaitsReplication(version)) {
          // Another server still needs it as it is.
        } else if (version.isLatest) {
          if (version.deleteMarker) {
            // Whether a delete marker stands alone may only become clear on the next page.
            const next = versions[index + 1] ?? (page.truncated ? (await this.options.store.listVersions({
              bucket: bucket.name, limit: 1, keyMarker: version.key, versionIdMarker: version.versionId,
            })).entries[0]?.item : undefined);
            if (next?.key !== version.key && this.markerExpired(rules, version, now)) expire(version, true);
          } else {
            const expiration = currentExpiration(configuration, version, this.options.dayMs);
            if (expiration && expiration.at <= now) expire(version, false);
            else await this.transition(bucket, version, configuration, version.lastModified, 0, now, report);
          }
        } else if (newer) {
          if (this.noncurrentExpired(rules, version, newer.lastModified, position, now)) expire(version, true);
          else if (!version.deleteMarker) await this.transition(bucket, version, configuration, newer.lastModified, position, now, report);
        }
        newer = version;
        if (pending.length >= batchSize) await flush();
      }
      const last = versions.at(-1);
      if (!page.truncated || !last || this.stopping) break;
      marker = { keyMarker: last.key, versionIdMarker: last.versionId };
    }
    await flush();
  }

  private markerExpired(rules: readonly LifecycleRule[], marker: ObjectVersion, now: number): boolean {
    return rules.some(({ expiration, filter }) => {
      if (!expiration || !matchesFilter(filter, marker)) return false;
      if (expiration.deleteMarkers !== undefined) return expiration.deleteMarkers;
      return (expiration.date ?? dueAfter(marker.lastModified, expiration.days!, this.options.dayMs)) <= now;
    });
  }

  private noncurrentExpired(rules: readonly LifecycleRule[], version: ObjectVersion, since: number, position: number, now: number): boolean {
    return rules.some(({ noncurrentExpiration: rule, filter }) => rule !== undefined && matchesFilter(filter, version) &&
      position > (rule.newerVersions ?? 0) && dueAfter(since, rule.days, this.options.dayMs) <= now);
  }

  private async transition(
    bucket: BucketInfo, version: ObjectVersion, configuration: LifecycleConfiguration, since: number, position: number, now: number, report: LifecycleReport,
  ): Promise<void> {
    let target = temperature.indexOf(version.storageClass);
    for (const rule of configuration.rules) {
      if (!rule.enabled || !matchesFilter(rule.filter, version)) continue;
      const classes = version.isLatest
        ? (rule.transitions ?? []).filter(({ days, date }) => (date ?? dueAfter(since, days!, this.options.dayMs)) <= now)
        : (rule.noncurrentTransitions ?? []).filter(({ days, newerVersions = 0 }) => position > newerVersions && dueAfter(since, days, this.options.dayMs) <= now);
      for (const { storageClass } of classes) if (!tooSmall(configuration, rule, version.size, storageClass)) target = Math.max(target, temperature.indexOf(storageClass));
    }
    const storageClass = temperature[target];
    if (storageClass === undefined || storageClass === version.storageClass) return;
    const origin = changeOrigin(bucket, this.options.eventTargets, ['LifecycleTransition']);
    try { await this.options.store.updateObject({ bucket: bucket.name, key: version.key, versionId: version.versionId }, { storageClass }, origin); }
    catch (error) {
      if (error instanceof S3Error && error.status === 404) return;
      throw error;
    }
    report.transitioned += 1;
    this.emit('LifecycleTransition', bucket, version.key, version.versionId, version);
  }

  private async remove(bucket: BucketInfo, pending: readonly Pending[], report: LifecycleReport): Promise<void> {
    const results = await this.options.store.deleteObjects(pending.map(({ input }) => input));
    results.forEach((result, index) => {
      const { input, marker } = pending[index]!;
      if (result instanceof Error) {
        // Locked versions stay, and an object that changed in the meantime is judged again on the next run.
        if (!(result instanceof S3Error)) this.options.onError?.(result);
        return;
      }
      if (!result.changed) return;
      report.expired += 1;
      this.emit(marker ? 'LifecycleExpiration:DeleteMarkerCreated' : 'LifecycleExpiration:Delete', bucket, input.key, result.versionId);
    });
  }

  private async abortUploads(bucket: BucketInfo, configuration: LifecycleConfiguration, now: number, report: LifecycleReport): Promise<void> {
    if (!configuration.rules.some((rule) => rule.enabled && rule.abortUploadsAfterDays !== undefined)) return;
    let marker: { keyMarker?: string; uploadIdMarker?: string } = {};
    for (;;) {
      const page = await this.options.store.listUploads({ bucket: bucket.name, limit: 1000, ...marker });
      await this.confirm(bucket);
      const uploads = page.entries.flatMap(({ item }) => item ? [item] : []);
      for (const { key, uploadId, initiatedAt } of uploads) {
        const expiration = uploadExpiration(configuration, { key, initiatedAt }, this.options.dayMs);
        if (!expiration || expiration.at > now) continue;
        try { await this.options.store.abortUpload({ bucket: bucket.name, key, uploadId }); report.abortedUploads += 1; }
        catch (error) { if (!(error instanceof S3Error && error.code === 'NoSuchUpload')) throw error; }
      }
      const last = uploads.at(-1);
      if (!page.truncated || !last || this.stopping) return;
      marker = { keyMarker: last.key, uploadIdMarker: last.uploadId };
    }
  }

  private emit(name: string, bucket: BucketInfo, key: string, versionId: string | undefined, info?: ObjectVersion): void {
    this.options.onEvent?.({
      name, bucket: bucket.name, key, at: Date.now(), ...(versionId === undefined ? {} : { versionId }), ...(info ? { size: info.size, etag: info.etag } : {}),
    });
  }
}
