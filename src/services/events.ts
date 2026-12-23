import { eventKind, type StoredEvent } from '../storage/notifications.js';
import type { DocumentStore } from './documents.js';
import { QueueService } from './queue-service.js';

/** A webhook that receives bucket notifications. */
export interface EventTarget {
  /** Receives events as POST requests with the JSON that S3 sends to queues and topics. */
  readonly url: string;
  /** Extra request headers, such as Authorization. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Canonical IDs of the accounts whose buckets may send events here. By default all may. */
  readonly accounts?: readonly string[];
}

/** Settings of the event dispatcher. */
export interface EventDispatcherOptions {
  readonly store: DocumentStore;
  readonly region: string;
  /** Destinations by the ARN that bucket notifications name. */
  readonly targets: Readonly<Record<string, EventTarget>>;
  /** How often to look for events of other processes. One second by default. */
  readonly intervalMs?: number;
  readonly onError?: (error: unknown) => void;
  readonly fetch?: typeof fetch;
}

/** Whether a target exists, and accepts events from the buckets of an account. */
export function acceptsEvents(targets: Readonly<Record<string, EventTarget>>, arn: string, owner?: string): boolean {
  const target = Object.hasOwn(targets, arn) ? targets[arn] : undefined;
  return target !== undefined && (owner === undefined || !target.accounts || target.accounts.includes(owner));
}

interface Waiting { readonly name: string; readonly event: StoredEvent }

const batchSize = 100;
const lifetimeMs = 86_400_000;
const timeoutMs = 30_000;

/**
 * Sends bucket notifications to webhooks. The store records events in the same transaction as the
 * changes they report, so none is lost, and here they leave it once the webhook accepted them. A
 * target may see an event twice, as with S3. Of all processes on a directory only one sends to a
 * target, so its events arrive in order. Another one takes over when it ends.
 */
export class EventDispatcher extends QueueService {
  constructor(private readonly options: EventDispatcherOptions) {
    super('events', options.store, options.intervalMs, options.onError);
    for (const [arn, target] of Object.entries(options.targets)) {
      if (!/^arn:[^:]+:[^:]+:[^:]*:[^:]*:.+$/u.test(arn)) throw new TypeError(`Event target ${JSON.stringify(arn)} is not an ARN`);
      if (!/^https?:$/u.test(new URL(target.url).protocol)) throw new TypeError(`Event target ${arn} needs an HTTP URL`);
    }
  }

  /** Whether a bucket may name this destination. Pass the dispatcher to the server as its eventTargets. */
  has(arn: string, owner?: string): boolean { return acceptsEvents(this.options.targets, arn, owner); }

  protected waiting(): string[] { return Object.keys(this.options.targets).filter((target) => this.next(target, 1).length); }

  private next(target: string, limit: number): Waiting[] {
    return this.options.store.documents(eventKind(target), limit).map(({ name, value }) => ({ name, event: JSON.parse(value) as StoredEvent }));
  }

  protected async drain(target: string): Promise<void> {
    let failures = 0;
    for (;;) {
      const batch = this.next(target, batchSize);
      if (!batch.length || this.signal.aborted) return;
      try {
        await this.send(this.options.targets[target]!, batch);
        failures = 0;
      } catch (error) {
        if (this.signal.aborted) return;
        if (failures === 0) this.report(new Error(`Event target ${target} did not accept events`, { cause: error }));
        failures += 1;
        const expired = batch.filter(({ event }) => event.at < Date.now() - lifetimeMs);
        if (expired.length) this.report(new Error(`${expired.length} events for ${target} were given up after a day`));
        await this.remove(target, expired);
        await this.pause(Math.min(300_000, 1000 * 2 ** Math.min(failures, 9)));
        continue;
      }
      await this.remove(target, batch);
    }
  }

  private async remove(target: string, done: readonly Waiting[]): Promise<void> {
    await Promise.all(done.map(({ name }) => this.options.store.deleteDocument(eventKind(target), name)));
  }

  private async send(target: EventTarget, batch: readonly Waiting[]): Promise<void> {
    const response = await (this.options.fetch ?? fetch)(target.url, {
      method: 'POST', headers: { 'content-type': 'application/json', ...target.headers }, body: JSON.stringify({ Records: batch.map((item) => this.message(item)) }),
      signal: AbortSignal.any([this.signal, AbortSignal.timeout(timeoutMs)]), redirect: 'error',
    });
    await response.body?.cancel();
    if (!response.ok) throw new Error(`The target answered with status ${response.status}`);
  }

  /** The JSON of an S3 event record. */
  private message({ name, event }: Waiting): object {
    const { key, size, etag, versionId } = event;
    return {
      eventVersion: '2.1', eventSource: 'aws:s3', awsRegion: this.options.region, eventTime: new Date(event.at).toISOString(), eventName: event.name,
      userIdentity: { principalId: event.principalId ?? 's3.amazonaws.com' }, requestParameters: { sourceIPAddress: event.remoteAddress ?? 's3.amazonaws.com' },
      responseElements: event.requestId === undefined ? {} : { 'x-amz-request-id': event.requestId },
      s3: {
        s3SchemaVersion: '1.0', configurationId: event.rule,
        bucket: { name: event.bucket, ownerIdentity: { principalId: event.bucketOwner }, arn: 'arn:aws:s3:::' + event.bucket },
        object: {
          // Keys are encoded like form values, which is what S3 does.
          key: encodeURIComponent(key).replaceAll('%20', '+').replaceAll('%2F', '/'), ...(size === undefined ? {} : { size }),
          ...(etag === undefined ? {} : { eTag: etag }), ...(versionId === undefined ? {} : { versionId }),
          sequencer: Number(name).toString(16).toUpperCase().padStart(16, '0'),
        },
      },
    };
  }
}
