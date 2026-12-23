import { createHash } from 'node:crypto';
import { eventKind, type StoredEvent } from '../storage/notifications.js';
import type { DocumentStore } from './documents.js';

/** A webhook that receives bucket notifications. */
export interface EventTarget {
  /** Receives events as POST requests with the JSON that S3 sends to queues and topics. */
  readonly url: string;
  /** Extra request headers, such as Authorization. */
  readonly headers?: Readonly<Record<string, string>>;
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
export class EventDispatcher {
  private readonly running = new Map<string, Promise<void>>();
  private readonly abort = new AbortController();
  private readonly claims = new Map<string, { release(): void }>();
  private timer: NodeJS.Timeout | undefined;

  constructor(private readonly options: EventDispatcherOptions) {
    for (const [arn, target] of Object.entries(options.targets)) {
      if (!/^arn:[^:]+:[^:]+:[^:]*:[^:]*:.+$/u.test(arn)) throw new TypeError(`Event target ${JSON.stringify(arn)} is not an ARN`);
      if (!/^https?:$/u.test(new URL(target.url).protocol)) throw new TypeError(`Event target ${arn} needs an HTTP URL`);
    }
  }

  /** Whether a bucket may name this destination. Pass the dispatcher to the server as its eventTargets. */
  has(arn: string): boolean { return Object.hasOwn(this.options.targets, arn); }

  start(): void {
    this.timer ??= setInterval(() => { this.wake(); }, this.options.intervalMs ?? 1000).unref();
    this.wake();
  }

  async stop(): Promise<void> {
    clearInterval(this.timer);
    this.abort.abort();
    await Promise.all(this.running.values());
    for (const claim of this.claims.values()) claim.release();
    this.claims.clear();
  }

  /** Looks for events now. Calling it after a change saves the wait for the next regular look. */
  wake(): void {
    if (!this.timer || this.abort.signal.aborted) return;
    try {
      for (const target of Object.keys(this.options.targets)) {
        if (!this.running.has(target) && this.next(target, 1).length && this.mine(target)) this.work(target);
      }
    } catch (error) { this.options.onError?.(error); }
  }

  private mine(target: string): boolean {
    if (this.claims.has(target)) return true;
    const claim = this.options.store.claim('events-' + createHash('sha256').update(target).digest('hex').slice(0, 16));
    if (claim) this.claims.set(target, claim);
    return claim !== undefined;
  }

  private next(target: string, limit: number): Waiting[] {
    return this.options.store.documents(eventKind(target), limit).map(({ name, value }) => ({ name, event: JSON.parse(value) as StoredEvent }));
  }

  private work(target: string): void {
    this.running.set(target, this.drain(target).catch((error: unknown) => this.options.onError?.(error)).finally(() => this.running.delete(target)));
  }

  private async drain(target: string): Promise<void> {
    let failures = 0;
    for (;;) {
      const batch = this.next(target, batchSize);
      if (!batch.length || this.abort.signal.aborted) return;
      try {
        await this.send(this.options.targets[target]!, batch);
        failures = 0;
      } catch (error) {
        if (this.abort.signal.aborted) return;
        if (failures === 0) this.options.onError?.(new Error(`Event target ${target} did not accept events`, { cause: error }));
        failures += 1;
        const expired = batch.filter(({ event }) => event.at < Date.now() - lifetimeMs);
        if (expired.length) this.options.onError?.(new Error(`${expired.length} events for ${target} were given up after a day`));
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
      signal: AbortSignal.any([this.abort.signal, AbortSignal.timeout(timeoutMs)]), redirect: 'error',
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

  private pause(milliseconds: number): Promise<void> {
    return new Promise((resolve) => {
      const done = () => { clearTimeout(timer); this.abort.signal.removeEventListener('abort', done); resolve(); };
      const timer = setTimeout(done, milliseconds);
      timer.unref();
      this.abort.signal.addEventListener('abort', done);
    });
  }
}
