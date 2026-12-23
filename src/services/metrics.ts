import type { RequestRecord } from '../http/options.js';
import type { ObjectStore } from '../storage/types.js';
import type { ReplicationProgress } from './replication.js';

const bounds = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60];

interface Durations { readonly counts: number[]; sum: number; total: number }

/** The counters of one process, in a form that can be sent to another one. */
export interface MetricsSnapshot {
  readonly requests: readonly (readonly [string, number])[];
  readonly durations: readonly (readonly [string, Readonly<Durations>])[];
  readonly received: number;
  readonly sent: number;
}

const label = (value: string) => value.replace(/\\/gu, '\\\\').replace(/"/gu, '\\"').replace(/\n/gu, '\\n');

/** Counts requests and renders them in the text format of Prometheus. */
export class Metrics {
  private readonly requests = new Map<string, number>();
  private readonly durations = new Map<string, Durations>();
  private received = 0;
  private sent = 0;

  record(record: RequestRecord): void {
    const series = `operation="${label(record.operation)}",status="${record.status}"${record.errorCode ? `,code="${label(record.errorCode)}"` : ''}`;
    this.requests.set(series, (this.requests.get(series) ?? 0) + 1);
    let durations = this.durations.get(record.operation);
    if (!durations) this.durations.set(record.operation, durations = { counts: bounds.map(() => 0), sum: 0, total: 0 });
    const seconds = record.durationMs / 1000;
    const index = bounds.findIndex((bound) => seconds <= bound);
    if (index >= 0) durations.counts[index]! += 1;
    durations.sum += seconds;
    durations.total += 1;
    this.received += record.bytesReceived;
    this.sent += record.bytesSent;
  }

  snapshot(): MetricsSnapshot {
    return { requests: [...this.requests], durations: [...this.durations], received: this.received, sent: this.sent };
  }

  /** Adds up the counters of several processes. */
  static merge(snapshots: readonly MetricsSnapshot[]): Metrics {
    const result = new Metrics();
    for (const { requests, durations, received, sent } of snapshots) {
      for (const [series, count] of requests) result.requests.set(series, (result.requests.get(series) ?? 0) + count);
      for (const [operation, { counts, sum, total }] of durations) {
        const before = result.durations.get(operation);
        result.durations.set(operation, {
          counts: counts.map((count, index) => count + (before?.counts[index] ?? 0)), sum: sum + (before?.sum ?? 0), total: total + (before?.total ?? 0),
        });
      }
      result.received += received;
      result.sent += sent;
    }
    return result;
  }

  async render(store?: ObjectStore, replication: readonly ReplicationProgress[] = []): Promise<string> {
    const lines = ['# HELP s3_requests_total Finished requests.', '# TYPE s3_requests_total counter'];
    for (const [series, count] of this.requests) lines.push(`s3_requests_total{${series}} ${count}`);
    lines.push('# HELP s3_request_duration_seconds Time from the arrival of a request to the end of its response.', '# TYPE s3_request_duration_seconds histogram');
    for (const [operation, { counts, sum, total }] of this.durations) {
      const name = `operation="${label(operation)}"`;
      let cumulative = 0;
      bounds.forEach((bound, index) => lines.push(`s3_request_duration_seconds_bucket{${name},le="${bound}"} ${cumulative += counts[index]!}`));
      lines.push(`s3_request_duration_seconds_bucket{${name},le="+Inf"} ${total}`, `s3_request_duration_seconds_sum{${name}} ${sum}`, `s3_request_duration_seconds_count{${name}} ${total}`);
    }
    lines.push('# TYPE s3_received_bytes_total counter', `s3_received_bytes_total ${this.received}`, '# TYPE s3_sent_bytes_total counter', `s3_sent_bytes_total ${this.sent}`);
    const gauge = (name: string, help: string, value: (progress: ReplicationProgress) => number) => {
      if (replication.length) lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} gauge`, ...replication.map((item) => `${name}{target="${label(item.target)}"} ${value(item)}`));
    };
    gauge('s3_replication_waiting', 'Object versions that a replication destination does not have yet.', ({ waiting }) => waiting);
    gauge('s3_replication_refused', 'Object versions that a replication destination refused, and that are tried again.', ({ refused }) => refused);
    gauge('s3_replication_lag_seconds', 'How long the first waiting object version has been waiting.', ({ lagMs }) => lagMs / 1000);
    if (store) {
      const usage = await Promise.all((await store.listBuckets({})).map(async ({ name }) => ({ name, ...await store.bucketUsage(name).catch(() => ({ objects: 0, bytes: 0 })) })));
      lines.push('# HELP s3_bucket_objects Object versions in a bucket.', '# TYPE s3_bucket_objects gauge', ...usage.map(({ name, objects }) => `s3_bucket_objects{bucket="${name}"} ${objects}`));
      lines.push('# HELP s3_bucket_bytes Size of the object versions in a bucket.', '# TYPE s3_bucket_bytes gauge', ...usage.map(({ name, bytes }) => `s3_bucket_bytes{bucket="${name}"} ${bytes}`));
    }
    return lines.join('\n') + '\n';
  }
}
