import type { RequestRecord } from '../http/options.js';
import type { ObjectStore } from '../storage/types.js';
import type { ReplicationProgress } from './replication.js';

const bounds = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60];

interface FilterCounts { readonly requests: Record<string, number>; failed: number; broken: number; received: number; sent: number; turnaround: number; duration: number }
/** Filters come from the users of the server, so there has to be an end to them. */
const maximumFilters = 10_000;
const listings = new Set(['ListObjects', 'ListObjectsV2', 'ListObjectVersions', 'ListMultipartUploads', 'ListParts']);

interface Durations { readonly counts: number[]; sum: number; total: number }

/** The counters of one process, in a form that can be sent to another one. */
export interface MetricsSnapshot {
  readonly requests: readonly (readonly [string, number])[];
  readonly durations: readonly (readonly [string, Readonly<Durations>])[];
  readonly received: number;
  readonly sent: number;
  /** What the metrics configurations of buckets count, by bucket and ID. */
  readonly filters: readonly (readonly [string, Readonly<FilterCounts>])[];
}

const label = (value: string) => value.replace(/\\/gu, '\\\\').replace(/"/gu, '\\"').replace(/\n/gu, '\\n');

/** Counts requests and renders them in the text format of Prometheus. */
export class Metrics {
  private readonly requests = new Map<string, number>();
  private readonly durations = new Map<string, Durations>();
  private readonly filters = new Map<string, FilterCounts>();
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
    for (const id of record.metricsFilters ?? []) this.count(`bucket="${label(record.bucket!)}",filter="${label(id)}"`, record);
  }

  /** Counts the request the way CloudWatch does for a metrics configuration. */
  private count(series: string, record: RequestRecord): void {
    let counts = this.filters.get(series);
    if (!counts) {
      if (this.filters.size >= maximumFilters) this.filters.delete(this.filters.keys().next().value!);
      this.filters.set(series, counts = { requests: {}, failed: 0, broken: 0, received: 0, sent: 0, turnaround: 0, duration: 0 });
    }
    const type = listings.has(record.operation) ? 'List' : record.operation === 'DeleteObjects' ? 'Delete' : record.operation === 'SelectObjectContent' ? 'Select' : record.method.charAt(0) + record.method.slice(1).toLowerCase();
    counts.requests[type] = (counts.requests[type] ?? 0) + 1;
    if (record.status >= 500) counts.broken += 1;
    else if (record.status >= 400) counts.failed += 1;
    counts.received += record.bytesReceived;
    counts.sent += record.bytesSent;
    counts.turnaround += record.turnaroundMs / 1000;
    counts.duration += record.durationMs / 1000;
  }

  snapshot(): MetricsSnapshot {
    return { requests: [...this.requests], durations: [...this.durations], received: this.received, sent: this.sent, filters: [...this.filters] };
  }

  /** Adds up the counters of several processes. */
  static merge(snapshots: readonly MetricsSnapshot[]): Metrics {
    const result = new Metrics();
    for (const { requests, durations, received, sent, filters } of snapshots) {
      for (const [series, count] of requests) result.requests.set(series, (result.requests.get(series) ?? 0) + count);
      for (const [operation, { counts, sum, total }] of durations) {
        const before = result.durations.get(operation);
        result.durations.set(operation, {
          counts: counts.map((count, index) => count + (before?.counts[index] ?? 0)), sum: sum + (before?.sum ?? 0), total: total + (before?.total ?? 0),
        });
      }
      for (const [series, counts] of filters) {
        const sum = result.filters.get(series);
        if (!sum) { result.filters.set(series, { ...counts, requests: { ...counts.requests } }); continue; }
        for (const [type, count] of Object.entries(counts.requests)) sum.requests[type] = (sum.requests[type] ?? 0) + count;
        for (const name of ['failed', 'broken', 'received', 'sent', 'turnaround', 'duration'] as const) sum[name] += counts[name];
      }
      result.received += received;
      result.sent += sent;
    }
    return result;
  }

  private filterLines(): string[] {
    const total = ({ requests }: FilterCounts) => Object.values(requests).reduce((sum, count) => sum + count, 0);
    const family = (name: string, type: 'counter' | 'summary', help: string, samples: (counts: FilterCounts) => (readonly [suffix: string, labels: string, value: number])[]) => [
      `# HELP ${name} ${help}`, `# TYPE ${name} ${type}`,
      ...[...this.filters].flatMap(([series, counts]) => samples(counts).map(([suffix, labels, value]) => `${name}${suffix}{${series}${labels}} ${value}`)),
    ];
    return [
      ...family('s3_filter_requests_total', 'counter', 'Requests that a metrics configuration of a bucket selects.', ({ requests }) => Object.entries(requests).map(([type, count]) => ['', `,type="${label(type)}"`, count])),
      ...family('s3_filter_errors_total', 'counter', 'Those of them that failed.', ({ failed, broken }) => [['', ',class="4xx"', failed], ['', ',class="5xx"', broken]]),
      ...family('s3_filter_received_bytes_total', 'counter', 'Bytes that came with them.', ({ received }) => [['', '', received]]),
      ...family('s3_filter_sent_bytes_total', 'counter', 'Bytes that went out with them.', ({ sent }) => [['', '', sent]]),
      ...family('s3_filter_first_byte_seconds', 'summary', 'Time until the first byte of their responses.', (counts) => [['_sum', '', counts.turnaround], ['_count', '', total(counts)]]),
      ...family('s3_filter_duration_seconds', 'summary', 'Time until the end of their responses.', (counts) => [['_sum', '', counts.duration], ['_count', '', total(counts)]]),
    ];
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
    if (this.filters.size) lines.push(...this.filterLines());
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
