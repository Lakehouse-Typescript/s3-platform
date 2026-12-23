import type { BucketInfo, ObjectVersion } from './types.js';

/** Where the versions that a rule selects go, and what they become there. */
export interface ReplicationDestination {
  /** ARN of the destination bucket. */
  readonly bucket: string;
  readonly account?: string;
  readonly storageClass?: string;
  /** Key for replicas of objects that a KMS key encrypts. Without one, such objects stay here. */
  readonly kmsKeyId?: string;
  readonly ownerOverride?: boolean;
  readonly metrics?: { readonly enabled: boolean; readonly minutes?: number };
}

export interface ReplicationRule {
  readonly id: string;
  readonly enabled: boolean;
  readonly priority?: number;
  readonly filter: { readonly prefix?: string; readonly tags?: Readonly<Record<string, string>> };
  /** How the filter was written, so that it reads back the same way. */
  readonly filterStyle: 'prefix' | 'filter' | 'and';
  readonly destination: ReplicationDestination;
  readonly deleteMarkers: boolean;
  /** Undefined when the rule says nothing about them. */
  readonly existingObjects?: boolean;
  readonly encryptedObjects?: boolean;
  /** Whether changes to the tags and locks of replicas go back to where they came from. */
  readonly replicaModifications?: boolean;
}

export interface ReplicationConfiguration {
  readonly role: string;
  readonly rules: readonly ReplicationRule[];
}

/** Tells which replication destinations exist. */
export interface ReplicationTargets {
  /** Whether a bucket may name this destination ARN. The owner is the canonical ID of the account that has the bucket. */
  has(arn: string, owner: string): boolean;
  /** Fails with an S3Error when the destination cannot take replicas. */
  check?(arn: string): Promise<void>;
}

/** A version that waits until a destination has it. */
export interface ReplicationJob {
  /** The state of a version names the last job for it, which decides about its status. */
  readonly id: string;
  readonly bucket: string;
  readonly key: string;
  readonly versionId: string;
  /** How often it was refused. */
  readonly attempts: number;
  /** Do not trust what is known about the destination, which may be a new machine. */
  readonly verify?: boolean;
}

/** What became of a job. */
export type ReplicationResult =
  /** The destination has the version, under this ID. */
  | { readonly status: 'COMPLETED'; readonly versionId: string }
  /** The destination refused it. The job waits until then. */
  | { readonly status: 'FAILED'; readonly retryAt: number }
  /** Nothing is left to do, because the version or its rule is gone. */
  | { readonly status: 'DROPPED' };

/** A search for versions that were there before their rule. It goes through the bucket in the order of a version listing. */
export interface ReplicationScan {
  readonly keyMarker?: string;
  readonly versionIdMarker?: string;
  /** Also send what the destination should have already. */
  readonly verify?: boolean;
}

/** The kind of document that holds the jobs for a destination. Their names sort in the order of the changes. */
export const jobKind = (target: string): string => 'replicate ' + target;
/** Refused jobs, named by the time of the next attempt. */
export const refusedJobKind = (target: string): string => 'replicate-later ' + target;
/** Searches for existing versions, named by their bucket. */
export const scanKind = (target: string): string => 'replicate-existing ' + target;

/** Names of queued documents are numbers of the same length, so that they sort by value. */
export const queueName = (sequence: number): string => String(sequence).padStart(17, '0');

const rulesOf = (bucket: BucketInfo): readonly ReplicationRule[] => (bucket.configuration.replication as ReplicationConfiguration | undefined)?.rules ?? [];

/** The destinations that enabled rules of a bucket name. */
export function replicationTargets(bucket: BucketInfo): string[] {
  return [...new Set(rulesOf(bucket).filter(({ enabled }) => enabled).map(({ destination }) => destination.bucket))];
}

type Candidate = Pick<ObjectVersion, 'key' | 'tags' | 'encryption' | 'deleteMarker'>;

/** The rule that sends a version to a destination, if there is one. Of several rules, the highest priority decides. */
export function replicationRule(bucket: BucketInfo, version: Candidate, target: string): ReplicationRule | undefined {
  let selected: ReplicationRule | undefined;
  for (const rule of rulesOf(bucket)) {
    const { prefix = '', tags = {} } = rule.filter;
    if (!rule.enabled || rule.destination.bucket !== target || !version.key.startsWith(prefix)) continue;
    if (!Object.entries(tags).every(([name, value]) => version.tags?.[name] === value)) continue;
    if (!selected || (rule.priority ?? 0) > (selected.priority ?? 0)) selected = rule;
  }
  if (!selected || version.deleteMarker && !selected.deleteMarkers) return;
  const algorithm = version.encryption?.algorithm;
  // Nobody here can read what a customer key encrypts.
  if (algorithm === 'SSE-C' || algorithm !== undefined && algorithm !== 'AES256' && !(selected.encryptedObjects && selected.destination.kmsKeyId)) return;
  return selected;
}

/** What S3 reports about the replication of a version. */
export function replicationStatus({ replica, replication }: Pick<ObjectVersion, 'replica' | 'replication'>): 'REPLICA' | 'PENDING' | 'COMPLETED' | 'FAILED' | undefined {
  if (replica) return 'REPLICA';
  const states = Object.values(replication ?? {}).map(({ status }) => status);
  return (['FAILED', 'PENDING', 'COMPLETED'] as const).find((status) => states.includes(status));
}

/** Whether a destination still waits for a version, so that it must not go away here. */
export function awaitsReplication(version: Pick<ObjectVersion, 'replication'>): boolean {
  return Object.values(version.replication ?? {}).some(({ status }) => status !== 'COMPLETED');
}
