import type { ReplicationResult } from '../storage/replication.js';
import type { ObjectStore } from '../storage/types.js';
import type { ExistingVersions } from '../storage/writer-protocol.js';

/** A store that also keeps small documents for the services that run beside the endpoint. */
export interface DocumentStore extends ObjectStore {
  /** Documents of a kind in the order of their names. */
  documents(kind: string, limit?: number, after?: string): { name: string; value: string; revision: number }[];
  putDocument(kind: string, name: string, value: string): Promise<unknown>;
  deleteDocument(kind: string, name: string): Promise<unknown>;
  /** Takes a role that only one process at a time can have, or returns undefined while another one has it. */
  claim(role: string): { release(): void } | undefined;
}

/** A store that records what replication has to do, in the same transaction as the changes. */
export interface ReplicationStore extends DocumentStore {
  /** The kinds of documents that start with a prefix. */
  documentKinds(prefix: string): string[];
  documentCount(kind: string): number;
  /** Records the outcome of a job and takes it out of the queue. */
  settleReplication(target: string, name: string, result: ReplicationResult): Promise<void>;
  /** Puts a refused job back into the queue. */
  resumeReplication(target: string, name: string): Promise<void>;
  /** Queues versions that were there before their rule. */
  queueReplication(found: ExistingVersions): Promise<void>;
}
