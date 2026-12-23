import type { ObjectStore } from '../storage/types.js';

/** A store that also keeps small documents for the services that run beside the endpoint. */
export interface DocumentStore extends ObjectStore {
  /** Documents of a kind in the order of their names. */
  documents(kind: string, limit?: number): { name: string; value: string; revision: number }[];
  deleteDocument(kind: string, name: string): Promise<unknown>;
  /** Takes a role that only one process at a time can have, or returns undefined while another one has it. */
  claim(role: string): { release(): void } | undefined;
}
