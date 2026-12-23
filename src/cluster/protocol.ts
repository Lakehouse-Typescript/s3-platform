import type { Members, Message, Role } from './raft.js';

/** What a node says about itself before it belongs to a cluster. */
export interface NodeState {
  readonly life: string;
  readonly cluster?: string;
  /** Whether there is anything in the store that other nodes would have to take over. */
  readonly data: boolean;
}

export interface ClusterStatus extends NodeState {
  readonly role: Role;
  readonly leader?: string;
  readonly term: number;
  readonly commit: number;
  readonly applied: number;
  readonly members: Members;
  readonly followers: readonly { readonly node: string; readonly life?: string; readonly behind: number; readonly silentMs: number }[];
}

interface Commands {
  /** Resolves once this node is certain to lead, and to have everything that was committed before. Returns the index of the last such entry. */
  confirm: { args: undefined; result: number };
  /** Resolves once this node has made the changes up to an entry, unless that takes long. */
  reach: { args: { readonly index: number }; result: void };
  /** Starts a cluster with this node. Its data becomes that of the others. */
  found: { args: { readonly cluster: string; readonly members: Members }; result: void };
  join: { args: { readonly cluster: string }; result: void };
  /** Lets another node take over. Tells whether there is one that can. */
  yield: { args: undefined; result: boolean };
  status: { args: undefined; result: ClusterStatus };
  /** Keeps the entries that somebody needs after a copy of the database, or not any longer. */
  hold: { args: { readonly release?: number }; result: number };
  /** Takes over a copy of the database of the leader. */
  install: { args: { readonly file: string }; result: void };
}

export type ClusterOperation = keyof Commands;
export type ClusterArgs<K extends ClusterOperation> = Commands[K]['args'];
export type ClusterResult<K extends ClusterOperation> = Commands[K]['result'];
export type ClusterCommand =
  | { [K in ClusterOperation]: { readonly id: number; readonly cluster: K; readonly args: ClusterArgs<K> } }[ClusterOperation]
  /** A file from another node is on disk, and so is its name. */
  | { readonly stored: string }
  /** A part of a long message from or to another node has arrived. */
  | { readonly alive: string }
  | { readonly receive: Message; readonly node: string; readonly life: string };

/** What the writer thread tells without being asked. */
export type ClusterNotice =
  | { readonly notice: 'send'; readonly node: string; readonly message: Message }
  | { readonly notice: 'role'; readonly role: Role; readonly leader?: string; readonly term: number }
  /** The leader does not have the entries any more that this node needs. */
  | { readonly notice: 'behind'; readonly leader: string }
  /** There are files to delete, or to fetch. */
  | { readonly notice: 'files' };

/** Pending files from other nodes belong to the term of the leader that sent them. */
export const termInstance = (term: number): string => `term:${term}`;
