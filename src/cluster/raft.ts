/**
 * The Raft consensus algorithm, without any input or output of its own. It decides which node leads, and which entries of
 * the log a majority has on disk. See https://raft.github.io/raft.pdf, and Ongaro's thesis for the vote before the vote
 * (9.6) and for reads that need no entry (6.4).
 */

/** Which life of each node counts. A node that lost its disk starts a new one, and has forgotten what it promised. */
export type Members = Readonly<Record<string, string>>;

export interface Entry {
  readonly index: number;
  readonly term: number;
  /** Changes to the database, or nothing for the entry with which a leader starts. */
  readonly data?: Uint8Array;
  /** Files that the changes refer to for the first time. */
  readonly published?: readonly string[];
  /** Files that nothing refers to any more. */
  readonly discarded?: readonly string[];
  /** Says which nodes count from here on, and which node proposed that. */
  readonly members?: Members;
  readonly by?: string;
}

/** Where an entry is. No two entries have the same position. */
export interface Position { readonly index: number; readonly term: number }

export type Message =
  /** Asks for a vote, or whether there would be one. Also whether the node has the entry with new members. */
  | { readonly type: 'ask'; readonly term: number; readonly trial: boolean; readonly index: number; readonly lastTerm: number; readonly pending?: Position; readonly handover?: boolean }
  | { readonly type: 'vote'; readonly term: number; readonly trial: boolean; readonly granted: boolean; readonly holds: boolean }
  | {
    readonly type: 'append'; readonly term: number; readonly index: number; readonly lastTerm: number;
    readonly entries: readonly Entry[]; readonly commit: number; readonly round: number;
  }
  /** With `ok`, everything up to the index is on disk there. Otherwise the leader has to go on after it. */
  | { readonly type: 'appended'; readonly term: number; readonly ok: boolean; readonly index: number; readonly round: number }
  /** The entries that the node needs are gone. It has to fetch the whole database. */
  | { readonly type: 'behind'; readonly term: number; readonly round: number }
  /** The leader wants this node to take over. */
  | { readonly type: 'yield'; readonly term: number };

/** Keeps the log on disk. Everything is durable when a method returns. */
export interface LogStorage {
  readonly term: number;
  readonly vote: string | undefined;
  /** The first entry that is still there. */
  readonly first: number;
  readonly last: number;
  /** Undefined for entries that are not there. Known for the one before the first. */
  termAt(index: number): number | undefined;
  entries(from: number, maximumBytes: number): readonly Entry[];
  promise(term: number, vote: string | undefined): void;
  /** Adds entries, in place of whatever has the same or a higher index. */
  append(entries: readonly Entry[]): void;
}

export type Role = 'follower' | 'trial' | 'candidate' | 'leader';

export interface RaftOptions {
  readonly name: string;
  readonly nodes: readonly string[];
  /** The life of this node. */
  readonly life: string;
  readonly storage: LogStorage;
  /** What is already applied, and thus known to be committed. */
  readonly applied: number;
  /** The members according to everything that is applied. */
  readonly members: () => Members;
  readonly send: (node: string, message: Message) => void;
  /** Called when entries up to this one are committed. */
  readonly committed: (index: number) => void;
  readonly changed: (role: Role, leader: string | undefined) => void;
  readonly now: number;
  readonly random?: () => number;
}

export const heartbeatMs = 200;
/** A node that hears nothing from a leader for so long looks for a new one, after a random part of the same time again. */
export const electionMs = 2500;
const maximumBatchBytes = 8 * 1024 ** 2;

interface Progress { next: number; match: number; heard: number; round: number; busy: number; behind: boolean; life: string | undefined }
interface Waiting { readonly resolve: (commit: number) => void; readonly reject: (error: Error) => void }

/** Somebody else leads, or nobody does. What was asked for may still happen. */
export class LeadershipLostError extends Error {}

export class Raft {
  role: Role = 'follower';
  leader: string | undefined;
  commit: number;
  private now: number;
  private deadline = 0;
  private heard = -Infinity;
  private lastBeat = 0;
  private round = 0;
  /** Until when another node has the chance to take over. */
  private yielding = -Infinity;
  /** The first entry of this leader. */
  private start = 0;
  private readonly peers: readonly string[];
  private readonly majority: number;
  private readonly progress = new Map<string, Progress>();
  /** The lives of the nodes that agreed. */
  private votes = new Map<string, string>();
  /** New members that are not known to be committed, and the nodes that have had this entry. */
  private pending: { readonly position: Position; readonly members: Members; readonly holders: Set<string> } | undefined;
  /** Those who wait until it is certain that this node still leads: with the round that runs, and with the next one. */
  private confirming: { readonly round: number; readonly commit: number; readonly waiting: Waiting[] } | undefined;
  private asking: Waiting[] = [];

  constructor(private readonly options: RaftOptions) {
    this.peers = options.nodes.filter((node) => node !== options.name);
    this.majority = Math.floor(options.nodes.length / 2) + 1;
    this.commit = options.applied;
    this.now = options.now;
    this.wait();
    this.noteMembers(options.storage.entries(this.commit + 1, Infinity));
  }

  get term(): number { return this.options.storage.term; }

  /**
   * Whether the promises of a node count. In a new life they do once a majority without this node has had the entry about it.
   * Then nobody can still win an election with a promise from the old life: it takes one of that majority, and to those the
   * log of a candidate from before the entry is out of date.
   */
  private counts(node: string, life: string | undefined): boolean {
    if (life === undefined) return false;
    if (this.options.members()[node] === life) return true;
    if (this.pending?.members[node] !== life) return false;
    return [...this.pending.holders].filter((holder) => holder !== node).length >= this.majority;
  }

  /** Remembers the last entry about new members, which includes those of earlier ones. */
  private noteMembers(entries: readonly Entry[]): void {
    if (this.pending && entries.length && entries[0]!.index <= this.pending.position.index) {
      this.pending = undefined;
      // One from before may be left.
      entries = this.options.storage.entries(this.commit + 1, Infinity);
    }
    // A node that has just heard of the next one may not know yet that the one before is committed.
    const found = entries.findLast(({ members }) => members);
    if (found) this.pending = { position: { index: found.index, term: found.term }, members: found.members!, holders: new Set([this.options.name, found.by!]) };
  }

  /** Whether the next entry can be proposed: everything before it is committed, and no other node is about to take over. */
  get ready(): boolean { return this.role === 'leader' && this.now >= this.yielding && this.commit === this.options.storage.last && this.commit >= this.start; }

  /** Asks a node that has everything to take over, if there is one. */
  yield(): boolean {
    if (!this.ready) return false;
    const found = [...this.progress].filter(([node, { life, match }]) => this.counts(node, life) && match === this.options.storage.last).sort((a, b) => b[1].heard - a[1].heard)[0];
    if (!found) return false;
    // With another entry here, nobody would vote for that node.
    this.yielding = this.now + 2 * heartbeatMs;
    this.options.send(found[0], { type: 'yield', term: this.term });
    return true;
  }

  /** Makes this node the next one that tries to lead, unless somebody else does in the meantime. */
  hurry(milliseconds: number): void { this.deadline = this.now + milliseconds; }

  /** The members with a node that has begun a new life and has everything again, if there is one. */
  admissible(): Members | undefined {
    const [found] = [...this.progress].filter(([node, { life, match }]) => life !== undefined && !this.counts(node, life) && match >= this.commit);
    return found && { ...this.options.members(), [found[0]]: found[1].life! };
  }

  /** How far each of the other nodes is, for the leader. */
  followers(): readonly { readonly node: string; readonly life: string | undefined; readonly match: number; readonly sinceMs: number }[] {
    return [...this.progress].map(([node, { life, match, heard }]) => ({ node, life, match, sinceMs: this.now - heard }));
  }

  private wait(): void { this.deadline = this.now + electionMs * (1 + (this.options.random ?? Math.random)()); }

  private follow(term: number, leader: string | undefined): void {
    const { storage } = this.options;
    if (term > storage.term) storage.promise(term, undefined);
    const before = [this.role, this.leader];
    this.role = 'follower';
    this.leader = leader;
    this.progress.clear();
    this.wait();
    const waiting = [...this.confirming?.waiting ?? [], ...this.asking];
    this.confirming = undefined;
    this.asking = [];
    for (const { reject } of waiting) reject(new LeadershipLostError('This node does not lead any more'));
    if (before[0] !== 'follower' || before[1] !== leader) this.options.changed('follower', leader);
  }

  /** Call this several times per heartbeat. */
  tick(now: number): void {
    // After a pause of the process, messages that arrived in the meantime get their chance first.
    const pause = now - this.now;
    if (pause > heartbeatMs) {
      this.deadline += pause;
      this.heard += pause;
      for (const node of this.progress.values()) node.heard += pause;
    }
    this.now = now;
    if (this.role === 'leader') {
      const alive = [...this.progress].filter(([node, { heard, life }]) => now - heard < electionMs && (life === undefined || this.counts(node, life))).length + 1;
      if (alive < this.majority) this.follow(this.term, undefined);
      else if (now - this.lastBeat >= heartbeatMs) this.beat();
      return;
    }
    if (now < this.deadline) return;
    // Without its members a log cannot be the one of the cluster, and a node in a new life must not lead.
    if (this.counts(this.options.name, this.options.life)) this.campaign(true); else { this.follow(this.term, undefined); }
  }

  private campaign(trial: boolean, handover = false): void {
    const { storage, name } = this.options;
    this.role = trial ? 'trial' : 'candidate';
    this.leader = undefined;
    if (!trial) storage.promise(storage.term + 1, name);
    this.votes = new Map([[name, this.options.life]]);
    this.wait();
    this.options.changed(this.role, undefined);
    const last = { index: storage.last, lastTerm: storage.termAt(storage.last) ?? 0, ...(this.pending ? { pending: this.pending.position } : {}) };
    for (const node of this.peers) this.options.send(node, { type: 'ask', term: storage.term + (trial ? 1 : 0), trial, ...last, ...(handover ? { handover } : {}) });
    this.count();
  }

  private count(): void {
    if ([...this.votes].filter(([node, life]) => this.counts(node, life)).length < this.majority) return;
    if (this.role === 'trial') this.campaign(false);
    else if (this.role === 'candidate') this.lead();
  }

  private lead(): void {
    const { storage, name } = this.options;
    this.role = 'leader';
    this.leader = name;
    for (const node of this.peers) this.progress.set(node, { next: storage.last + 1, match: 0, heard: this.now, round: 0, busy: 0, behind: false, life: undefined });
    this.start = storage.last + 1;
    this.yielding = -Infinity;
    // Entries of earlier terms count as committed only once there is one of this term.
    this.propose({});
    this.options.changed('leader', name);
  }

  /** Adds an entry to the log. It is certain once it is committed. Returns its index. */
  propose(content: Omit<Entry, 'index' | 'term' | 'by'>): number {
    if (this.role !== 'leader') throw new LeadershipLostError('This node does not lead');
    const { storage } = this.options;
    const entry: Entry = { ...content, index: storage.last + 1, term: storage.term, ...(content.members ? { by: this.options.name } : {}) };
    // The others take it for granted that this node has an entry about members, so it must not forget that after a crash.
    if (entry.members) storage.append([entry]);
    // Otherwise they can write it at the same time as this node.
    const ready = [...this.progress].filter(([, node]) => !node.busy && !node.behind && node.next === entry.index);
    this.round++;
    for (const [node, progress] of ready) {
      progress.busy = this.round;
      this.options.send(node, { type: 'append', term: entry.term, index: entry.index - 1, lastTerm: storage.termAt(entry.index - 1) ?? 0, entries: [entry], commit: this.commit, round: this.round });
    }
    if (!entry.members) storage.append([entry]);
    this.noteMembers([entry]);
    this.advance();
    return entry.index;
  }

  /** Resolves when this node still led after the call. Everything from before the call is committed up to the index that it returns. */
  confirm(): Promise<number> {
    if (this.role !== 'leader') return Promise.reject(new LeadershipLostError('This node does not lead'));
    return new Promise((resolve, reject) => {
      this.asking.push({ resolve, reject });
      this.askRound();
    });
  }

  private askRound(): void {
    if (this.confirming || !this.asking.length || this.commit < this.start) return;
    this.beat();
    this.confirming = { round: this.round, commit: this.commit, waiting: this.asking };
    this.asking = [];
    this.settleRound();
  }

  private settleRound(): void {
    if (!this.confirming) return;
    const { round, commit, waiting } = this.confirming;
    const heard = [...this.progress].filter(([node, progress]) => progress.round >= round && this.counts(node, progress.life)).length + 1;
    if (heard < this.majority) return;
    this.confirming = undefined;
    for (const { resolve } of waiting) resolve(commit);
    this.askRound();
  }

  private beat(): void {
    this.lastBeat = this.now;
    this.round++;
    for (const [node, progress] of this.progress) this.append(node, progress);
  }

  /** Sends what a node still needs, or nothing but a sign of life if it is busy. */
  private append(node: string, progress: Progress): void {
    const { storage } = this.options;
    const index = progress.next - 1;
    const lastTerm = storage.termAt(index);
    if (lastTerm === undefined) {
      progress.behind = true;
      this.options.send(node, { type: 'behind', term: storage.term, round: this.round });
      return;
    }
    progress.behind = false;
    const entries = progress.busy || progress.next > storage.last ? [] : storage.entries(progress.next, maximumBatchBytes);
    if (entries.length) progress.busy = this.round;
    this.options.send(node, { type: 'append', term: storage.term, index, lastTerm, entries, commit: this.commit, round: this.round });
  }

  private advance(): void {
    const { storage, name, life } = this.options;
    const matches = [...this.progress].filter(([node, progress]) => this.counts(node, progress.life)).map(([, { match }]) => match);
    if (this.counts(name, life)) matches.push(storage.last);
    const index = matches.sort((a, b) => b - a)[this.majority - 1] ?? 0;
    if (index > this.commit && storage.termAt(index) === storage.term) this.commitTo(index);
    if (this.role === 'leader') this.askRound();
  }

  private commitTo(index: number): void {
    this.commit = index;
    if (this.pending && this.pending.position.index <= index) this.pending = undefined;
    this.options.committed(index);
  }

  /** Some of a long message has come or gone. The connection works, although it is not complete yet. */
  noteSign(node: string): void {
    const progress = this.progress.get(node);
    if (progress) progress.heard = this.now;
    if (this.role !== 'follower' || this.leader !== node) return;
    this.heard = this.now;
    this.wait();
  }

  receive(node: string, life: string, message: Message): void {
    const { storage } = this.options;
    if (!this.peers.includes(node)) return;
    if (message.type === 'ask') { this.answer(node, message); return; }
    if (message.term > storage.term && !(message.type === 'vote' && message.trial && message.granted)) this.follow(message.term, undefined);
    if (message.type === 'append' || message.type === 'behind') { this.obey(node, message); return; }
    if (message.type === 'yield') {
      if (message.term === storage.term && this.leader === node && this.counts(this.options.name, this.options.life)) this.campaign(false, true);
      return;
    }
    if (message.type === 'vote') {
      const asked = message.trial ? this.role === 'trial' && message.term === storage.term + 1 : this.role === 'candidate' && message.term === storage.term;
      if (!asked) return;
      if (message.holds) this.pending?.holders.add(node);
      if (message.granted) this.votes.set(node, life);
      this.count();
      return;
    }
    const progress = this.progress.get(node);
    if (message.term !== storage.term || !progress) return;
    if (progress.life !== undefined && progress.life !== life) { progress.match = 0; progress.busy = 0; }
    progress.life = life;
    progress.heard = this.now;
    progress.round = Math.max(progress.round, message.round);
    const free = progress.busy > 0 && message.round >= progress.busy;
    if (free) progress.busy = 0;
    if (message.ok) {
      progress.match = Math.max(progress.match, message.index);
      if (this.pending && progress.match >= this.pending.position.index) this.pending.holders.add(node);
      if (!progress.busy) progress.next = Math.max(message.index, progress.match) + 1;
      this.advance();
    } else if (!progress.busy) progress.next = Math.min(message.index, storage.last) + 1;
    if (this.role !== 'leader') return;
    this.settleRound();
    if (!progress.busy && (progress.next <= storage.last || !message.ok) && !progress.behind) { this.round++; this.append(node, progress); }
  }

  private answer(node: string, { term, trial, index, lastTerm, pending, handover }: Extract<Message, { type: 'ask' }>): void {
    const { storage } = this.options;
    const holds = pending !== undefined && storage.termAt(pending.index) === pending.term;
    const refuse = () => { this.options.send(node, { type: 'vote', term: storage.term, trial, granted: false, holds }); };
    // Whoever still hears from a leader does not help to replace it.
    if (!handover && (this.role === 'leader' || this.leader !== undefined && this.now - this.heard < electionMs)) { refuse(); return; }
    const own = storage.termAt(storage.last) ?? 0;
    const current = lastTerm > own || lastTerm === own && index >= storage.last;
    if (trial) {
      if (term > storage.term && current) this.options.send(node, { type: 'vote', term, trial, granted: true, holds }); else refuse();
      return;
    }
    if (term > storage.term) this.follow(term, undefined);
    if (term < storage.term || !current || storage.vote !== undefined && storage.vote !== node) { refuse(); return; }
    storage.promise(term, node);
    this.wait();
    this.options.send(node, { type: 'vote', term, trial, granted: true, holds });
  }

  private obey(node: string, message: Extract<Message, { type: 'append' | 'behind' }>): void {
    const { storage } = this.options;
    const reply = (ok: boolean, index: number) => { this.options.send(node, { type: 'appended', term: storage.term, ok, index, round: message.round }); };
    if (message.term < storage.term) { reply(false, storage.last); return; }
    if (this.role !== 'follower' || this.leader !== node) this.follow(message.term, node);
    this.heard = this.now;
    this.wait();
    if (message.type === 'behind') { reply(false, this.commit); return; }
    // What is committed here is the same everywhere, even if it is not in the log any more.
    const end = message.index + message.entries.length;
    if (message.index > this.commit && storage.termAt(message.index) !== message.lastTerm) {
      // Only a few entries can be there that are not committed, so there is no point in a search.
      reply(false, message.index > storage.last ? storage.last : this.commit);
      return;
    }
    const missing = message.entries.findIndex(({ index, term }) => index > this.commit && storage.termAt(index) !== term);
    if (missing >= 0) {
      storage.append(message.entries.slice(missing));
      this.noteMembers(message.entries.slice(missing));
    }
    reply(true, Math.max(end, Math.min(this.commit, storage.last)));
    const commit = Math.min(message.commit, end);
    if (commit > this.commit) this.commitTo(commit);
  }

  /** Goes on after the database was replaced by the one of the leader. */
  restored(applied: number): void {
    this.commit = Math.max(this.commit, applied);
    if (this.pending && this.pending.position.index <= this.commit) this.pending = undefined;
  }
}
