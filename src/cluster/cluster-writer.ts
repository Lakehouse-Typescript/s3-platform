import { closeSync, existsSync, fsyncSync, openSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { ClusterCommand, ClusterNotice, ClusterStatus } from './protocol.js';
import { termInstance } from './protocol.js';
import { ClusterLog } from './log.js';
import { Raft, type Entry, type Members } from './raft.js';
import { S3Error } from '../protocol/errors.js';
import { clusterSchema, metadataFile, sessionSecretDocument } from '../storage/schema.js';
import { MetadataWriter } from '../storage/writer.js';
import { serializeError, type WriterMessage, type WriterOperation, type WriterReply } from '../storage/writer-protocol.js';

/** The tables that are the same on every node. The others say what a node has on disk, and what it does with that. */
const sharedTables = ['buckets', 'usage', 'objects', 'versions', 'inline_blobs', 'uploads', 'parts', 'documents', 'crcs'] as const;
const isShared = (table: string): boolean => (sharedTables as readonly string[]).includes(table);
const [omit, replace, abort, notFound, conflict] = [0, 1, 2, 2, 3];
const localOperations: ReadonlySet<WriterOperation> = new Set<WriterOperation>(['reserve', 'release', 'lease', 'endLease', 'recover', 'garbage', 'forget', 'arrived']);

const tickMs = 50;
/** How long a request may wait for this node to make the latest changes. Asking the leader does not take longer. */
const reachMs = 500;
const maximumGroup = 512;
const maximumGroupBytes = 8 * 1024 ** 2;
/** Several changes together must not become a larger entry than this. */
const maximumEntryBytes = 16 * 1024 ** 2;
/** Nodes that were away for a while can go on from the log as long as it is not longer than this. */
const usualLog = { entries: 200_000, bytes: 256 * 1024 ** 2 };

/** The disk of this node does not have what the cluster expects there. Going on would make it worse. */
class DivergedError extends Error {
  constructor(message: string) { super(`${message}. Empty the data directory of this node. Then it gets everything from the others`); }
}

function syncDirectory(path: string): void {
  const directory = openSync(path, 'r');
  try { fsyncSync(directory); } finally { closeSync(directory); }
}

export interface ClusterWriterOptions {
  readonly name: string;
  readonly nodes: readonly string[];
  readonly reply: (reply: WriterReply) => void;
  readonly notify: (notice: ClusterNotice) => void;
  /** How long the log may get before its first half goes. */
  readonly maximumLog?: { readonly entries: number; readonly bytes: number };
  /** For errors after which this node must not go on. */
  readonly halt: (error: unknown) => void;
}

const notLeading = () => new S3Error('ServiceUnavailable', 'This server cannot take the request right now. Please try again.');

function inlineBytes(message: WriterMessage): number {
  const blob = 'args' in message && message.args && typeof message.args === 'object' && 'blob' in message.args ? message.args.blob : undefined;
  return blob && 'inline' in blob ? blob.inline.byteLength : 0;
}

/**
 * The metadata of a node in a cluster. The leader runs each group of operations in a transaction, and records what it
 * changes. It commits once a majority of the nodes has these changes in its log. The others then make the same changes.
 */
export class ClusterWriter extends MetadataWriter {
  private readonly log: ClusterLog;
  private raft: Raft | undefined;
  private readonly timer: NodeJS.Timeout;
  private applied = 0;
  private reaching: { readonly id: number; readonly index: number; readonly until: number }[] = [];
  private members: Members = {};
  private local: WriterMessage[] = [];
  private shared: WriterMessage[] = [];
  /** The transaction that waits for a majority. */
  private open: { readonly index: number; readonly messages: readonly WriterMessage[]; readonly replies: readonly WriterReply[] } | undefined;
  private readonly holds: number[] = [];
  /** Files from other nodes that are certainly on disk. */
  private readonly stored = new Set<string>();
  /** Files that are being deleted right now. */
  private readonly removing = new Set<string>();
  private installedAt = -Infinity;

  constructor(directory: string, private readonly cluster: ClusterWriterOptions) {
    super(directory, false); // The replicated log tracks committed progress.
    this.db.exec(clusterSchema);
    this.log = new ClusterLog(directory);
    try { this.resume(); }
    catch (error) {
      this.log.close();
      super.close();
      throw error;
    }
    this.timer = setInterval(() => { this.guard(() => { this.raft?.tick(performance.now()); this.advance(); this.settleReaching(); }); }, tickMs);
  }

  /** Goes on where this node stopped, if it belongs to a cluster. */
  private resume(): void {
    const state = this.row('SELECT * FROM cluster');
    if (this.log.cluster === undefined) {
      // Whoever deletes the log takes the node out of its cluster.
      this.db.exec('DELETE FROM cluster');
    } else if (state) {
      if (state.cluster !== this.log.cluster || Number(state.applied) < this.log.first - 1) throw new DivergedError(`${metadataFile} does not belong to the log of the cluster beside it`);
      this.applied = Number(state.applied);
      this.members = JSON.parse(String(state.members)) as Members;
      if (this.log.termAt(this.applied) !== Number(state.term)) this.log.restore(this.applied, Number(state.term));
      this.participate();
    } else if (this.log.first > 1 || this.hasData()) throw new DivergedError(`${metadataFile} is not the one that this node of the cluster had`);
    else this.participate();
    this.releaseIncomplete();
  }

  private hasData(): boolean {
    return this.row('SELECT 1 FROM buckets LIMIT 1') !== undefined || this.row('SELECT 1 FROM documents WHERE NOT (kind=? AND name=?) LIMIT 1', ...sessionSecretDocument) !== undefined;
  }

  /** Forgets files whose transfer ended with the process. */
  private releaseIncomplete(): void {
    const files = this.rows("SELECT file FROM pending WHERE instance GLOB 'term:*'").map((row) => String(row.file)).filter((file) => !existsSync(this.pathOf(file)));
    if (files.length) this.alone(() => { for (const file of files) this.dispose(file); });
  }

  private pathOf(file: string): string { return join(this.directory, 'blobs', file); }

  private participate(): void {
    this.raft = new Raft({
      name: this.cluster.name, nodes: this.cluster.nodes, life: this.log.life, storage: this.log, applied: this.applied, members: () => this.members, now: performance.now(),
      send: (node, message) => { this.cluster.notify({ notice: 'send', node, message }); },
      committed: (index) => { this.committed(index); },
      changed: (role, leader) => {
        if (role !== 'leader') this.surrender();
        this.cluster.notify({ notice: 'role', role, term: this.log.term, ...(leader === undefined ? {} : { leader }) });
      },
    });
  }

  private guard(action: () => void): void { try { action(); } catch (error) { this.cluster.halt(error); } }

  // Operations

  /** Takes messages in the order of their arrival. */
  take(messages: readonly (WriterMessage | ClusterCommand)[]): void {
    this.guard(() => {
      for (const message of messages) {
        if ('alive' in message) this.raft?.noteSign(message.alive);
        else if ('receive' in message) {
          // Such a message may have waited while this node took over a copy.
          const recent = performance.now() - this.installedAt < 1000;
          if (message.receive.type === 'behind' && this.raft && message.receive.term >= this.log.term && !recent) this.cluster.notify({ notice: 'behind', leader: message.node });
          this.raft?.receive(message.node, message.life, message.receive);
        } else if ('stored' in message) this.stored.add(message.stored);
        else if ('cluster' in message) this.command(message);
        else if (localOperations.has(message.operation)) this.local.push(message);
        else this.shared.push(message);
      }
      this.advance();
    });
  }

  private command(message: Extract<ClusterCommand, { cluster: unknown }>): void {
    const { id } = message;
    const answer = (action: () => unknown) => {
      try { this.cluster.reply({ id, result: action() }); } catch (error) { this.cluster.reply({ id, error: serializeError(error) }); }
    };
    switch (message.cluster) {
      case 'confirm':
        if (this.raft) this.raft.confirm().then((result) => { this.cluster.reply({ id, result }); }, () => { this.cluster.reply({ id, error: serializeError(notLeading()) }); });
        else this.cluster.reply({ id, error: serializeError(notLeading()) });
        break;
      case 'reach':
        this.reaching.push({ id, index: message.args.index, until: performance.now() + reachMs });
        this.settleReaching();
        break;
      case 'found': answer(() => { this.found(message.args.cluster, message.args.members); }); break;
      case 'join': answer(() => { this.joinCluster(message.args.cluster); }); break;
      case 'yield': answer(() => this.raft?.yield() ?? false); break;
      case 'status': answer(() => this.status()); break;
      case 'hold': answer(() => {
        const { release } = message.args;
        if (release === undefined) this.holds.push(this.applied); else this.holds.splice(this.holds.indexOf(release), 1);
        return this.applied;
      }); break;
      case 'install': answer(() => { this.install(message.args.file); }); break;
    }
  }

  private status(): ClusterStatus {
    const { raft, log } = this;
    return {
      life: log.life, ...(log.cluster === undefined ? {} : { cluster: log.cluster }), data: this.hasData(), role: raft?.role ?? 'follower', ...(raft?.leader === undefined ? {} : { leader: raft.leader }),
      term: log.term, commit: raft?.commit ?? 0, applied: this.applied, members: this.members,
      followers: (raft?.followers() ?? []).map(({ node, life, match, sinceMs }) => ({ node, ...(life === undefined ? {} : { life }), behind: Math.max(0, log.last - match), silentMs: Math.round(sinceMs) })),
    };
  }

  /** Runs something in a transaction that concerns only this node. It waits for no majority, but may undo the one that does. */
  private alone(action: () => void, level: 'NORMAL' | 'FULL' = 'NORMAL'): void {
    if (this.open) throw notLeading();
    try { this.begin(level); action(); this.db.exec('COMMIT'); } catch (error) { this.rollback(); throw error; }
  }

  /** Does what can be done now: only one transaction can be open at a time. */
  private advance(): void {
    const { raft } = this;
    if (this.open) return;
    if (this.local.length) {
      const messages = this.local.splice(0);
      const stale = messages.filter(({ term }) => term !== undefined && term < this.log.term);
      for (const { id } of stale) this.cluster.reply({ id, error: serializeError(notLeading()) });
      const rest = messages.filter((message) => !stale.includes(message));
      if (rest.length) for (const reply of this.execute(rest)) this.cluster.reply(reply);
    }
    if (raft?.role !== 'leader') { this.refuse(this.shared.splice(0)); return; }
    if (!raft.ready) return;
    const members = raft.admissible();
    if (members) { raft.propose({ members }); return; }
    while (this.shared.length && !this.open && raft.ready) this.start(this.group());
    if (!this.open && this.logIsLong) this.compact();
  }

  /** Answers those who wait until this node has made a change. */
  private settleReaching(): void {
    if (!this.reaching.length) return;
    const now = performance.now();
    this.reaching = this.reaching.filter(({ id, index, until }) => {
      if (this.applied >= index) this.cluster.reply({ id }); else if (now > until) this.cluster.reply({ id, error: serializeError(notLeading()) }); else return true;
      return false;
    });
  }

  private refuse(messages: readonly WriterMessage[]): void {
    const error = serializeError(notLeading());
    for (const { id } of messages) this.cluster.reply({ id, error });
  }

  private group(): WriterMessage[] {
    let [count, bytes] = [0, 0];
    while (count < this.shared.length && count < maximumGroup && bytes < maximumGroupBytes) bytes += inlineBytes(this.shared[count++]!);
    return this.shared.splice(0, count);
  }

  private start(group: readonly WriterMessage[]): void {
    // The other nodes have files only for as long as the leader stays the same.
    const stale = group.filter(({ term }) => term !== undefined && term !== this.log.term);
    this.refuse(stale);
    const messages = group.filter((message) => !stale.includes(message));
    if (!messages.length) return;
    let replies: WriterReply[];
    let data: Uint8Array;
    try {
      this.begin('NORMAL');
      const session = this.db.createSession();
      // The old content of rows would make the deletion of many small objects as large as those.
      try { replies = this.perform(messages); data = session.patchset(); } finally { session.close(); }
    } catch (error) {
      for (const reply of this.fail(messages, error)) this.cluster.reply(reply);
      return;
    }
    if (data.byteLength > maximumEntryBytes && messages.length > 1) {
      this.rollback();
      this.shared.unshift(...messages.splice(messages.length / 2));
      this.start(messages);
      return;
    }
    if (!data.byteLength) {
      this.db.exec('COMMIT');
      for (const reply of replies) this.cluster.reply(reply);
      return;
    }
    const { published, discarded } = this.files;
    for (const file of discarded) this.run('DELETE FROM missing WHERE file=?', file);
    this.open = { index: this.log.last + 1, messages, replies };
    this.raft!.propose({ data, ...(published.length ? { published } : {}), ...(discarded.length ? { discarded } : {}) });
  }

  /** Another node leads now, or nobody does. What was proposed may still happen, but not from here. */
  private surrender(): void {
    if (!this.open) return;
    this.rollback();
    const { messages } = this.open;
    this.open = undefined;
    this.refuse(messages);
  }

  private committed(index: number): void {
    const { open } = this;
    if (open && open.index <= index) {
      if (this.applied !== open.index - 1) throw new DivergedError('The transaction does not follow what is applied');
      this.settle(open.index, this.log.termAt(open.index)!);
      this.db.exec('COMMIT');
      this.applied = open.index;
      this.open = undefined;
      for (const reply of open.replies) this.cluster.reply(reply);
    }
    while (this.applied < index) this.apply(this.log.entries(this.applied + 1, maximumGroupBytes).filter((entry) => entry.index <= index));
    this.settleReaching();
    if (this.raft?.role !== 'leader' && this.logIsLong) this.compact();
  }

  private settle(applied: number, term: number, cluster = this.log.cluster!): void {
    this.run('INSERT OR REPLACE INTO cluster(id,cluster,applied,term,members) VALUES(1,?,?,?,?)', cluster, applied, term, JSON.stringify(this.members));
  }

  /** Makes the changes that another node, or this one in an earlier term, has decided. */
  private apply(entries: readonly Entry[]): void {
    let files = false;
    const { members } = this;
    // After a power failure, a node must still know whose promises count. Everything else is in the log of a majority.
    this.begin(entries.some((entry) => entry.members) ? 'FULL' : 'NORMAL');
    try {
      for (const { index, term, data, published = [], discarded = [], members: next } of entries) {
        // There must be no conflict, since every node has applied the same entries before. Only a node of an earlier
        // version left out the CRCs, and may not have those that are removed now. Changes come table by table.
        let table = '';
        const filter = (name: string) => { table = name; return isShared(name); };
        const onConflict = (type: number) => table !== 'crcs' ? abort : type === notFound ? omit : type === conflict ? replace : abort;
        if (data && !this.db.applyChangeset(data, { filter, onConflict })) throw new DivergedError(`Entry ${index} of the cluster does not fit to ${metadataFile}`);
        for (const file of published) if (this.keep(file)) files = true;
        for (const file of discarded) this.dispose(file);
        files ||= discarded.length > 0;
        if (next) this.members = next;
        // A new leader. Whatever earlier ones have sent and not published will never be published.
        if (!data && !next && this.expire(term)) files = true;
      }
      const last = entries.at(-1)!;
      this.settle(last.index, last.term);
      this.db.exec('COMMIT');
      this.applied = last.index;
    } catch (error) {
      this.rollback();
      this.members = members;
      throw error;
    }
    if (files) this.cluster.notify({ notice: 'files' });
  }

  /** Remembers that a file is needed. Returns true if it is not there. */
  private keep(file: string): boolean {
    for (const table of ['pending', 'garbage']) this.run(`DELETE FROM ${table} WHERE file=?`, file);
    if (!this.removing.has(file) && (this.stored.delete(file) || this.isSafe(file))) return false;
    this.run('INSERT OR IGNORE INTO missing(file) VALUES(?)', file);
    return true;
  }

  /** Whether a file is there and stays there. */
  private isSafe(file: string): boolean {
    if (!existsSync(this.pathOf(file))) return false;
    // It may have got its name just now.
    syncDirectory(dirname(this.pathOf(file)));
    return true;
  }

  private dispose(file: string): void {
    this.stored.delete(file);
    for (const table of ['pending', 'missing']) this.run(`DELETE FROM ${table} WHERE file=?`, file);
    this.run('INSERT OR IGNORE INTO garbage(file) VALUES(?)', file);
  }

  private expire(term: number): boolean {
    const old = this.rows("SELECT DISTINCT instance FROM pending WHERE instance GLOB 'term:*'").map((row) => String(row.instance)).filter((instance) => Number(instance.slice(5)) < term);
    if (old.length) this.stored.clear();
    for (const instance of old) this.dispatch({ id: 0, operation: 'recover', args: { instance } });
    return old.length > 0;
  }

  protected override dispatch(message: WriterMessage): unknown {
    // A file from another node may already belong to an object when its reservation comes.
    if (message.operation === 'reserve' && message.args.instance.startsWith('term:')) {
      const { file } = message.args;
      if (this.row('SELECT 1 FROM garbage WHERE file=?', file)) throw notLeading();
      if (this.row('SELECT 1 FROM missing WHERE file=?', file)) return 'missing';
      if (existsSync(this.pathOf(file))) return 'present';
    }
    if (message.operation === 'release') this.stored.delete(message.args.file);
    if (message.operation === 'forget') for (const file of [...message.args.files, ...message.args.kept ?? []]) this.removing.delete(file);
    const result = super.dispatch(message);
    // Files that an entry would publish must stay, even if nobody here waits for it any more.
    if (message.operation !== 'garbage') return result;
    const undecided = new Set(this.log.entries(this.applied + 1, Infinity).flatMap(({ published = [] }) => published));
    const files = (result as string[]).filter((file) => !undecided.has(file));
    for (const file of files) {
      this.removing.add(file);
      this.stored.delete(file);
    }
    return files;
  }

  private get logIsLong(): boolean {
    const { entries, bytes } = this.cluster.maximumLog ?? usualLog;
    return this.log.last - this.log.first > entries || this.log.bytes > bytes;
  }

  /** Shortens the log. Its changes have to be safe in the database first. */
  private compact(): void {
    const keep = Math.min(this.applied, ...this.holds);
    const until = Math.min(keep, this.log.first + Math.floor((this.log.last - this.log.first) / 2));
    if (until < this.log.first || until > this.applied) return;
    this.alone(() => { this.settle(this.applied, this.log.termAt(this.applied)!); }, 'FULL');
    this.log.compact(until);
  }

  // Joining a cluster

  private found(cluster: string, members: Members): void {
    if (this.raft) throw new Error('This node belongs to a cluster already');
    this.members = members;
    // This node belongs to the cluster from the moment when its log says so. Before that, it can still start again.
    this.alone(() => { this.settle(1, 1, cluster); }, 'FULL');
    this.log.found(cluster);
    this.applied = 1;
    this.participate();
    // By then the others know that there is a cluster.
    this.raft!.hurry(600);
  }

  private joinCluster(cluster: string): void {
    if (this.raft) throw new Error('This node belongs to a cluster already');
    this.log.cluster = cluster;
    this.participate();
  }

  /** Replaces everything that the nodes share by a copy from the leader, and compares it with the files that are here. */
  private install(file: string): void {
    const { raft } = this;
    if (!raft || raft.role === 'leader') throw notLeading();
    this.db.prepare('ATTACH ? AS copy').run(file);
    let state;
    try {
      state = this.row('SELECT * FROM copy.cluster');
      if (!state || state.cluster !== this.log.cluster) throw new Error('The copy of the database is from another cluster');
      if (Number(state.applied) <= this.applied) return;
      // What arrived before may have become garbage since. Whether a file is there is looked up again.
      this.stored.clear();
      const { members } = this;
      this.members = JSON.parse(String(state.members)) as Members;
      try {
        this.alone(() => {
          for (const table of [...sharedTables, 'sqlite_sequence']) {
            this.db.exec(`DELETE FROM main.${table}`);
            // A node of an earlier version has no CRCs.
            if (this.row("SELECT 1 FROM copy.sqlite_master WHERE type='table' AND name=?", table)) this.db.exec(`INSERT INTO main.${table} SELECT * FROM copy.${table}`);
          }
          this.compareFiles();
          this.settle(Number(state!.applied), Number(state!.term));
        }, 'FULL');
      } catch (error) { this.members = members; throw error; }
    } finally { this.db.exec('DETACH copy'); }
    this.applied = Number(state.applied);
    this.installedAt = performance.now();
    this.log.restore(this.applied, Number(state.term));
    raft.restored(this.applied);
    this.cluster.notify({ notice: 'files' });
  }

  private compareFiles(): void {
    const root = join(this.directory, 'blobs');
    const present = new Set(readdirSync(root).flatMap((folder) => {
      syncDirectory(join(root, folder));
      return readdirSync(join(root, folder)).map((name) => `${folder}/${name}`);
    }));
    this.db.exec("DELETE FROM missing; DELETE FROM garbage; CREATE TEMP TABLE used (file TEXT PRIMARY KEY) WITHOUT ROWID;");
    this.db.exec("INSERT OR IGNORE INTO used SELECT substr(blob,3) FROM (SELECT blob FROM objects UNION ALL SELECT blob FROM versions UNION ALL SELECT blob FROM parts) WHERE blob GLOB 'f:*'");
    for (const { file } of this.rows('SELECT file FROM used')) {
      if (!present.delete(String(file)) || this.removing.has(String(file))) this.run('INSERT INTO missing(file) VALUES(?)', String(file));
    }
    this.db.exec('DELETE FROM pending WHERE file IN (SELECT file FROM used); DROP TABLE used;');
    const arriving = new Set(this.rows('SELECT file FROM pending WHERE instance=?', termInstance(this.log.term)).map((row) => String(row.file)));
    for (const name of present) {
      const file = name.replace(/\.part$/u, '');
      if (!arriving.has(file)) this.run('INSERT OR IGNORE INTO garbage(file) SELECT ? WHERE NOT EXISTS (SELECT 1 FROM missing WHERE file=?)', file, file);
    }
  }

  override close(): void {
    clearInterval(this.timer);
    this.surrender();
    this.raft = undefined;
    this.refuse(this.shared.splice(0));
    this.log.close();
    super.close();
  }
}
