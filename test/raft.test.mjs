// Runs many small clusters with a network that loses, delays and reorders messages, and with nodes that stop, pause, and lose their disks.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { electionMs, LeadershipLostError, Raft } from '../dist/cluster/raft.js';

/** Random numbers that are the same in every run. */
function randomFrom(seed) {
  let state = seed;
  return () => {
    state = state + 0x6d2b79f5 | 0;
    let value = Math.imul(state ^ state >>> 15, 1 | state);
    value = value + Math.imul(value ^ value >>> 7, 61 | value) ^ value;
    return ((value ^ value >>> 14) >>> 0) / 2 ** 32;
  };
}

class MemoryLog {
  term = 1; vote = undefined; first = 1; list = []; before = 0;
  get last() { return this.first + this.list.length - 1; }
  termAt(index) { return index === this.first - 1 ? this.before : this.list[index - this.first]?.term; }
  entries(from, bytes = 5) { return this.list.slice(from - this.first, from - this.first + Math.min(bytes, 5)); }
  promise(term, vote) {
    assert.ok(term > this.term || term === this.term && (this.vote === undefined || this.vote === vote));
    Object.assign(this, { term, vote });
  }
  append(entries) { this.list.splice(entries[0].index - this.first, Infinity, ...entries); }
  compact(index) { this.before = this.termAt(index); this.list.splice(0, index - this.first + 1); this.first = index + 1; }
  reset(index, term) { Object.assign(this, { first: index + 1, before: term, list: [] }); }
}

class Simulation {
  now = 0; queue = []; nodes = new Map(); committed = []; leaders = new Map(); lives = 0; cut = new Set(); confirmed = 0; written = 0; restored = 0;
  constructor(seed, size, { loss = 0.02, delay = 20, yields = false } = {}) {
    Object.assign(this, { random: randomFrom(seed), loss, delay, yields });
    this.names = Array.from({ length: size }, (_, index) => `n${index}`);
    const members = Object.fromEntries(this.names.map((name) => [name, `life-${name}`]));
    for (const name of this.names) this.nodes.set(name, { name, life: members[name], log: new MemoryLog(), state: { applied: 0, term: 0, values: [], members: {} } });
    // The first node founds the cluster.
    const founder = this.nodes.get('n0');
    founder.log.append([{ index: 1, term: 1, members, by: 'n0' }]);
    founder.state = { applied: 1, term: 1, values: [], members };
    this.committed[1] = founder.log.list[0];
    for (const node of this.nodes.values()) this.start(node);
  }
  pick(list) { return list[Math.floor(this.random() * list.length)]; }
  start(node) {
    node.running = true;
    node.paused = 0;
    node.raft = new Raft({
      name: node.name, nodes: this.names, life: node.life, storage: node.log, applied: node.state.applied, members: () => node.state.members, now: this.now, random: this.random,
      send: (to, message) => {
        if (this.random() < this.loss) return;
        const times = this.random() < 0.01 ? 2 : 1;
        for (let copy = 0; copy < times; copy++) this.queue.push({ at: this.now + 1 + this.random() * this.delay, from: node.name, life: node.life, to, message: structuredClone(message) });
      },
      committed: (index) => { this.apply(node, index); },
      changed: (role) => {
        if (role !== 'leader') return;
        const { term } = node.log;
        assert.ok(!this.leaders.has(term), `two leaders in term ${term}`);
        this.leaders.set(term, node.name);
      },
    });
  }
  apply(node, index) {
    for (let next = node.state.applied + 1; next <= index; next++) {
      const [entry] = node.log.entries(next);
      assert.equal(entry.index, next);
      this.committed[next] ??= entry;
      assert.deepEqual(entry, this.committed[next], `entry ${next} differs on ${node.name}`);
      node.state = { applied: next, term: entry.term, values: entry.data ? [...node.state.values, entry.data] : node.state.values, members: entry.members ?? node.state.members };
    }
  }
  stop(node) { node.running = false; node.raft = undefined; }
  wipe(node) {
    this.stop(node);
    Object.assign(node, { life: `life-${++this.lives}`, log: new MemoryLog(), state: { applied: 0, term: 0, values: [], members: {} } });
    this.start(node);
  }
  /** What the server around the algorithm does. */
  serve(node) {
    const { raft, log } = node;
    if (raft.ready) {
      const members = raft.admissible();
      if (members) raft.propose({ members });
      else if (this.random() < 0.2) { raft.propose({ data: `v${++this.written}` }); }
    }
    if (this.yields && this.random() < 0.001) raft.yield();
    if (raft.role === 'leader' && this.random() < 0.05) {
      const known = this.committed.length - 1;
      raft.confirm().then(() => { assert.ok(node.state.applied >= known, 'a read missed a write'); this.confirmed++; }, (error) => { assert.ok(error instanceof LeadershipLostError); });
    }
    if (this.random() < 0.002 && node.state.applied >= log.first + 5) log.compact(node.state.applied - 3);
  }
  async step(milliseconds = 5) {
    this.now += milliseconds;
    const due = this.queue.filter(({ at }) => at <= this.now).sort((a, b) => a.at - b.at);
    this.queue = this.queue.filter(({ at }) => at > this.now);
    for (const mail of due) {
      const { from, to, life, message } = mail;
      const node = this.nodes.get(to);
      if (!node.running || this.cut.has(from) !== this.cut.has(to)) continue;
      if (node.paused > this.now) { this.queue.push({ ...mail, at: node.paused }); continue; }
      if (message.type === 'behind' && message.term >= node.log.term) {
        // Takes over the whole state.
        const leader = this.nodes.get(from);
        if (leader.running && leader.state.applied > node.state.applied) {
          const { applied, term } = leader.state;
          node.state = structuredClone(leader.state);
          if (node.log.termAt(applied) === term) node.log.compact(applied); else node.log.reset(applied, term);
          node.raft.restored(applied);
          this.restored++;
        }
      }
      node.raft.receive(from, life, message);
    }
    for (const node of this.nodes.values()) {
      if (!node.running || node.paused > this.now) continue;
      node.raft.tick(this.now);
      this.serve(node);
    }
    await undefined;
  }
  async run(steps, trouble) { for (let step = 0; step < steps; step++) { trouble?.(); await this.step(); } }
  async heal() {
    this.cut.clear();
    this.loss = 0;
    for (const node of this.nodes.values()) if (!node.running) this.start(node);
    const before = this.committed.length;
    await this.run(6000);
    assert.ok(this.committed.length > before + 20, `the cluster works again: ${before} ${this.committed.length} ${[...this.nodes.values()].map(({ name, raft, log, state, life }) => [name, raft.role, log.term, raft.commit, log.last, state.applied, life === state.members[name]])}`);
    const applied = [...this.nodes.values()].map(({ state }) => state.applied);
    assert.ok(Math.min(...applied) >= this.committed.length - 60, `everybody follows: ${applied} of ${this.committed.length}`);
    for (const { state, name, life } of this.nodes.values()) assert.equal(state.members[name], life);
  }
}

test('a cluster chooses one leader, and another one when that stops', async () => {
  const cluster = new Simulation(1, 3, { loss: 0 });
  await cluster.run(2000);
  assert.equal(cluster.leaders.size, 1);
  // Only the founder can be the first, since the others have nothing.
  const [[, first]] = cluster.leaders;
  assert.equal(first, 'n0');
  const written = cluster.committed.length;
  assert.ok(written > 100 && cluster.confirmed > 10);
  cluster.stop(cluster.nodes.get(first));
  await cluster.run(Math.ceil(electionMs * 3 / 5));
  assert.ok(cluster.leaders.size > 1 && cluster.committed.length > written);
  await cluster.heal();
});

test('a leader that is about to stop hands over at once', async () => {
  const cluster = new Simulation(3, 3, { loss: 0 });
  await cluster.run(2000);
  const leader = [...cluster.nodes.values()].find(({ raft }) => raft.role === 'leader');
  assert.ok([...cluster.nodes.values()].every((node) => node === leader || !node.raft.yield()));
  while (!leader.raft.ready) await cluster.step();
  assert.ok(leader.raft.yield());
  await cluster.run(30);
  assert.ok(leader.raft.role === 'follower' && leader.raft.leader !== undefined && leader.raft.leader !== leader.name);
  await cluster.heal();
});

test('nothing is decided without a majority', async () => {
  const cluster = new Simulation(2, 5, { loss: 0 });
  await cluster.run(2000);
  cluster.cut.add('n0').add('n1');
  await cluster.run(200);
  const [before, confirmed] = [cluster.committed.length, cluster.confirmed];
  for (const name of ['n2', 'n3']) cluster.stop(cluster.nodes.get(name));
  await cluster.run(3000);
  assert.ok(cluster.committed.length <= before + 1 && cluster.confirmed <= confirmed);
  await cluster.heal();
});

test('what is committed stays, whatever happens to a minority', async () => {
  let [written, confirmed, restored, lives, elections] = [0, 0, 0, 0, 0];
  const rounds = Number(process.env.S3_TEST_RAFT_ROUNDS ?? 60);
  for (let seed = 1; seed <= rounds; seed++) {
    const size = [3, 5, 7][seed % 3];
    const cluster = new Simulation(seed * 7919, size, { loss: seed % 4 * 0.05, delay: seed % 5 ? 20 : 400, yields: seed % 2 === 0 });
    const minority = (size - 1) / 2;
    let wiped;
    await cluster.run(1500);
    await cluster.run(8000, () => {
      const dice = cluster.random();
      const node = cluster.nodes.get(cluster.pick(cluster.names));
      const down = [...cluster.nodes.values()].filter(({ running }) => !running).length;
      if (dice < 0.002 && node.running) cluster.stop(node);
      else if (dice < 0.006 && !node.running) cluster.start(node);
      else if (dice < 0.008) { cluster.cut.clear(); for (const name of cluster.names) if (cluster.random() < 0.4) cluster.cut.add(name); }
      else if (dice < 0.011) cluster.cut.clear();
      else if (dice < 0.013) node.paused = cluster.now + cluster.random() * 8000;
      else if (dice < 0.0145 && down < minority && cluster.committed.length > 2) {
        // A node may lose its disk only while a majority of the others still has everything.
        const whole = [...cluster.nodes.values()].filter((other) => other !== node && Object.values(cluster.committed.findLast((entry) => entry?.members).members).includes(other.life)).length;
        if (whole > size - 1 - minority || !wiped) { if (whole >= size - minority) { cluster.wipe(node); wiped = node; } }
      }
    });
    try { await cluster.heal(); } catch (error) { error.message += ` (seed ${seed})`; throw error; }
    written += cluster.committed.length; confirmed += cluster.confirmed; restored += cluster.restored; lives += cluster.lives; elections += cluster.leaders.size;
  }
  assert.ok(written > 1000 && confirmed > 100 && restored > 5 && lives > 5 && elections > rounds * 2, `${written} ${confirmed} ${restored} ${lives} ${elections}`);
});

/** One node, whose messages from the others are written by hand. */
function single(nodes, entries, { term = 1, applied = 1, members = Object.fromEntries(nodes.map((name) => [name, name])) } = {}) {
  const log = new MemoryLog();
  log.append(entries);
  log.term = term;
  const sent = [];
  const raft = new Raft({
    name: nodes[0], nodes, life: nodes[0], storage: log, applied, members: () => members, now: 0, random: () => 0,
    send: (to, message) => { sent.push([to, message]); }, committed: () => {}, changed: () => {},
  });
  const elect = (voters, more = {}) => {
    for (let now = 0; now <= electionMs; now += 100) raft.tick(now);
    for (const trial of [true, false]) for (const [name, life] of voters) raft.receive(name, life, { type: 'vote', term: log.term + (trial ? 1 : 0), trial, granted: true, holds: false, ...more[name] });
  };
  return { raft, log, sent, elect };
}
const first = { index: 1, term: 1, members: {}, by: 'a' };

test('an entry of an earlier term counts only together with one of the current term', () => {
  // The famous figure 8 of the paper: the entry could still be replaced, although a majority has it.
  const { raft, log, elect } = single(['a', 'b', 'c'], [first, { index: 2, term: 2, data: 'old' }], { term: 3 });
  elect([['b', 'b']]);
  assert.deepEqual([raft.role, log.term, log.last], ['leader', 4, 3]);
  raft.receive('b', 'b', { type: 'appended', term: 4, ok: true, index: 2, round: 1 });
  assert.equal(raft.commit, 1);
  raft.receive('b', 'b', { type: 'appended', term: 4, ok: true, index: 3, round: 2 });
  assert.equal(raft.commit, 3);
});

test('a node in a new life counts once a majority of the others has had the entry about it', () => {
  const nodes = ['a', 'b', 'c', 'd', 'e'];
  const entries = [first, { index: 2, term: 1, members: { a: 'a', b: 'b', c: 'new', d: 'd', e: 'e' }, by: 'b' }];
  const role = (voters, more) => { const node = single(nodes, entries); node.elect(voters, more); return node.raft.role; };
  assert.equal(role([['c', 'new'], ['d', 'd']]), 'trial');
  assert.equal(role([['c', 'new'], ['d', 'd']], { c: { holds: true } }), 'trial');
  assert.equal(role([['c', 'new'], ['d', 'd']], { d: { holds: true } }), 'leader');
  assert.equal(role([['c', 'c'], ['d', 'd']]), 'leader');
  assert.equal(role([['c', 'other'], ['d', 'd']], { d: { holds: true } }), 'trial');
  // It knows the entry about itself, but not whether anybody else has it.
  const joining = single(nodes, [first, { index: 2, term: 1, members: { a: 'a' }, by: 'b' }], { members: { a: 'lost', b: 'b', c: 'c', d: 'd', e: 'e' } });
  joining.elect([]);
  assert.deepEqual([joining.raft.role, joining.sent], ['follower', []]);
});

test('an entry about members is on disk before others count on it, and none is overlooked', () => {
  const { raft, log, sent, elect } = single(['a', 'b', 'c'], [first]);
  elect([['b', 'b']]);
  raft.receive('b', 'b', { type: 'appended', term: 2, ok: true, index: 2, round: 1 });
  raft.receive('c', 'c', { type: 'appended', term: 2, ok: true, index: 2, round: 1 });
  sent.length = 0;
  const append = log.append.bind(log);
  log.append = (entries) => { assert.deepEqual(sent, []); append(entries); };
  raft.propose({ members: { a: 'a', b: 'b', c: 'new' } });
  assert.deepEqual(sent.map(([to, { index, lastTerm, entries }]) => [to, index, lastTerm, entries.length]), [['b', 2, 2, 1], ['c', 2, 2, 1]]);

  // Two changes of members, of which this node knows only the first one to be committed later.
  const entries = [first, { index: 2, term: 1, members: { a: 'a', b: 'b', c: 'new' }, by: 'b' }, { index: 3, term: 1, members: { a: 'a', b: 'newer', c: 'new' }, by: 'c' }];
  const both = single(['a', 'b', 'c'], entries);
  both.elect([['b', 'newer']]);
  assert.equal(both.raft.role, 'leader');
});

test('a long message counts as a sign of life while it is on its way', () => {
  const { raft } = single(['a', 'b', 'c'], [first]);
  raft.receive('b', 'b', { type: 'append', term: 1, index: 1, lastTerm: 1, entries: [], commit: 1, round: 1 });
  for (let now = 0; now < electionMs * 4; now += 100) { raft.tick(now); if (now < electionMs * 3) raft.noteSign('b'); else break; }
  assert.deepEqual([raft.role, raft.leader], ['follower', 'b']);
  for (let now = electionMs * 3; now <= electionMs * 5; now += 100) { raft.tick(now); raft.noteSign('c'); }
  assert.equal(raft.role, 'trial');
});
