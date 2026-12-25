// Two nodes with a slow or silent network between them.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { connect, createServer } from 'node:net';
import { test } from 'node:test';
import tls from 'node:tls';
import { FileCopyThread } from '../dist/cluster/file-copy-threads.js';
import { splitAddress, Transport } from '../dist/cluster/transport.js';
import { eventually, freePort, tick } from './support/server.mjs';

const secret = 'a secret that only the nodes of the cluster know';

async function pair(t, bytesPerSecond) {
  const ports = [await freePort(), await freePort()];
  const wire = createServer((socket) => {
    const other = connect(ports[1], '127.0.0.1');
    socket.on('data', (data) => { other.write(data); socket.pause(); setTimeout(() => socket.resume(), data.length / bytesPerSecond * 1000); });
    other.on('data', (data) => socket.write(data));
    for (const [from, to] of [[socket, other], [other, socket]]) from.on('error', () => {}).on('close', () => to.destroy());
  }).listen(0, '127.0.0.1');
  await once(wire, 'listening');
  const seen = { refusals: [], sockets: new Set(), messages: [], signs: { a: 0, b: 0 } };
  const make = (name, nodes) => new Transport({ name, nodes, secret }, {
    request: (request, response) => { seen.sockets.add(request.socket); response.end('ok'); }, forwarded: (_request, response) => response.end(), refused: (_node, otherVersion) => { seen.refusals.push(otherVersion); }, state: () => ({ life: name, cluster: seen.clusters?.[name] ?? 'one' }),
    message: (node, life, message) => { seen.messages.push([node, life, message]); }, alive: () => { seen.signs[name]++; },
  });
  const a = make('a', { a: `127.0.0.1:${ports[0]}`, b: `127.0.0.1:${wire.address().port}` });
  const b = make('b', { a: `127.0.0.1:${ports[0]}`, b: `127.0.0.1:${ports[1]}` });
  await Promise.all([a.listen(), b.listen()]);
  t.after(async () => { await Promise.all([a.close(), b.close()]); wire.close(); });
  return { a, b, seen, port: ports[1] };
}

test('a message that takes long arrives, and both sides know meanwhile that the other one is there', async (t) => {
  const { a, seen } = await pair(t, 5e6);
  const data = randomBytes(25_000_000);
  const heartbeat = { type: 'append', term: 1, index: 0, lastTerm: 0, entries: [], commit: 0, round: 1 };
  a.send('b', { ...heartbeat, entries: [{ index: 1, term: 1, data }, { index: 2, term: 1, published: ['x'] }] });
  for (let count = 0; count < 100 && seen.messages.length < 3; count++) { await tick(200); a.send('b', heartbeat); }
  assert.deepEqual(seen.messages[0].slice(0, 2), ['a', 'a']);
  assert.ok(data.equals(seen.messages[0][2].entries[0].data));
  assert.deepEqual(seen.messages[0][2].entries[1], { index: 2, term: 1, published: ['x'] });
  assert.ok(seen.signs.a > 5 && seen.signs.b > 5, JSON.stringify(seen.signs));
  assert.deepEqual(seen.messages[1][2], heartbeat);
});

test('strangers at the port for nodes get nothing and do no harm', async (t) => {
  const { a, seen, port } = await pair(t, 1e9);
  for (const what of [randomBytes(5000), 'GET /state HTTP/1.1\r\nHost: x\r\n\r\n', Buffer.from('1603010200', 'hex')]) {
    for (let count = 0; count < 20; count++) {
      const socket = connect(port, '127.0.0.1');
      socket.on('error', () => {}).write(what);
      setTimeout(() => socket.destroy(), count * 5);
    }
  }
  for (const [identity, psk] of [['s3-platform', Buffer.alloc(32)], ['other', Buffer.from(secret).subarray(0, 32)]]) {
    const socket = tls.connect({ port, host: '127.0.0.1', ciphers: 'DHE-PSK-AES256-GCM-SHA384', minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', pskCallback: () => ({ psk, identity }), checkServerIdentity: () => undefined });
    await assert.rejects(once(socket, 'secureConnect'));
  }
  const response = await a.ask('b', '/state');
  assert.equal(response.statusCode, 200);
  response.resume();
  a.send('b', { type: 'yield', term: 7 });
  await eventually(() => { assert.deepEqual(seen.messages, [['a', 'a', { type: 'yield', term: 7 }]]); });
  a.send('nobody', { type: 'yield', term: 7 });
});

test('a node that refuses says whether the versions fit', async (t) => {
  const { a, seen } = await pair(t, 1e9);
  seen.clusters = { b: 'two' };
  a.send('b', { type: 'append', term: 1, index: 0, lastTerm: 0, entries: [], commit: 0, round: 1 });
  await eventually(() => assert.ok(seen.refusals.length));
  assert.equal(seen.refusals[0], false);
});

test('requests between nodes use a connection again', async (t) => {
  const { a, seen } = await pair(t, 1e9);
  for (let count = 0; count < 10; count++) {
    const response = await a.ask('b', '/state');
    for await (const chunk of response) assert.equal(String(chunk), 'ok');
    await tick(5);
  }
  assert.equal(seen.sockets.size, 1);
});

test('addresses of nodes have a host and a port', () => {
  assert.deepEqual([splitAddress('10.0.0.1:9100'), splitAddress('[::1]:1'), splitAddress('node.example:65535')], [{ host: '10.0.0.1', port: 9100 }, { host: '::1', port: 1 }, { host: 'node.example', port: 65_535 }]);
  for (const wrong of ['node', 'node:0', 'node:65536', '::1:80', ':80', 'node:']) assert.throws(() => splitAddress(wrong), /not an address with a port/u);
});

test('a thread sends the copies of files, and nothing waits for it after a failure', async (t) => {
  const [ports, received, dropped] = [{ a: await freePort(), b: await freePort(), c: await freePort() }, new Map(), []];
  const nodes = Object.fromEntries(Object.entries(ports).map(([name, port]) => [name, `127.0.0.1:${port}`]));
  let answer = 200;
  const nobody = () => {};
  const b = new Transport({ name: 'b', nodes, secret }, {
    request: async (request, response, node) => {
      const chunks = [];
      // A copy that is given up breaks off its request.
      try { for await (const chunk of request) chunks.push(chunk); } catch { response.destroy(); return; }
      if (request.method === 'DELETE') dropped.push(request.url); else received.set(request.url, { node, data: Buffer.concat(chunks) });
      response.writeHead(answer).end();
    },
    forwarded: nobody, message: nobody, alive: nobody, refused: nobody, state: () => ({ life: 'b' }),
  });
  await b.listen();
  const copies = new FileCopyThread({ name: 'a', nodes, secret });
  t.after(async () => { await copies.close(); await b.close(); });

  // Node c is not there. One other node is enough for three.
  const data = randomBytes(3_000_000);
  const copy = copies.copy('ab/0123', 7, ['b', 'c'], 1);
  assert.equal(copy.term, 7);
  await copy.write([data.subarray(0, 1_000_000), data.subarray(1_000_000, 1_000_001)]);
  await copy.write([data.subarray(1_000_001)]);
  await copy.finish();
  assert.deepEqual(received.get('/files/ab/0123?term=7'), { node: 'a', data });
  // The file could not be finished here after all, so the others are told that it is not used.
  copy.abort();
  await eventually(() => assert.deepEqual(dropped, ['/files/ab/0123?term=7']));

  // Too few nodes take it.
  answer = 503;
  const refused = copies.copy('ab/4567', 7, ['b', 'c'], 1);
  await refused.write([data]);
  await assert.rejects(refused.finish(), (error) => error.code === 'ServiceUnavailable');
  refused.abort();
  await eventually(() => assert.deepEqual(dropped, ['/files/ab/0123?term=7', '/files/ab/4567?term=7']));

  // Nothing that was asked waits after the copy has been given up.
  const given = copies.copy('ab/89ab', 7, ['b', 'c'], 2);
  const writing = given.write([data]);
  given.abort();
  await assert.rejects(writing, (error) => error.code === 'ServiceUnavailable');

  await copies.close();
  assert.throws(() => copies.copy('ab/cdef', 7, ['b'], 1), (error) => error.code === 'ServiceUnavailable');
});
