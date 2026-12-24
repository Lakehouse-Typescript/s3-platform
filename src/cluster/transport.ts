import { hkdfSync } from 'node:crypto';
import { once } from 'node:events';
import type { ClientRequest, IncomingMessage, OutgoingHttpHeaders, RequestOptions, ServerResponse } from 'node:http';
import { Agent, createServer, request as httpsRequest, type Server } from 'node:https';
import type { Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import type { ConnectionOptions } from 'node:tls';
import type { Entry, Message } from './raft.js';

/** The nodes of a cluster, from the file that each of them gets. */
export interface ClusterConfiguration {
  /** The name of this node. */
  readonly name: string;
  /** Where the nodes find each other, as host:port by name. */
  readonly nodes: Readonly<Record<string, string>>;
  /** Whoever has this can do anything. */
  readonly secret: string;
  /** The address to listen on, if it is not the one that the other nodes use. */
  readonly host?: string;
}

const identity = 's3-platform';
/** Changes with the messages between nodes, and with the tables that they share. */
const protocol = '2';
// Both ends have the secret, so there is no need for certificates. Every connection gets keys of its own.
const ciphers = 'DHE-PSK-AES256-GCM-SHA384';
const connectMs = 3_000;
const maximumFrame = 1024 ** 3;
const maximumWaiting = 64 * 1024 ** 2;
const maximumEarly = 20;
/** What a node answers on the connection for messages. */
const [wholeMessage, partOfMessage] = ['.', '+'];
const signMs = 200;
/** The system finds out within about 15 seconds that the machine at the other end is gone. */
const quietMs = 5000;
export const clientHeader = 'x-s3-platform-client';

export function splitAddress(address: string): { host: string; port: number } {
  const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})$/u.exec(address);
  const port = Number(match?.[3]);
  if (!match || port < 1 || port > 65_535) throw new Error(`${JSON.stringify(address)} is not an address with a port, such as 10.0.0.1:9100`);
  return { host: match[1] ?? match[2]!, port };
}

/** Sends messages in the order in which they are given, and forgets those that it cannot send. */
class Link {
  private socket: Socket | undefined;
  private connecting = false;
  /** What was sent while the connection is made. An election would fail without the first messages. */
  private waiting: Message[] = [];
  private retry: NodeJS.Timeout | undefined;
  private closed = false;
  /** When the oldest message was sent that the other side has not confirmed. */
  private unheard: number | undefined;

  constructor(private readonly open: () => Promise<Socket>, private readonly alive: () => void) {}

  send(message: Message): void {
    const { socket } = this;
    if (!socket) {
      this.connect();
      if (this.connecting) this.waiting = [...this.waiting.slice(-maximumEarly), message];
      return;
    }
    const now = performance.now();
    // After a network failure the system would go on for minutes with a connection that the other side has lost.
    if (this.unheard !== undefined && now - this.unheard > connectMs) { socket.destroy(); return; }
    // A slow connection is of more use than a new one. What is missing is sent again later.
    if (socket.writableLength > maximumWaiting) return;
    this.unheard ??= now;
    socket.cork();
    for (const piece of encode(message)) socket.write(piece);
    socket.uncork();
  }

  private connect(): void {
    if (this.connecting || this.closed || this.retry) return;
    this.connecting = true;
    this.open().then((socket) => {
      this.connecting = false;
      if (this.closed) { socket.destroy(); return; }
      this.socket = socket;
      this.unheard = undefined;
      socket.setNoDelay(true);
      socket.on('data', (data: Buffer) => {
        this.unheard = undefined;
        if (data.includes(partOfMessage)) this.alive();
      });
      socket.on('error', () => {});
      socket.on('close', () => { if (this.socket === socket) this.socket = undefined; });
      for (const message of this.waiting.splice(0)) this.send(message);
    }, () => {
      this.connecting = false;
      this.waiting = [];
      this.retry = setTimeout(() => { this.retry = undefined; }, 200);
      this.retry.unref();
    });
  }

  close(): void {
    this.closed = true;
    clearTimeout(this.retry);
    this.socket?.destroy();
  }
}

/** A message as two lengths, JSON, and the binary parts of its entries. */
function encode(message: Message): Uint8Array[] {
  const data = message.type === 'append' ? message.entries.map((entry) => entry.data ?? new Uint8Array()) : [];
  const text = message.type === 'append' ? { ...message, entries: message.entries.map(({ data: bytes, ...entry }) => ({ ...entry, size: bytes?.byteLength ?? -1 })) } : message;
  const json = Buffer.from(JSON.stringify(text));
  const head = Buffer.alloc(8);
  head.writeUInt32BE(json.length);
  head.writeUInt32BE(data.reduce((total, bytes) => total + bytes.byteLength, 0), 4);
  return [head, json, ...data.filter((bytes) => bytes.byteLength)];
}

function decode(json: Buffer, data: Buffer): Message {
  const message = JSON.parse(json.toString()) as Message & { entries?: (Entry & { size: number })[] };
  if (message.type !== 'append') return message;
  let position = 0;
  return { ...message, entries: (message.entries as (Entry & { size: number })[]).map(({ size, ...entry }) => size < 0 ? entry : { ...entry, data: data.subarray(position, position += size) }) };
}

async function readMessages(socket: Socket, receive: (message: Message) => void, alive: () => void): Promise<void> {
  let chunks: Buffer[] = [];
  let length = 0;
  let needed = 8;
  let answered = performance.now();
  for await (const chunk of socket as AsyncIterable<Buffer>) {
    chunks.push(chunk);
    length += chunk.length;
    if (length < needed && performance.now() - answered > signMs) {
      answered = performance.now();
      socket.write(partOfMessage);
      alive();
    }
    while (length >= needed) {
      const bytes = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, length);
      chunks = [bytes];
      const [text, data] = [bytes.readUInt32BE(), bytes.readUInt32BE(4)];
      needed = 8 + text + data;
      if (needed > maximumFrame) throw new RangeError('A message between nodes is too long');
      if (length < needed) break;
      receive(decode(bytes.subarray(8, 8 + text), bytes.subarray(8 + text, needed)));
      answered = performance.now();
      socket.write(wholeMessage);
      length -= needed;
      chunks = length ? [bytes.subarray(needed)] : [];
      needed = 8;
    }
  }
}

export interface Handlers {
  /** Answers requests of other nodes. */
  readonly request: (request: IncomingMessage, response: ServerResponse, node: string) => void;
  /** Answers requests of S3 clients that another node has passed on. */
  readonly forwarded: (request: IncomingMessage, response: ServerResponse, expectsContinue: boolean) => void;
  readonly message: (node: string, life: string, message: Message) => void;
  /** A part of a long message from or to another node has arrived. */
  readonly alive: (node: string) => void;
  /** Another node does not see this one as a member of the same cluster, at least not yet. */
  readonly refused: (node: string, otherVersion: boolean) => void;
  /** The life of this node, and the cluster that it belongs to. */
  readonly state: () => { readonly life: string; readonly cluster?: string };
}

/** Starts requests to other nodes. A thread that sends files has one of its own. */
export class PeerClient {
  readonly key: Buffer;
  readonly security: ConnectionOptions;
  private readonly agent: Agent;

  constructor(private readonly configuration: ClusterConfiguration) {
    this.key = Buffer.from(hkdfSync('sha256', configuration.secret, '', 's3-platform cluster', 32));
    this.security = { ciphers, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', checkServerIdentity: () => undefined, pskCallback: () => ({ psk: this.key, identity }) };
    // Options of a request that are functions would keep it from using a connection of an earlier one.
    this.agent = new Agent({ keepAlive: true, maxFreeSockets: 32, scheduling: 'lifo', maxCachedSessions: 0, ...this.security });
  }

  /** Starts a request to another node. */
  request(node: string, options: RequestOptions & { readonly headers?: OutgoingHttpHeaders | readonly string[] }): ClientRequest {
    const { host, port } = splitAddress(this.configuration.nodes[node]!);
    const own = { 'x-node': this.configuration.name };
    const request = httpsRequest({
      agent: this.agent, ...options, host, port, ...(options.agent === false ? this.security : {}),
      headers: Array.isArray(options.headers) ? options.headers as string[] : { ...own, ...options.headers as OutgoingHttpHeaders },
    });
    // A machine that is gone does not even refuse connections.
    request.once('socket', (socket) => {
      if (!socket.connecting) return;
      const timer = setTimeout(() => { request.destroy(new Error('The other node does not answer')); }, connectMs);
      const done = () => { clearTimeout(timer); };
      socket.once('secureConnect', done).once('close', done);
    });
    return request;
  }

  /** Sends a request without a body, and waits for the head of the answer. */
  async ask(node: string, path: string, { method = 'GET', headers = {}, timeoutMs = 10_000 }: { method?: string; headers?: OutgoingHttpHeaders; timeoutMs?: number } = {}): Promise<IncomingMessage> {
    const request = this.request(node, { path, method, headers });
    request.end();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { request.destroy(new Error('The other node does not answer')); }, timeoutMs);
      request.once('response', (response) => { clearTimeout(timer); resolve(response); });
      request.on('error', (error) => { clearTimeout(timer); reject(error); });
    });
  }

  close(): void { this.agent.destroy(); }
}

/** Connects a node to the others. All of it goes over one port, encrypted. */
export class Transport {
  private readonly server: Server;
  private readonly links = new Map<string, Link>();
  private readonly client: PeerClient;
  private readonly sockets = new Set<Socket>();

  constructor(private readonly configuration: ClusterConfiguration, private readonly handlers: Handlers) {
    this.client = new PeerClient(configuration);
    const { key } = this.client;
    this.server = createServer({
      ciphers, dhparam: 'auto', minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', maxHeaderSize: 131_072, requireHostHeader: false, pskCallback: (_socket, name) => name === identity ? key : null, handshakeTimeout: connectMs, keepAlive: true, keepAliveInitialDelay: quietMs,
    });
    // An upload may stand still for as long as its client likes.
    Object.assign(this.server, { requestTimeout: 0, headersTimeout: 60_000, keepAliveTimeout: 65_000 });
    this.server.setTimeout(0);
    const answer = (request: IncomingMessage, response: ServerResponse, expectsContinue: boolean) => {
      if (request.headers[clientHeader] !== undefined) this.handlers.forwarded(request, response, expectsContinue);
      else this.handlers.request(request, response, String(request.headers['x-node']));
    };
    this.server.on('request', (request, response) => { answer(request, response, false); });
    // HTTP lets servers ignore expectations they do not know.
    this.server.on('checkExpectation', (request, response) => { answer(request, response, false); });
    this.server.on('checkContinue', (request, response) => { answer(request, response, true); });
    this.server.on('upgrade', (request: IncomingMessage, socket: Socket) => { this.accept(request, socket); });
    this.server.on('connection', (socket: Socket) => { this.sockets.add(socket); socket.once('close', () => this.sockets.delete(socket)); });
    this.server.on('tlsClientError', () => {});
    for (const [name] of Object.entries(configuration.nodes)) if (name !== configuration.name) this.links.set(name, new Link(() => this.connect(name), () => { this.handlers.alive(name); }));
  }

  async listen(): Promise<void> {
    const { nodes, name, host } = this.configuration;
    const own = splitAddress(nodes[name]!);
    this.server.listen(own.port, host ?? own.host);
    await once(this.server, 'listening');
  }

  private accept(request: IncomingMessage, socket: Socket): void {
    socket.on('error', () => {});
    const { cluster } = this.handlers.state();
    const node = String(request.headers['x-node']);
    const life = String(request.headers['x-life']);
    if (cluster === undefined || request.headers['x-cluster'] !== cluster || request.headers['x-protocol'] !== protocol || !this.links.has(node)) { socket.end(`HTTP/1.1 409 Conflict\r\nConnection: close\r\nX-Protocol: ${protocol}\r\n\r\n`); return; }
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: raft\r\n\r\n');
    socket.setNoDelay(true);
    readMessages(socket, (message) => { this.handlers.message(node, life, message); }, () => { this.handlers.alive(node); }).catch(() => {}).finally(() => { socket.destroy(); });
  }

  private async connect(node: string): Promise<Socket> {
    const { life, cluster } = this.handlers.state();
    if (cluster === undefined) throw new Error('This node does not belong to a cluster');
    const request = this.request(node, { path: '/raft', agent: false, headers: { connection: 'Upgrade', upgrade: 'raft', 'x-life': life, 'x-cluster': cluster, 'x-protocol': protocol } });
    request.end();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { request.destroy(new Error('The other node does not answer')); }, connectMs);
      request.once('upgrade', (_response: IncomingMessage, socket: Duplex) => { clearTimeout(timer); resolve(socket as Socket); });
      request.once('response', (response: IncomingMessage) => {
        response.resume();
        request.destroy(new Error('The other node refuses'));
        this.handlers.refused(node, response.headers['x-protocol'] !== protocol);
      });
      request.once('error', (error) => { clearTimeout(timer); reject(error); });
    });
  }

  send(node: string, message: Message): void { this.links.get(node)?.send(message); }

  request(...args: Parameters<PeerClient['request']>): ClientRequest { return this.client.request(...args); }
  ask(...args: Parameters<PeerClient['ask']>): Promise<IncomingMessage> { return this.client.ask(...args); }

  async close(): Promise<void> {
    for (const link of this.links.values()) link.close();
    this.client.close();
    const closed = this.server.listening ? once(this.server, 'close') : undefined;
    this.server.close();
    for (const socket of this.sockets) socket.destroy();
    await closed;
  }
}
