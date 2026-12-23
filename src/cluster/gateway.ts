import type { IncomingMessage, ServerResponse } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import type { ClusterNode } from './node.js';
import { clientHeader } from './transport.js';
import { connectionOf } from '../http/context.js';
import type { ClientConnection } from '../http/options.js';
import { finishRequest, refuseRequest, type S3RequestHandler } from '../http/server.js';
import { S3Error } from '../protocol/errors.js';

/** So often a node says that it is still working on the request of another one. */
const signMs = 2000;
/** Without a sign for so long the connection is dead, although nobody has said so. */
const quietMs = 6000;
/** After which a machine that has stopped in the middle of an answer counts as gone. */
const silenceMs = 60_000;
/** How long a request waits for somebody to lead. An election takes three to five seconds. */
const patienceMs = 15_000;
/** How long changes that are under way may hold up a node that wants to stop. New ones wait meanwhile. */
const leavingMs = 3000;
/** Marks the answer of a node that does not lead, so that it cannot be mistaken for one to the client. */
const elsewhereHeader = 'x-s3-platform-elsewhere';
/** Headers for the connection between the client and this server only. */
const connectionHeaders = new Set(['connection', 'keep-alive', 'proxy-connection', 'upgrade', clientHeader]);

/** What the headers of a request that is passed on cannot say. */
interface Origin {
  readonly client: ClientConnection;
  /** The client has not said how long the body is. Node.js then announces chunks for some methods, which S3 treats in another way. */
  readonly unannounced?: boolean;
  /** Node.js refuses to send this one without chunks. */
  readonly trailer?: string;
}

const clients = new WeakMap<IncomingMessage, ClientConnection>();
/** The connection of a client whose request came through another node. */
export const clientOf = (request: IncomingMessage): ClientConnection | undefined => clients.get(request);

function withoutHeaders(raw: readonly string[], names: ReadonlySet<string>): string[] {
  const kept: string[] = [];
  for (let index = 0; index < raw.length; index += 2) if (!names.has(raw[index]!.toLowerCase())) kept.push(raw[index]!, raw[index + 1]!);
  return kept;
}

/** Takes the requests of clients. Every node answers reads, once it has made all changes that the leader knows of. The others go to the leader. */
export class Gateway {
  private readonly active = new Set<Promise<void>>();
  /** Changes that this node is making for its own clients, or for those of others. */
  private readonly changes = new Set<Promise<void>>();
  private leaving = false;
  private leaderlessSince: number | undefined;

  /**
   * @param handler Answers requests while this node leads.
   * @param reader Answers reads while it does not.
   */
  constructor(
    private readonly node: ClusterNode, private readonly handler: () => S3RequestHandler | undefined, private readonly reader: () => S3RequestHandler | undefined,
    private readonly report: (error: unknown) => void,
  ) {
    node.watch(({ leader }) => { this.leaderlessSince = leader === undefined ? this.leaderlessSince ?? performance.now() : undefined; });
    node.serve(Object.assign((request: IncomingMessage, response: ServerResponse) => { void this.answerForOther(request, response, false); }, {
      checkContinue: (request: IncomingMessage, response: ServerResponse) => { void this.answerForOther(request, response, true); },
    }));
  }

  /** The listener for the server that clients use. */
  readonly listener: S3RequestHandler = Object.assign((request: IncomingMessage, response: ServerResponse) => { this.start(request, response, false); }, {
    checkContinue: (request: IncomingMessage, response: ServerResponse) => { this.start(request, response, true); },
    waitForIdle: async () => { while (this.active.size) await Promise.allSettled([...this.active]); },
  });

  private start(request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): void {
    // Failures of the connection show up where the data is read or written.
    request.on('error', () => {});
    response.on('error', () => {});
    const task = this.answer(request, response, expectsContinue).catch((error: unknown) => {
      this.report(error);
      response.destroy();
    }).finally(() => { this.active.delete(task); });
    this.active.add(task);
  }

  /** Has the request answered here, if it is certain that this node leads. */
  private async answerHere(request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): Promise<boolean> {
    const handler = this.handler();
    if (!this.node.leads || !handler || this.leaving) return false;
    try { await this.node.confirm(); } catch { return false; }
    if (request.destroyed && !request.complete) return true;
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      const change: Promise<void> = new Promise<void>((resolve) => { response.once('close', resolve); }).finally(() => { this.changes.delete(change); });
      this.changes.add(change);
    }
    if (expectsContinue) handler.checkContinue(request, response); else handler(request, response);
    return true;
  }

  /** Has a read answered from the data of this node, although another one leads. */
  private async readHere(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
    if (request.method !== 'GET' && request.method !== 'HEAD') return false;
    const handler = this.reader();
    if (!handler) return false;
    try { await this.node.catchUp(); } catch { return false; }
    if (!request.destroyed || request.complete) handler(request, response);
    return true;
  }

  /** Lets another node take over before this one stops, so that nobody has to wait for an election. */
  async leave(): Promise<void> {
    this.leaving = true;
    if (!this.node.leads) return;
    await Promise.race([Promise.allSettled([...this.changes]), sleep(leavingMs, undefined, { ref: false })]);
    await this.node.yield();
  }

  private async answerForOther(request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): Promise<void> {
    request.on('error', () => {});
    response.on('error', () => {});
    const sign = () => { if (!response.headersSent && !response.destroyed) response.writeProcessing(); };
    sign();
    const signs = setInterval(sign, signMs);
    response.once('close', () => { clearInterval(signs); });
    try {
      const { client, unannounced = false, trailer } = JSON.parse(String(request.headers[clientHeader])) as Origin;
      clients.set(request, client);
      const added = [clientHeader, ...(unannounced ? ['transfer-encoding'] : [])];
      for (const name of added) delete request.headers[name];
      request.rawHeaders = withoutHeaders(request.rawHeaders, new Set(added));
      if (trailer !== undefined) { request.headers.trailer = trailer; request.rawHeaders.push('Trailer', trailer); }
      if (await this.answerHere(request, response, expectsContinue)) return;
      response.writeHead(421, { [elsewhereHeader]: '1', connection: 'close' }).end();
    } catch (error) {
      this.report(error);
      response.destroy();
    }
  }

  private async answer(request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): Promise<void> {
    // Those who come when there has been no leader for long do not have to wait as long again.
    const deadline = Math.max((this.leaderlessSince ?? performance.now()) + patienceMs, performance.now() + 1000);
    for (let attempt = 0; !request.destroyed || request.complete; attempt++) {
      if (response.destroyed) return;
      if (await this.answerHere(request, response, expectsContinue) || !this.node.leads && !expectsContinue && await this.readHere(request, response)) {
        if (!response.writableFinished && !response.destroyed) await new Promise((resolve) => { response.once('close', resolve); });
        return;
      }
      const { leader, leads } = this.node;
      if (leader !== undefined && !leads && await this.passOn(leader, request, response, expectsContinue) === 'answered') return;
      if (performance.now() > deadline) break;
      if (leader === undefined) await this.node.waitForLeader(deadline); else await sleep(Math.min(20 * 2 ** attempt, 250));
    }
    refuseRequest(request, response, new S3Error('ServiceUnavailable', 'Too few servers of the cluster can be reached. Please try again.'));
  }

  /** Sends a request to the node that leads. Asks for another attempt only if that cannot do anything twice. */
  private passOn(leader: string, request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): Promise<'answered' | 'again'> {
    const { method = 'GET', headers } = request;
    const hasBody = headers['transfer-encoding'] !== undefined || Number(headers['content-length'] ?? 0) > 0;
    const { trailer, 'transfer-encoding': chunks, 'content-length': length } = headers;
    const plain = trailer !== undefined && chunks === undefined;
    const origin: Origin = { client: clientOf(request) ?? connectionOf(request), ...(chunks === undefined && length === undefined ? { unannounced: true } : {}), ...(plain ? { trailer } : {}) };
    return new Promise((resolve) => {
      let [sent, consumed, settled] = [false, false, false];
      const settle = (result: 'answered' | 'again') => { if (!settled) { settled = true; response.off('close', abandon); ignore(); resolve(result); } };
      const upstream = this.node.request(leader, {
        method, path: request.url ?? '/', headers: [...withoutHeaders(request.rawHeaders, plain ? new Set([...connectionHeaders, 'trailer']) : connectionHeaders), clientHeader, JSON.stringify(origin)],
      });
      // A machine that is gone never answers. The connection to it does not break for a long time.
      let timer: NodeJS.Timeout | undefined;
      const lost = () => { upstream.destroy(new Error('The other server does not lead any more')); };
      const unwatch = this.node.watch(({ leader: current }) => {
        // This is said again with every attempt to elect somebody.
        if (current === undefined) { timer ??= setTimeout(lost, patienceMs); return; }
        clearTimeout(timer);
        timer = undefined;
        if (current !== leader) lost();
      });
      let quiet: NodeJS.Timeout | undefined;
      const listen = () => {
        clearTimeout(quiet);
        quiet = setTimeout(() => { upstream.destroy(new Error('The other server has gone silent')); }, quietMs);
      };
      upstream.on('information', listen);
      const ignore = () => { clearTimeout(timer); clearTimeout(quiet); unwatch(); };
      const abandon = () => { upstream.destroy(); settle('answered'); };
      response.once('close', abandon);
      const pipe = () => { consumed = true; request.pipe(upstream); };
      const connected = () => { sent = true; listen(); if (hasBody && !expectsContinue) pipe(); };
      upstream.once('socket', (socket) => { if (socket.connecting) socket.once('secureConnect', connected); else connected(); });
      if (!hasBody) upstream.end(); else if (expectsContinue) upstream.flushHeaders();
      upstream.once('continue', () => {
        if (response.destroyed) return;
        if (expectsContinue) response.writeContinue();
        if (hasBody) pipe();
      });
      upstream.once('error', (error) => {
        if (settled) return;
        if (!sent || !consumed && (method === 'GET' || method === 'HEAD') && !response.headersSent) { settle('again'); return; }
        if (response.headersSent) response.destroy();
        else refuseRequest(request, response, new S3Error('ServiceUnavailable', 'The connection to another server of the cluster broke. Please try again.', { cause: error }));
        settle('answered');
      });
      upstream.once('response', (incoming) => {
        ignore();
        // Nor does it end an answer that it has begun. Long work sends something from time to time, but a slow client can hold everything up.
        upstream.setTimeout(silenceMs, () => { if (!response.writableNeedDrain) upstream.destroy(new Error('The other server has stopped sending')); });
        if (incoming.headers[elsewhereHeader] !== undefined) {
          incoming.resume();
          request.unpipe(upstream);
          upstream.destroy();
          if (consumed) refuseRequest(request, response, new S3Error('ServiceUnavailable', 'Another server of the cluster leads now. Please try again.'));
          settle(consumed ? 'answered' : 'again');
          return;
        }
        const own = new Set(['keep-alive', 'transfer-encoding', ...(incoming.headers.connection === 'close' && headers.connection !== 'close' && !request.complete ? [] : ['connection'])]);
        response.writeHead(incoming.statusCode!, incoming.statusMessage, withoutHeaders(incoming.rawHeaders, own));
        incoming.pipe(response, { end: false });
        incoming.once('end', () => {
          if (request.complete || !hasBody) response.end();
          else {
            request.unpipe(upstream);
            finishRequest(request, response);
          }
          if (!upstream.writableEnded) upstream.destroy();
          settle('answered');
        });
        incoming.once('error', () => { response.destroy(); settle('answered'); });
      });
    });
  }
}
