import { createHash } from 'node:crypto';
import { Agent as HttpAgent, request as httpRequest, type IncomingHttpHeaders, type IncomingMessage } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { pipeline } from 'node:stream/promises';
import { signRequest, type SigningCredentials } from '../protocol/sign-request.js';
import { unsignedPayload } from '../protocol/sigv4.js';
import { childText, parseXml } from '../protocol/xml-input.js';

/** An S3 server, and the access key to use there. */
export interface S3Endpoint extends SigningCredentials {
  /** Address of the server, such as https://s3.example.com. */
  readonly endpoint: string;
  /** Signing region of the server. The default is us-east-1. */
  readonly region?: string;
}

export interface ClientRequest {
  readonly method: string;
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | { readonly size: number; readonly data: AsyncIterable<Uint8Array> };
}

export interface ClientResponse {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
}

/** The server could not be reached, or the connection broke. */
export class ConnectionError extends Error {}

/** The server answered with an error. */
export class ResponseError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }

  static from({ status, body }: ClientResponse): ResponseError {
    try {
      const root = parseXml(body, 'Error');
      return new ResponseError(status, childText(root, 'Code', true), `${childText(root, 'Code')}: ${childText(root, 'Message') ?? `status ${status}`}`);
    } catch { return new ResponseError(status, '', `The server answered with status ${status}`); }
  }
}

const maximumResponseBytes = 4 * 1024 ** 2;
/** A connection on which nothing happens for so long is given up. */
const idleMs = 120_000;

async function readResponse(response: IncomingMessage): Promise<ClientResponse> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response as AsyncIterable<Buffer>) {
    if ((size += chunk.length) > maximumResponseBytes) throw new Error('The response is too large');
    chunks.push(chunk);
  }
  return { status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(chunks) };
}

/** Sends signed requests to an S3 server. */
export class S3Client {
  private readonly url: URL;
  private readonly agent: HttpAgent | HttpsAgent;

  constructor(private readonly server: S3Endpoint) {
    const url = URL.canParse(server.endpoint) ? new URL(server.endpoint) : undefined;
    if (!url || !/^https?:$/u.test(url.protocol) || url.pathname !== '/' || url.search || url.username) {
      throw new TypeError(`${JSON.stringify(server.endpoint)} is not the address of a server, such as https://s3.example.com`);
    }
    this.url = url;
    this.agent = this.url.protocol === 'https:' ? new HttpsAgent({ keepAlive: true }) : new HttpAgent({ keepAlive: true });
  }

  /** Gives successful answers, and fails with a ResponseError or a ConnectionError otherwise. */
  async send({ method, path, query, headers, body = '' }: ClientRequest, signal: AbortSignal): Promise<ClientResponse> {
    const text = typeof body === 'string' ? body : undefined;
    const signed = signRequest({
      method, host: this.url.host, path, ...(query ? { query } : {}),
      headers: { ...headers, ...(text ? { 'content-md5': createHash('md5').update(text).digest('base64') } : {}) },
      payloadHash: text === undefined ? unsignedPayload : createHash('sha256').update(text).digest('hex'),
    }, this.server, this.server.region ?? 'us-east-1');
    const size = typeof body === 'string' ? Buffer.byteLength(body) : body.size;
    const request = (this.url.protocol === 'https:' ? httpsRequest : httpRequest)({
      method, hostname: this.url.hostname.replace(/^\[|\]$/gu, ''), ...(this.url.port ? { port: this.url.port } : {}), path: signed.target,
      headers: { ...signed.headers, 'content-length': size }, agent: this.agent, timeout: idleMs, signal,
    });
    request.on('timeout', () => { request.destroy(new Error('The server does not answer')); });
    const answer = new Promise<ClientResponse>((resolve, reject) => {
      request.on('error', reject).on('response', (response) => { readResponse(response).then(resolve, reject); });
    });
    let unreadable: { readonly error: unknown } | undefined;
    if (typeof body === 'string') request.end(body);
    else {
      const { data } = body;
      const watched = async function* () { try { yield* data; } catch (error) { unreadable = { error }; throw error; } };
      // An error breaks the request, which reports it.
      pipeline(watched, request).catch(() => {});
    }
    let response: ClientResponse;
    try { response = await answer; }
    catch (error) {
      if (unreadable) throw unreadable.error;
      throw new ConnectionError(`${this.url.host}: ${error instanceof Error ? error.message : 'The connection failed'}`, { cause: error });
    } finally { if (!request.writableFinished) request.destroy(); }
    if (response.status < 200 || response.status > 299) throw ResponseError.from(response);
    return response;
  }

  /** Closes idle connections. */
  close(): void { this.agent.destroy(); }
}
