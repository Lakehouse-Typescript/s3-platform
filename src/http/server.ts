import { randomBytes } from 'node:crypto';
import { createServer, STATUS_CODES, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createTlsServer, type ServerOptions as TlsServerOptions } from 'node:https';
import type { Duplex } from 'node:stream';
import { admitToBucket } from './bucket-access.js';
import { assertSignatureV2, RequestContext, type ServerSettings } from './context.js';
import { handleControlRequest, isControlRequest, selectResource } from './control-service.js';
import { addCorsHeaders, preflight } from './cors.js';
import { identityService } from './identity-service.js';
import { matchingMetrics } from './metrics-config.js';
import type { RequestRecord, S3ServerOptions } from './options.js';
import { postObject } from './post-object.js';
import { handleQueryRequest, isQueryRequest } from './query-api.js';
import { findRoute, isBucketCall } from './router.js';
import { tokenService } from './token-service.js';
import { validateBucketName, validateKey } from './validation.js';
import { serveWebsite } from './website.js';
import { rootPrincipal, type Principal } from '../iam/principal.js';
import { createAccount, defaultAccountId, type AccessCredential } from '../iam/static.js';
import { S3Error } from '../protocol/errors.js';
import { objectLocation, parseRequestTarget, RequestHeaders, type RequestTarget } from '../protocol/request.js';
import { isSignatureV2, verifySignatureV2 } from '../protocol/sigv2.js';
import { isSignatureV4, verifySignatureV4 } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement } from '../protocol/xml.js';

/** Answers S3 requests. Works as the request listener of any Node.js HTTP server. */
export interface S3RequestHandler {
  (request: IncomingMessage, response: ServerResponse): void;
  /** Handles a request whose client waits for permission to send its body. Connect it to the server's checkContinue event. */
  readonly checkContinue: (request: IncomingMessage, response: ServerResponse) => void;
  /** Resolves once every running request has finished. */
  waitForIdle(): Promise<void>;
}

/** Bytes to read and discard after refusing an upload, so the client gets to see the answer. */
const maximumDrainBytes = 32 * 1024 ** 2;
const drainTimeoutMs = 10_000;
const keptHeaders = /^(?:access-control-|vary$|server$|x-amz-(?:request-id|id-2)$)/u;

let randomPool = Buffer.alloc(0);
/** Random bytes for request IDs. Drawing them in blocks saves a system call per request. */
function randomId(size: number): Buffer {
  if (randomPool.length < size) randomPool = randomBytes(8192);
  const value = randomPool.subarray(0, size);
  randomPool = randomPool.subarray(size);
  return value;
}

function list(value: string | readonly string[] | undefined): readonly string[] {
  return (value === undefined ? [] : typeof value === 'string' ? [value] : value).map((item) => item.toLowerCase().replace(/^\.+/u, ''));
}

async function authenticate(context: RequestContext, principalOf: (credential: AccessCredential) => Principal): Promise<void> {
  const { target, headers, method, settings } = context;
  if (isSignatureV4(target, headers)) context.signature = await verifySignatureV4(method, target, headers, settings);
  else if (isSignatureV2(target, headers)) {
    assertSignatureV2(settings, headers.has('authorization') ? 'all' : 'links');
    context.signature = await verifySignatureV2(method, target, headers, settings, context.virtualHost ? context.bucketName : undefined);
  } else {
    if (headers.has('authorization')) throw new S3Error('InvalidArgument', 'Unsupported Authorization Type', { details: { ArgumentName: 'Authorization' } });
    return;
  }
  context.principal = principalOf(context.signature.credential);
}

async function dispatch(context: RequestContext, principalOf: (credential: AccessCredential) => Principal): Promise<void> {
  const { method, bucketName, key } = context;
  if (method === 'OPTIONS') { context.operation = 'PreflightRequest'; return preflight(context); }
  if (isControlRequest(context)) {
    selectResource(context);
    await authenticate(context, principalOf);
    return handleControlRequest(context);
  }
  if (isQueryRequest(context)) return handleQueryRequest(context, [tokenService, identityService], principalOf);
  if (bucketName !== undefined) validateBucketName(bucketName);
  await addCorsHeaders(context);
  const form = method === 'POST' && bucketName !== undefined && key === undefined && !context.target.query.some(({ name }) => isBucketCall(name));
  if (form) {
    context.operation = 'PostObject';
    if (!/^multipart\/form-data\s*;/iu.test(context.header('content-type') ?? '')) {
      throw new S3Error('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold', {
        details: { Condition: 'Bucket POST must be of the enclosure-type multipart/form-data' },
      });
    }
    return postObject(context, principalOf);
  }
  await authenticate(context, principalOf);
  const { operation, handle } = findRoute(context);
  context.operation = operation;
  if (key !== undefined) validateKey(key);
  if (bucketName !== undefined && operation !== 'CreateBucket') await admitToBucket(context);
  await handle(context);
}

/** Reads what is left of a refused upload. Closing the connection right away could make the client miss the answer. */
export function finishRequest(request: IncomingMessage, response: ServerResponse): void {
  if (request.complete || request.destroyed) { response.end(); return; }
  let received = 0;
  const finish = () => {
    clearTimeout(timer);
    request.off('data', count);
    response.end();
  };
  const abandon = () => {
    response.shouldKeepAlive = false;
    finish();
    request.socket.destroySoon();
  };
  const count = (chunk: Buffer) => { if ((received += chunk.length) > maximumDrainBytes) abandon(); };
  const timer = setTimeout(abandon, drainTimeoutMs);
  timer.unref();
  request.on('data', count);
  request.once('end', finish);
  request.once('error', finish);
  // A reader that stopped halfway still listens, and data only flows without it.
  request.removeAllListeners('readable');
  request.resume();
}

/** Gives a response the headers that every one has. */
function identify(response: ServerResponse): string {
  const requestId = randomId(8).toString('hex').toUpperCase();
  response.setHeader('x-amz-request-id', requestId);
  response.setHeader('x-amz-id-2', randomId(24).toString('base64'));
  response.setHeader('server', 's3-platform');
  return requestId;
}

/** Answers a request that nobody can handle. */
export function refuseRequest(request: IncomingMessage, response: ServerResponse, error: S3Error): void {
  identify(response);
  sendError(request, response, error, decodedPath(request.url?.replace(/\?.*$/u, '') ?? '/'), undefined);
}

function describeError(error: S3Error, requestId: string, hostId: string, resource: string): string {
  const details = Object.entries(error.details).map(([name, value]) => xmlElement(name, value)).join('');
  return xmlDocument('Error', xmlElement('Code', error.code) + xmlElement('Message', error.message) + details +
    xmlElement('Resource', resource) + xmlElement('RequestId', requestId) + xmlElement('HostId', hostId));
}

function sendError(request: IncomingMessage, response: ServerResponse, error: S3Error, resource: string, describe: RequestContext['describeError']): void {
  if (response.headersSent || response.destroyed) { response.destroy(); return; }
  for (const name of response.getHeaderNames()) if (!keptHeaders.test(name)) response.removeHeader(name);
  for (const [name, value] of Object.entries(error.headers)) response.setHeader(name, value);
  const requestId = String(response.getHeader('x-amz-request-id'));
  const { status, body: text } = describe?.(error, requestId) ??
    { status: error.status, body: describeError(error, requestId, String(response.getHeader('x-amz-id-2')), resource) };
  const body = Buffer.from(text);
  response.setHeader('content-type', 'application/xml');
  if (request.method === 'HEAD') { response.writeHead(status); response.end(); return; }
  response.setHeader('content-length', body.length);
  const oversized = Number(request.headers['content-length'] ?? 0) > maximumDrainBytes && !request.complete;
  if (oversized) response.setHeader('connection', 'close');
  response.writeHead(status);
  response.write(body);
  finishRequest(request, response);
}

/** Parts of a presigned URL that would let a reader of the logs use it, or decrypt the object. */
const secretParameters = /([?&](?:x-amz-signature|signature|x-amz-security-token|x-amz-(?:copy-source-)?server-side-encryption-customer-key)=)[^&]+/giu;

function loggedTarget(target: string): string {
  return target.includes('?') ? target.replace(secretParameters, '$1REDACTED') : target;
}

function createRecord(context: RequestContext, startedAt: number, startedTime: number, errorCode: string | undefined): RequestRecord {
  const { request, response, signature, bucketInfo, logged, sentHeaders, client, principal } = context;
  const text = (name: string) => sentHeaders.all(name)?.[0];
  const optional = <K extends string, V>(name: K, value: V | undefined) => (value === undefined ? {} : { [name]: value }) as { readonly [P in K]?: V };
  const filters = bucketInfo ? matchingMetrics(bucketInfo, context.operation, context.key, logged.tags) : [];
  const now = performance.now();
  const length = Number(response.getHeader('content-length') ?? 0);
  return {
    requestId: context.requestId, hostId: String(response.getHeader('x-amz-id-2')), operation: context.operation, method: context.method, target: loggedTarget(request.url ?? '/'),
    status: response.statusCode,
    startedAt: startedTime, durationMs: now - startedAt, turnaroundMs: (context.answeredAt ?? now) - startedAt,
    bytesReceived: Number(text('content-length') ?? 0), bytesSent: context.method === 'HEAD' || response.statusCode === 304 ? 0 : logged.bytesSent ?? length,
    remoteAddress: context.remoteAddress, completed: response.writableFinished,
    ...optional('errorCode', errorCode ?? logged.errorCode), ...(principal.type === 'anonymous' ? {} : { principal }), ...optional('accessKeyId', signature?.accessKeyId),
    ...optional('bucket', context.bucketName), ...optional('bucketOwner', bucketInfo?.owner), ...optional('key', context.key),
    ...optional('versionId', logged.versionId), ...optional('objectSize', logged.objectSize),
    ...optional('aclRequired', logged.aclRequired), ...optional('related', logged.related), ...(filters.length ? { metricsFilters: filters } : {}), ...optional('userAgent', text('user-agent')),
    ...optional('referer', text('referer')), ...optional('host', text('host')), ...optional('signatureVersion', signature?.version),
    ...optional('authenticationType', signature?.type), ...optional('tlsVersion', client.tlsVersion), ...optional('cipher', client.cipher),
  };
}

/** Creates the handler that turns HTTP requests into operations on the store. */
export function createS3RequestHandler(options: S3ServerOptions): S3RequestHandler {
  if (!/^[a-z0-9-]+$/u.test(options.region)) throw new TypeError('Invalid S3 region');
  const settings: ServerSettings = {
    ...options, account: options.defaultAccount ?? options.accounts?.byId(defaultAccountId) ?? createAccount({ id: defaultAccountId }),
    virtualHosts: list(options.virtualHostSuffix), websiteHosts: list(options.websiteHostSuffix),
  };
  const defaultPrincipal = rootPrincipal(settings.account);
  const principalOf = (credential: AccessCredential) => credential.principal ?? defaultPrincipal;
  const active = new Set<Promise<void>>();
  const report = (error: unknown, requestId: string) => {
    try { options.onError?.(error, requestId); } catch { /* Error reporting must not interrupt the response. */ }
  };

  const handle = async (request: IncomingMessage, response: ServerResponse, expectsContinue: boolean): Promise<void> => {
    const [startedAt, startedTime] = [performance.now(), Date.now()];
    const requestId = identify(response);
    // Failures of the connection show up where the data is read or written.
    request.on('error', () => {});
    response.on('error', () => {});
    let target: RequestTarget = { path: '/', query: [] };
    let context: RequestContext | undefined;
    let errorCode: string | undefined;
    try {
      const headers = RequestHeaders.fromRaw(request.rawHeaders);
      context = new RequestContext(request, response, target, headers, settings, requestId, expectsContinue);
      target = parseRequestTarget(request.url ?? '/');
      const host = headers.get('host') ?? '';
      const website = settings.websiteHosts.length ? objectLocation(target, host, settings.websiteHosts) : undefined;
      const location = website?.virtualHost ? website : objectLocation(target, host, settings.virtualHosts);
      context = new RequestContext(request, response, target, headers, settings, requestId, expectsContinue);
      context.bucketName = location.bucket;
      context.key = location.key;
      context.virtualHost = location.virtualHost === true;
      await (website?.virtualHost ? serveWebsite(context) : dispatch(context, principalOf));
    } catch (error) {
      // A client that went away needs no answer, and it is no fault of the server.
      const gone = request.destroyed && !request.complete || response.destroyed;
      if (!(error instanceof S3Error) && !gone) report(error, requestId);
      const failure = error instanceof S3Error ? error : gone ? new S3Error('RequestTimeout', 'The client closed the connection.')
        : new S3Error('InternalError', 'We encountered an internal error. Please try again.', { cause: error });
      errorCode = failure.code;
      sendError(request, response, failure, decodedPath(target.path), context?.describeError);
    }
    if (!response.writableFinished && !response.destroyed) await new Promise<void>((resolve) => { response.once('close', resolve); });
    if (options.onRequest && context) {
      try { options.onRequest(createRecord(context, startedAt, startedTime, errorCode)); } catch (error) { report(error, requestId); }
    }
  };

  const start = (request: IncomingMessage, response: ServerResponse, expectsContinue: boolean) => {
    const task = handle(request, response, expectsContinue).catch((error: unknown) => {
      report(error, String(response.getHeader('x-amz-request-id')));
      response.destroy();
    });
    active.add(task);
    void task.finally(() => active.delete(task));
  };
  return Object.assign((request: IncomingMessage, response: ServerResponse) => start(request, response, false), {
    checkContinue: (request: IncomingMessage, response: ServerResponse) => start(request, response, true),
    waitForIdle: async () => { while (active.size) await Promise.allSettled([...active]); },
  });
}

function decodedPath(path: string): string {
  try { return decodeURIComponent(path); } catch { return path; }
}

/** The latest request on each connection. */
const exchanges = new WeakMap<Duplex, { readonly request: IncomingMessage; readonly response: ServerResponse }>();

/** Answers what cannot be read as HTTP, unless a request that came before it is still being answered. */
function refuseConnection(error: Error & { readonly code?: string }, socket: Duplex): void {
  const exchange = exchanges.get(socket);
  if (exchange?.request.complete && !exchange.response.writableFinished && !exchange.response.destroyed) {
    exchange.response.shouldKeepAlive = false;
    exchange.response.once('finish', () => { socket.end(); });
    return;
  }
  if (!socket.writable || error.code === 'ECONNRESET' || exchange?.response.headersSent && !exchange.response.writableFinished) { socket.destroy(); return; }
  const failure = error.code === 'HPE_HEADER_OVERFLOW'
    ? new S3Error('RequestHeaderSectionTooLarge', 'Your request header section exceeds the maximum allowed size.')
    : error.code === 'ERR_HTTP_REQUEST_TIMEOUT'
      ? new S3Error('RequestTimeout', 'Your socket connection to the server was not read from or written to within the timeout period.')
      : new S3Error('BadRequest', 'An error occurred when parsing the HTTP request.');
  const body = xmlDocument('Error', xmlElement('Code', failure.code) + xmlElement('Message', failure.message));
  socket.end(`HTTP/1.1 ${failure.status} ${STATUS_CODES[failure.status]}\r\nContent-Type: application/xml\r\nContent-Length: ${Buffer.byteLength(body)}\r\n` +
    `Connection: close\r\n\r\n${body}`, () => { socket.destroy(); });
}

/** Connects a handler to a server and sets timeouts that suit uploads of any length. */
export function attachS3Handler(server: Server, handler: S3RequestHandler): void {
  const remember = (request: IncomingMessage, response: ServerResponse) => { exchanges.set(request.socket, { request, response }); };
  for (const event of ['request', 'checkContinue', 'checkExpectation']) server.on(event, remember);
  server.on('request', handler);
  server.on('checkContinue', handler.checkContinue);
  // HTTP lets servers ignore expectations they do not know.
  server.on('checkExpectation', handler);
  server.on('clientError', refuseConnection);
  // An upload may take hours. What must not happen is that it stands still.
  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;
  server.setTimeout(300_000);
}

/** Creates an HTTP server, or an HTTPS server when TLS options are given. */
export function createS3Server(options: S3ServerOptions, tls?: TlsServerOptions): Server {
  const handler = createS3RequestHandler(options);
  const settings = { maxHeaderSize: 65_536 };
  const server = tls ? createTlsServer({ ...settings, ...tls }) : createServer(settings);
  attachS3Handler(server, handler);
  return server;
}
