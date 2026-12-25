import type { IncomingMessage, ServerResponse } from 'node:http';
import type { TLSSocket } from 'node:tls';
import { authorize, isAllowed, type AccessRequest } from './authorization.js';
import type { ClientConnection, ObjectEvent, RelatedObject, S3ServerOptions } from './options.js';
import { anonymous, type Account, type Principal } from '../iam/principal.js';
import { MatchingBudget } from '../iam/pattern.js';
import { normalizeAddress } from '../iam/policy.js';
import { RequestBody, type RequestBodyOptions } from '../protocol/body.js';
import { S3Error } from '../protocol/errors.js';
import { queryValue, type RequestHeaders, type RequestTarget } from '../protocol/request.js';
import { unsignedPayload, type VerifiedSignature } from '../protocol/sigv4.js';
import { xmlDocument, s3Namespace } from '../protocol/xml.js';
import { parseDocument, type DocumentName } from '../protocol/xml-documents.js';
import type { XmlNode } from '../protocol/xml-input.js';
import { changeOrigin } from '../storage/notifications.js';
import type { BucketInfo, ChangeOrigin, ObjectStore } from '../storage/types.js';

export interface ServerSettings extends S3ServerOptions {
  readonly account: Account;
  readonly virtualHosts: readonly string[];
  readonly websiteHosts: readonly string[];
}

const maximumDocumentBytes = 2 * 1024 ** 2;

/** Checks that the server accepts the older signature version where a request uses it. */
export function assertSignatureV2({ signatureV2 = 'links' }: ServerSettings, place: 'links' | 'all'): void {
  if (signatureV2 === 'all' || signatureV2 === place) return;
  throw new S3Error('InvalidRequest', 'The authorization mechanism you have provided is not supported. Please use AWS4-HMAC-SHA256.');
}

/** What the socket of a request says about the client. */
export function connectionOf({ socket }: IncomingMessage): ClientConnection {
  const { encrypted } = socket as TLSSocket;
  const [tlsVersion, cipher] = encrypted ? [(socket as TLSSocket).getProtocol() ?? undefined, (socket as TLSSocket).getCipher().name] : [];
  return { address: socket.remoteAddress ?? '', secure: encrypted === true, ...(tlsVersion ? { tlsVersion } : {}), ...(cipher ? { cipher } : {}) };
}

/** One request and everything the operations need to answer it. */
export class RequestContext {
  principal: Principal = anonymous;
  /** Writes errors in the format of another service than S3. */
  describeError?: (error: S3Error, requestId: string) => { readonly status: number; readonly body: string };
  signature: VerifiedSignature | undefined;
  operation = 'Unknown';
  bucketName: string | undefined;
  key: string | undefined;
  /** Limits the work of all policies together. */
  readonly matchingBudget = new MatchingBudget();
  /** Whether the host named the bucket. */
  virtualHost = false;
  /** Filled in once the bucket has been looked up. */
  bucketInfo: BucketInfo | undefined;
  /** Details for the access log and the metrics. */
  readonly logged: { bytesSent?: number; errorCode?: string; versionId?: string; objectSize?: number; tags?: Readonly<Record<string, string>>; aclRequired?: boolean; related?: RelatedObject[] } = {};
  /** The options of the operation: the request's headers, or the fields of an uploaded form. */
  headers: RequestHeaders;
  /** When the first byte of the response was sent. */
  answeredAt: number | undefined;
  private readonly forwarded: boolean;
  private connection: ClientConnection | undefined;
  private bodyStarted = false;

  constructor(
    readonly request: IncomingMessage,
    readonly response: ServerResponse,
    readonly target: RequestTarget,
    /** The headers as they were sent. */
    readonly sentHeaders: RequestHeaders,
    readonly settings: ServerSettings,
    readonly requestId: string,
    private readonly expectsContinue: boolean,
  ) {
    this.headers = sentHeaders;
    this.forwarded = settings.trustProxy === true;
  }

  get method(): string { return this.request.method ?? ''; }
  get store(): ObjectStore { return this.settings.store; }

  get remoteAddress(): string {
    const forwarded = this.forwarded ? this.sentHeaders.all('x-forwarded-for')?.join(',').split(',').at(-1)?.trim() : undefined;
    return normalizeAddress(forwarded || this.client.address);
  }

  get client(): ClientConnection { return this.connection ??= this.settings.clientOf?.(this.request) ?? connectionOf(this.request); }

  get secure(): boolean {
    return this.client.secure || this.forwarded && this.sentHeaders.all('x-forwarded-proto')?.at(-1)?.split(',').at(-1)?.trim().toLowerCase() === 'https';
  }

  header(name: string): string | undefined { return this.headers.get(name); }
  query(name: string): string | undefined { return queryValue(this.target, name); }

  /** A value that presigned URLs may carry as a query parameter instead of a header. */
  option(name: string): string | undefined {
    const header = this.headers.get(name);
    let found: string | undefined;
    if (this.signature?.type === 'REST-QUERY-STRING') {
      for (const item of this.target.query) {
        if (item.name.toLowerCase() !== name) continue;
        if (found !== undefined && found !== item.value) throw new S3Error('InvalidRequest', `Conflicting values for ${name}`);
        found = item.value;
      }
    }
    if (header !== undefined && found !== undefined && header !== found) throw new S3Error('InvalidRequest', `Conflicting values for ${name}`);
    return header ?? found;
  }

  /** Finds an account by its canonical ID. */
  accountOf(canonicalId: string): Account | undefined {
    const { accounts, account } = this.settings;
    return accounts?.byCanonicalId(canonicalId) ?? (canonicalId === account.canonicalId ? account : undefined);
  }

  async bucket(): Promise<BucketInfo> { return this.bucketInfo ??= await this.store.getBucket(this.bucketName!); }

  // Permissions

  /** Fails with AccessDenied unless policies and access control lists allow the action. */
  authorize(request: AccessRequest): Promise<void> { return authorize(this, request); }
  isAllowed(request: AccessRequest): Promise<boolean> { return isAllowed(this, request); }

  // Request body

  /** The bytes of the request body as they arrive. Clients that wait for permission to send them get it now. */
  rawBody(): AsyncIterable<Uint8Array> {
    if (!this.bodyStarted && this.expectsContinue) this.response.writeContinue();
    this.bodyStarted = true;
    return this.request.iterator({ destroyOnReturn: false }) as AsyncIterable<Uint8Array>;
  }

  body(options: Omit<RequestBodyOptions, 'maximumBytes'> & { readonly maximumBytes?: number }): RequestBody {
    const source: AsyncIterable<Uint8Array> = { [Symbol.asyncIterator]: () => this.rawBody()[Symbol.asyncIterator]() };
    const signature = this.signature ?? {
      payloadHash: this.headers.get('x-amz-content-sha256') ?? unsignedPayload, seedSignature: '',
      verifyChunk: () => false, verifyTrailer: () => false,
    };
    return new RequestBody(source, signature, this.headers, this.target, {
      // As at AWS. Larger objects need a multipart upload, whose parts have CRCs and copies of their own.
      ...options, maximumBytes: options.maximumBytes ?? this.settings.maximumObjectBytes ?? 5 * 1024 ** 3,
    });
  }

  async document(options: { readonly maximumBytes?: number; readonly verifyDeclared?: boolean } = {}): Promise<Buffer> {
    const chunks: Uint8Array[] = [];
    try {
      const body = this.body({ maximumBytes: options.maximumBytes ?? maximumDocumentBytes, verifyDeclared: options.verifyDeclared ?? true });
      for await (const chunk of body) chunks.push(chunk);
    } catch (error) {
      if (error instanceof S3Error && error.code === 'EntityTooLarge') {
        throw new S3Error('MaxMessageLengthExceeded', 'Your request was too big.', { details: { MaxMessageLengthBytes: options.maximumBytes ?? maximumDocumentBytes } });
      }
      throw error;
    }
    return Buffer.concat(chunks);
  }

  async xml(name: DocumentName, options: { readonly maximumBytes?: number; readonly verifyDeclared?: boolean } = {}): Promise<XmlNode> {
    const bytes = await this.document(options);
    if (!bytes.length) throw new S3Error('MissingRequestBodyError', 'Request Body is empty');
    return parseDocument(bytes, name);
  }

  // Responses

  /** Sends the status and headers. The body follows separately. */
  begin(status: number, headers: Readonly<Record<string, string | number | undefined>> = {}): void {
    for (const [name, value] of Object.entries(headers)) if (value !== undefined) this.response.setHeader(name, value);
    this.answeredAt = performance.now();
    this.response.writeHead(status);
  }

  respond(status: number, headers: Readonly<Record<string, string | number | undefined>> = {}, body?: string | Uint8Array): void {
    const { response } = this;
    for (const [name, value] of Object.entries(headers)) if (value !== undefined) response.setHeader(name, value);
    if (body !== undefined) response.setHeader('content-length', Buffer.byteLength(body));
    else if (status !== 204 && status !== 304 && !response.hasHeader('content-length')) response.setHeader('content-length', 0);
    this.begin(status);
    response.end(this.method === 'HEAD' ? undefined : body);
  }

  respondXml(root: string, contents: string, headers: Readonly<Record<string, string | number | undefined>> = {}, status = 200): void {
    this.respond(status, { 'content-type': 'application/xml', ...headers }, xmlDocument(root, contents, s3Namespace));
  }

  /** What the store has to record with a change if the bucket has notifications. */
  origin(bucket: BucketInfo, ...events: string[]): { origin?: ChangeOrigin } {
    return changeOrigin(bucket, this.settings.eventTargets, events, {
      requestId: this.requestId, principalId: this.principal.userId, remoteAddress: this.remoteAddress,
    });
  }

  /** Tells event subscribers about a finished change. */
  emit(event: Omit<ObjectEvent, 'at' | 'bucket' | 'key'> & { readonly key?: string }): void {
    if (!this.settings.onEvent) return;
    try {
      this.settings.onEvent({
        at: Date.now(), bucket: this.bucketName!, key: this.key!, requestId: this.requestId, principal: this.principal,
        remoteAddress: this.remoteAddress, ...event,
      });
    } catch (error) { this.settings.onError?.(error, this.requestId); }
  }
}
