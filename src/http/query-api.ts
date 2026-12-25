import type { RequestContext } from './context.js';
import type { Principal } from '../iam/principal.js';
import type { AccessCredential } from '../iam/static.js';
import { S3Error } from '../protocol/errors.js';
import { verifySignatureV4 } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement, xmlWrap } from '../protocol/xml.js';

const maximumRequestBytes = 256 * 1024;

const tagKeyPattern = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u;

/** What the calls have in common: who asks, and with which permanent access key. */
export interface QueryCall {
  readonly context: RequestContext;
  readonly parameters: Parameters;
  /** Vouches for the caller. Empty if an action does not need a signature. */
  readonly issuer: string;
  /** Whether the caller uses temporary credentials. */
  readonly temporary: boolean;
}

export interface QueryAction {
  /** The parameters it knows. Lists end in .member. */
  readonly parameters: readonly string[];
  /** Whether it takes something else for a proof of identity than a signature. */
  readonly unsigned?: boolean;
  /** Gives the contents of the result element, or undefined for an action without one. */
  readonly run: (call: QueryCall) => string | undefined | Promise<string | undefined>;
}

/** One of the services beside S3 that take a form and answer with XML. */
export interface QueryService {
  readonly name: string;
  readonly version: string;
  /** Error codes that have another name in this service, with their status. */
  readonly errorCodes: Readonly<Record<string, readonly [code: string, status: number]>>;
  readonly actions: Readonly<Record<string, QueryAction>>;
}

/** These services share the endpoint with S3. No S3 operation has a form for the root as its target. */
export function isQueryRequest({ method, bucketName, key, headers }: RequestContext): boolean {
  return method === 'POST' && bucketName === undefined && key === undefined &&
    /^application\/x-www-form-urlencoded\s*(?:;|$)/iu.test(headers.get('content-type') ?? '');
}

const namespaceOf = ({ name, version }: QueryService) => `https://${name}.amazonaws.com/doc/${version}/`;

/** Describes errors the way clients of a service expect it. */
function errorDescriber(service: QueryService) {
  return (error: S3Error, requestId: string): { readonly status: number; readonly body: string } => {
    const [code, status] = service.errorCodes[error.code] ?? [error.code, error.status];
    const contents = xmlElement('Type', status < 500 ? 'Sender' : 'Receiver') + xmlElement('Code', code) + xmlElement('Message', error.message);
    return { status, body: xmlDocument('ErrorResponse', xmlWrap('Error', contents) + xmlElement('RequestId', requestId), namespaceOf(service)) };
  };
}

async function readForm(context: RequestContext): Promise<Buffer> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of context.rawBody()) {
    if ((size += chunk.length) > maximumRequestBytes) throw new S3Error('InvalidArgument', 'The request is too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function missing(name: string): never { throw new S3Error('InvalidArgument', `The parameter ${name} is required`); }

/** The parameters of a call. One that would restrict something must not be ignored, so all others are refused. */
export class Parameters {
  constructor(private readonly form: URLSearchParams, known: readonly string[]) {
    for (const name of form.keys()) {
      if (name === 'Action' || name === 'Version' || known.includes(name.replace(/\.member\.\d+(?:\.(?:Key|Value|arn))?$/u, '.member'))) continue;
      // This is how clients write an empty list.
      if (known.includes(name + '.member') && !form.get(name)) continue;
      throw new S3Error('InvalidArgument', `The parameter ${name} is not supported`);
    }
  }

  text(name: string, pattern: RegExp): string | undefined {
    const value = this.form.get(name) ?? undefined;
    if (value !== undefined && !pattern.test(value)) throw new S3Error('InvalidArgument', `Invalid value for ${name}`);
    return value;
  }

  required(name: string, pattern: RegExp): string { return this.text(name, pattern) ?? missing(name); }

  integer(name: string, minimum: number, maximum: number, standard: number): number {
    const value = Number(this.text(name, /^\d{1,9}$/u) ?? standard);
    if (value < minimum || value > maximum) throw new S3Error('InvalidArgument', `${name} must be between ${minimum} and ${maximum}`);
    return value;
  }

  /** The items of a list, as far as they are numbered without gaps. */
  list<T>(name: string, read: (item: string) => T | undefined): T[] {
    const items: T[] = [];
    for (let item; (item = read(`${name}.member.${items.length + 1}`)) !== undefined;) items.push(item);
    const given = new Set([...this.form.keys()].filter((key) => key.startsWith(name + '.member.')).map((key) => key.split('.')[2]));
    if (given.size !== items.length) throw new S3Error('InvalidArgument', `Invalid value for ${name}`);
    return items;
  }

  /** The keys and values of the tags that a call names. */
  tags(): (readonly [key: string, value: string])[] {
    return this.list('Tags', (item) => {
      const key = this.text(item + '.Key', tagKeyPattern);
      return key === undefined ? undefined : [key, this.text(item + '.Value', /^/u) ?? ''] as const;
    });
  }

  tagKeys(name: string): string[] { return this.list(name, (item) => this.text(item, tagKeyPattern)); }
}

export function denied({ arn }: Principal, action: string, resource?: string): never {
  throw new S3Error('AccessDenied', `User: ${arn} is not authorized to perform: ${action}${resource === undefined ? '' : ` on resource: ${resource}`}`);
}

/** Answers a call to the first service, or to the one whose version the form names. */
export async function handleQueryRequest(
  context: RequestContext, services: readonly [QueryService, ...QueryService[]], principalOf: (credential: AccessCredential) => Principal,
): Promise<void> {
  const { headers, method, response, settings, target } = context;
  context.describeError = errorDescriber(services[0]);
  const body = await readForm(context);
  const form = new URLSearchParams(body.toString('utf8'));
  const [name, version] = [form.get('Action') ?? '', form.get('Version') ?? services[0].version];
  const service = services.find((item) => item.version === version) ?? services[0];
  context.describeError = errorDescriber(service);
  const action = service.version === version && Object.hasOwn(service.actions, name) ? service.actions[name] : undefined;
  let caller = { issuer: '', temporary: false };
  if (!action?.unsigned) {
    if (!headers.has('authorization')) throw new S3Error('AccessDenied', 'Request is missing Authentication Token');
    const signature = await verifySignatureV4(method, target, headers, settings, [service.name], { content: body, maybeUnsigned: context.secure });
    const { accessKeyId, credential } = signature;
    context.signature = signature;
    context.principal = principalOf(credential);
    caller = { issuer: credential.issuer ?? accessKeyId, temporary: credential.sessionToken !== undefined };
  }
  if (!action) throw new S3Error('NotImplemented', `Could not find operation ${name} for version ${version}`);
  context.operation = name;
  const result = await action.run({ context, parameters: new Parameters(form, action.parameters), ...caller });
  const answer = Buffer.from(xmlDocument(name + 'Response', (result === undefined ? '' : xmlWrap(name + 'Result', result)) +
    xmlWrap('ResponseMetadata', xmlElement('RequestId', context.requestId)), namespaceOf(service)));
  response.writeHead(200, { 'content-type': 'text/xml', 'content-length': answer.length, 'cache-control': 'no-store' });
  response.end(answer);
}
