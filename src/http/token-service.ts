import { conditionValues, identityDecision } from './authorization.js';
import type { RequestContext } from './context.js';
import { evaluatePolicies, type PolicyRequest } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import type { SessionRequest, TemporaryCredentials } from '../iam/sessions.js';
import type { AccessCredential } from '../iam/static.js';
import { S3Error } from '../protocol/errors.js';
import { verifySignatureV4 } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement, xmlWrap } from '../protocol/xml.js';

const namespace = 'https://sts.amazonaws.com/doc/2011-06-15/';
const maximumRequestBytes = 64 * 1024;
const [hour, day] = [3600, 86_400];
/** The longest session of a role that another session assumed, as at AWS. */
const maximumChainedSeconds = hour;

/** Error codes that have another name in this service, with their status. */
const errorCodes: Readonly<Record<string, readonly [code: string, status: number]>> = {
  ExpiredToken: ['ExpiredTokenException', 403],
  InvalidAccessKeyId: ['InvalidClientTokenId', 403],
  InvalidArgument: ['ValidationError', 400],
  InvalidToken: ['InvalidClientTokenId', 403],
  MalformedPolicy: ['MalformedPolicyDocument', 400],
  NotImplemented: ['InvalidAction', 400],
};

/** Requests to the token service share the endpoint with S3. No S3 operation has a form for the root as its target. */
export function isTokenRequest({ method, bucketName, key, headers }: RequestContext): boolean {
  return method === 'POST' && bucketName === undefined && key === undefined &&
    /^application\/x-www-form-urlencoded\s*(?:;|$)/iu.test(headers.get('content-type') ?? '');
}

/** Describes an error the way clients of this service expect it. */
function describeError(error: S3Error, requestId: string): { readonly status: number; readonly body: string } {
  const [code, status] = errorCodes[error.code] ?? [error.code, error.status];
  const contents = xmlElement('Type', status < 500 ? 'Sender' : 'Receiver') + xmlElement('Code', code) + xmlElement('Message', error.message);
  return { status, body: xmlDocument('ErrorResponse', xmlWrap('Error', contents) + xmlElement('RequestId', requestId), namespace) };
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

/** The parameters of a call. One that would restrict the session must not be ignored, so all others are refused. */
class Parameters {
  constructor(private readonly form: URLSearchParams, known: readonly string[]) {
    for (const name of form.keys()) {
      if (name !== 'Action' && name !== 'Version' && !known.includes(name)) throw new S3Error('InvalidArgument', `The parameter ${name} is not supported`);
    }
  }

  text(name: string, pattern: RegExp): string | undefined {
    const value = this.form.get(name) ?? undefined;
    if (value !== undefined && !pattern.test(value)) throw new S3Error('InvalidArgument', `Invalid value for ${name}`);
    return value;
  }

  required(name: string, pattern: RegExp): string {
    return this.text(name, pattern) ?? missing(name);
  }

  policy(): { readonly policy?: string } {
    const policy = this.text('Policy', /^[\t\n\r\u0020-\u00ff]{1,2048}$/u);
    return policy === undefined ? {} : { policy };
  }

  seconds(standard: number, maximum: number): number {
    const seconds = Number(this.text('DurationSeconds', /^\d{1,9}$/u) ?? Math.min(standard, maximum));
    if (seconds < 900 || seconds > maximum) throw new S3Error('InvalidArgument', `DurationSeconds must be between 900 and ${maximum}`);
    return seconds;
  }
}

function missing(name: string): never { throw new S3Error('InvalidArgument', `The parameter ${name} is required`); }

function denied({ arn }: Principal, action: string, resource?: string): never {
  throw new S3Error('AccessDenied', `User: ${arn} is not authorized to perform: ${action}${resource === undefined ? '' : ` on resource: ${resource}`}`);
}

function credentialsXml({ accessKeyId, secretAccessKey, sessionToken, expiresAt }: TemporaryCredentials): string {
  return xmlWrap('Credentials', xmlElement('AccessKeyId', accessKeyId) + xmlElement('SecretAccessKey', secretAccessKey) +
    xmlElement('SessionToken', sessionToken) + xmlElement('Expiration', new Date(expiresAt).toISOString()));
}

/** What the calls have in common: who asks, and with which permanent access key. */
interface Call {
  readonly context: RequestContext;
  readonly parameters: Parameters;
  readonly issuer: string;
  /** Whether the caller uses temporary credentials. */
  readonly temporary: boolean;
}

function issue({ context, issuer }: Call, session: SessionRequest, seconds: number): TemporaryCredentials {
  const { sessions } = context.settings;
  if (!sessions) throw new S3Error('NotImplemented', 'This server does not issue temporary credentials');
  return sessions.issue(issuer, session, seconds);
}

function getCallerIdentity({ context: { principal } }: Call): string {
  return xmlElement('Arn', principal.arn) + xmlElement('UserId', principal.userId) + xmlElement('Account', principal.account!.id);
}

/** Whether the caller may assume a role. The role has to trust them, and in another account their own policies have to agree. */
function assertMayAssume(context: RequestContext, arn: string, conditions: Readonly<Record<string, string | undefined>>): number {
  const { principal } = context;
  const role = context.settings.sessions?.role(arn);
  const request: PolicyRequest = { principal, action: 'sts:AssumeRole', resource: arn, condition: conditionValues(context, { conditions }) };
  const trust = role ? evaluatePolicies([role.trust], request) : 'none';
  const identity = identityDecision(principal, request);
  const trusted = identity === 'allow' ? trust === 'allow' || trust === 'delegate'
    : identity === 'none' && trust === 'allow' && role!.account.id === principal.account?.id && !principal.sessionPolicies;
  // The answer does not tell whether the role exists.
  if (!trusted) denied(principal, 'sts:AssumeRole', arn);
  return role!.maximumSeconds;
}

function assumeRole(call: Call): string {
  const { parameters } = call;
  const role = parameters.required('RoleArn', /^arn:[\w:/+=,.@-]{16,2044}$/u);
  const name = parameters.required('RoleSessionName', /^[\w+=,.@-]{2,64}$/u);
  const externalId = parameters.text('ExternalId', /^[\w+=,.@:/-]{2,1224}$/u);
  const maximum = assertMayAssume(call.context, role, { 'sts:externalid': externalId, 'sts:rolesessionname': name });
  const seconds = parameters.seconds(hour, call.temporary ? Math.min(maximum, maximumChainedSeconds) : maximum);
  const credentials = issue(call, { type: 'role', role, name, ...parameters.policy() }, seconds);
  const { arn, userId } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('AssumedRoleUser', xmlElement('AssumedRoleId', userId) + xmlElement('Arn', arn));
}

function getSessionToken(call: Call): string {
  if (call.temporary) throw new S3Error('AccessDenied', 'Cannot call GetSessionToken with session credentials');
  return credentialsXml(issue(call, { type: 'user' }, call.parameters.seconds(day / 2, 1.5 * day)));
}

function getFederationToken(call: Call): string {
  const { context, parameters } = call;
  const { principal } = context;
  const name = parameters.required('Name', /^[\w+=,.@-]{2,32}$/u);
  if (call.temporary) throw new S3Error('AccessDenied', 'Cannot call GetFederationToken with session credentials');
  const [action, resource] = ['sts:GetFederationToken', `arn:aws:sts::${principal.account!.id}:federated-user/${name}`];
  if (identityDecision(principal, { principal, action, resource, condition: conditionValues(context, {}) }) !== 'allow') denied(principal, action, resource);
  const credentials = issue(call, { type: 'federated', name, ...parameters.policy() }, parameters.seconds(day / 2, 1.5 * day));
  const { arn, userId } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('FederatedUser', xmlElement('Arn', arn) + xmlElement('FederatedUserId', userId));
}

const calls: Readonly<Record<string, { readonly parameters: readonly string[]; readonly run: (call: Call) => string }>> = {
  AssumeRole: { parameters: ['RoleArn', 'RoleSessionName', 'DurationSeconds', 'Policy', 'ExternalId'], run: assumeRole },
  GetCallerIdentity: { parameters: [], run: getCallerIdentity },
  GetFederationToken: { parameters: ['Name', 'DurationSeconds', 'Policy'], run: getFederationToken },
  GetSessionToken: { parameters: ['DurationSeconds'], run: getSessionToken },
};

/** Answers the calls of the AWS Security Token Service that hand out temporary credentials. */
export async function handleTokenRequest(context: RequestContext, principalOf: (credential: AccessCredential) => Principal): Promise<void> {
  const { headers, method, response, settings, target } = context;
  context.describeError = describeError;
  const body = await readForm(context);
  const form = new URLSearchParams(body.toString('utf8'));
  const action = form.get('Action') ?? '';
  if (!headers.has('authorization')) throw new S3Error('AccessDenied', 'Request is missing Authentication Token');
  const signature = await verifySignatureV4(method, target, headers, settings, ['sts'], body);
  const { accessKeyId, credential } = signature;
  context.signature = signature;
  context.principal = principalOf(credential);
  const call = Object.hasOwn(calls, action) ? calls[action] : undefined;
  if (!call) throw new S3Error('NotImplemented', `Could not find operation ${action} for version 2011-06-15`);
  context.operation = action;
  const result = call.run({
    context, parameters: new Parameters(form, call.parameters), issuer: credential.issuer ?? accessKeyId, temporary: credential.sessionToken !== undefined,
  });
  const answer = Buffer.from(xmlDocument(action + 'Response', xmlWrap(action + 'Result', result) +
    xmlWrap('ResponseMetadata', xmlElement('RequestId', context.requestId)), namespace));
  response.writeHead(200, { 'content-type': 'text/xml', 'content-length': answer.length, 'cache-control': 'no-store' });
  response.end(answer);
}
