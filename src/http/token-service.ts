import { conditionValues, identityDecision } from './authorization.js';
import type { RequestContext } from './context.js';
import { denied, type Parameters, type QueryCall, type QueryService } from './query-api.js';
import { evaluatePolicies, type PolicyRequest } from '../iam/policy.js';
import type { SessionRequest, TemporaryCredentials } from '../iam/sessions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';

const [hour, day] = [3600, 86_400];
/** The longest session of a role that another session assumed, as at AWS. */
const maximumChainedSeconds = hour;

function policyParameter(parameters: Parameters): { readonly policy?: string } {
  const policy = parameters.text('Policy', /^[\t\n\r\u0020-\u00ff]{1,2048}$/u);
  return policy === undefined ? {} : { policy };
}

const duration = (parameters: Parameters, standard: number, maximum: number) => parameters.integer('DurationSeconds', 900, maximum, Math.min(standard, maximum));

function credentialsXml({ accessKeyId, secretAccessKey, sessionToken, expiresAt }: TemporaryCredentials): string {
  return xmlWrap('Credentials', xmlElement('AccessKeyId', accessKeyId) + xmlElement('SecretAccessKey', secretAccessKey) +
    xmlElement('SessionToken', sessionToken) + xmlElement('Expiration', new Date(expiresAt).toISOString()));
}

function issue({ context, issuer }: QueryCall, session: SessionRequest, seconds: number): TemporaryCredentials {
  const { sessions } = context.settings;
  if (!sessions) throw new S3Error('NotImplemented', 'This server does not issue temporary credentials');
  return sessions.issue(issuer, session, seconds);
}

function getCallerIdentity({ context: { principal } }: QueryCall): string {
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

function assumeRole(call: QueryCall): string {
  const { parameters } = call;
  const role = parameters.required('RoleArn', /^arn:[\w:/+=,.@-]{16,2044}$/u);
  const name = parameters.required('RoleSessionName', /^[\w+=,.@-]{2,64}$/u);
  const externalId = parameters.text('ExternalId', /^[\w+=,.@:/-]{2,1224}$/u);
  const maximum = assertMayAssume(call.context, role, { 'sts:externalid': externalId, 'sts:rolesessionname': name });
  const seconds = duration(parameters, hour, call.temporary ? Math.min(maximum, maximumChainedSeconds) : maximum);
  const credentials = issue(call, { type: 'role', role, name, ...policyParameter(parameters) }, seconds);
  const { arn, userId } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('AssumedRoleUser', xmlElement('AssumedRoleId', userId) + xmlElement('Arn', arn));
}

function getSessionToken(call: QueryCall): string {
  if (call.temporary) throw new S3Error('AccessDenied', 'Cannot call GetSessionToken with session credentials');
  return credentialsXml(issue(call, { type: 'user' }, duration(call.parameters, day / 2, 1.5 * day)));
}

function getFederationToken(call: QueryCall): string {
  const { context, parameters } = call;
  const { principal } = context;
  const name = parameters.required('Name', /^[\w+=,.@-]{2,32}$/u);
  if (call.temporary) throw new S3Error('AccessDenied', 'Cannot call GetFederationToken with session credentials');
  const [action, resource] = ['sts:GetFederationToken', `arn:aws:sts::${principal.account!.id}:federated-user/${name}`];
  if (identityDecision(principal, { principal, action, resource, condition: conditionValues(context, {}) }) !== 'allow') denied(principal, action, resource);
  const credentials = issue(call, { type: 'federated', name, ...policyParameter(parameters) }, duration(parameters, day / 2, 1.5 * day));
  const { arn, userId } = credentials.principal;
  return credentialsXml(credentials) + xmlWrap('FederatedUser', xmlElement('Arn', arn) + xmlElement('FederatedUserId', userId));
}

/** The part of the AWS Security Token Service that hands out temporary credentials. */
export const tokenService: QueryService = {
  name: 'sts',
  version: '2011-06-15',
  errorCodes: {
    ExpiredToken: ['ExpiredTokenException', 403],
    InvalidAccessKeyId: ['InvalidClientTokenId', 403],
    InvalidArgument: ['ValidationError', 400],
    InvalidToken: ['InvalidClientTokenId', 403],
    MalformedPolicy: ['MalformedPolicyDocument', 400],
    NotImplemented: ['InvalidAction', 400],
  },
  actions: {
    AssumeRole: { parameters: ['RoleArn', 'RoleSessionName', 'DurationSeconds', 'Policy', 'ExternalId'], run: assumeRole },
    GetCallerIdentity: { parameters: [], run: getCallerIdentity },
    GetFederationToken: { parameters: ['Name', 'DurationSeconds', 'Policy'], run: getFederationToken },
    GetSessionToken: { parameters: ['DurationSeconds'], run: getSessionToken },
  },
};
