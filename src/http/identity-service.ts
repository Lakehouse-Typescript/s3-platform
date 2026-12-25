import { conditionValues, identityDecision } from './authorization.js';
import type { RequestContext } from './context.js';
import { denied, type Parameters, type QueryAction, type QueryCall, type QueryService } from './query-api.js';
import type { IdentityDirectory } from '../iam/directory.js';
import {
  assertQuota, createTags, mergeTags, quotas, randomId, removeTags, type AccessKeyRecord, type AccountIdentities, type GroupRecord, type PolicyHolder,
  type PolicyRecord, type ProviderRecord, type RoleRecord, type TagOptions, type Tags, type UserRecord,
} from '../iam/identities.js';
import { awsPolicies } from '../iam/managed-policies.js';
import { parsePolicy, type PolicyKind } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import { randomSecret } from '../iam/sessions.js';
import { awsEncode } from '../protocol/request.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';

type Kind = 'user' | 'group' | 'role' | 'policy';

const namePatterns = { user: /^[\w+=,.@-]{1,64}$/u, group: /^[\w+=,.@-]{1,128}$/u, role: /^[\w+=,.@-]{1,64}$/u, policy: /^[\w+=,.@-]{1,128}$/u } as const;
const idPrefixes = { user: 'AIDA', group: 'AGPA', role: 'AROA', policy: 'ANPA' } as const;
const nameParameters = { user: 'UserName', group: 'GroupName', role: 'RoleName', policy: 'PolicyName' } as const;
const pathPattern = /^\/(?:[\u0021-\u007e]{0,509}\/)?$/u;
const prefixPattern = /^\/[\u0021-\u007e]{0,511}$/u;
const policyArnPattern = /^arn:aws:iam::(?:aws|[\w-]{1,64}):policy\/[\u0021-\u007e]{1,1024}$/u;
const keyIdPattern = /^\w{16,128}$/u;
const documentPattern = /^[\t\n\r\u0020-\u00ff]{1,131072}$/u;
const providerArnPattern = /^arn:aws:iam::[\w-]{1,64}:oidc-provider\/[\u0021-\u007e]{1,255}$/u;
const clientPattern = /^[^\p{Cc}]{1,255}$/u;
const textPattern = /^[\t\n\r\u0020-\u007e\u00a1-\u00ff]{0,1000}$/u;
/** Actions that tell policies the permissions boundary that they set, or that the user or role has, as iam:PermissionsBoundary. */
const boundaryActions = new Set([
  'CreateUser', 'CreateRole', 'PutUserPermissionsBoundary', 'PutRolePermissionsBoundary', 'DeleteUserPermissionsBoundary', 'DeleteRolePermissionsBoundary',
  'AttachUserPolicy', 'DetachUserPolicy', 'PutUserPolicy', 'DeleteUserPolicy', 'AttachRolePolicy', 'DetachRolePolicy', 'PutRolePolicy', 'DeleteRolePolicy',
].map((name) => 'iam:' + name));
/** How long policies may be, without white space. */
const policySizes = { user: 2048, group: 5120, role: 10_240, policy: 6144, trust: 2048 } as const;

/** A call to this service, together with the account it is about. */
class IdentityRequest {
  readonly context: RequestContext;
  readonly parameters: Parameters;
  readonly principal: Principal;

  constructor(private readonly action: string, call: QueryCall, readonly directory: IdentityDirectory, readonly identities: AccountIdentities) {
    this.context = call.context;
    this.parameters = call.parameters;
    this.principal = call.context.principal;
  }

  authorize(resource: string, action = this.action): void {
    const { context, principal } = this;
    const conditions: Record<string, string | string[] | undefined> = {
      'aws:resourceaccount': this.identities.id, 'iam:policyarn': this.parameters.text('PolicyArn', policyArnPattern),
    };
    if (boundaryActions.has(action)) conditions['iam:permissionsboundary'] = this.parameters.text('PermissionsBoundary', policyArnPattern) ?? this.identities.boundaryOf(resource);
    for (const [key, value] of Object.entries(this.identities.tagsOf(resource))) conditions['aws:resourcetag/' + key] = conditions['iam:resourcetag/' + key] = value;
    const requested = this.parameters.tags();
    for (const [key, value] of requested) conditions['aws:requesttag/' + key] = value;
    const keys = [...requested.map(([key]) => key), ...this.parameters.tagKeys('TagKeys')];
    if (keys.length) conditions['aws:tagkeys'] = keys;
    const condition = conditionValues(context, { conditions });
    if (identityDecision(principal, { principal, action, resource, condition }) !== 'allow') denied(principal, action, resource);
  }

  name(kind: Kind): string { return this.parameters.required(nameParameters[kind], namePatterns[kind]); }
  path(name = 'Path'): string { return this.parameters.text(name, pathPattern) ?? '/'; }

  user(): UserRecord { return this.identities.users.get(this.name('user')); }
  group(): GroupRecord { return this.identities.groups.get(this.name('group')); }
  role(): RoleRecord { return this.identities.roles.get(this.name('role')); }
  policyArn(): string { return this.parameters.required('PolicyArn', policyArnPattern); }
  /** A policy of this account, which can be changed. */
  policy(): PolicyRecord { return this.identities.findPolicy(this.policyArn()) ?? unknownPolicy(this.policyArn()); }

  /** The managed policy that a call sets as a permissions boundary, if any. */
  boundary(required: true): string;
  boundary(required?: false): string | undefined;
  boundary(required = false): string | undefined {
    const arn = required ? this.parameters.required('PermissionsBoundary', policyArnPattern) : this.parameters.text('PermissionsBoundary', policyArnPattern);
    if (arn !== undefined && this.identities.managedDocument(arn) === undefined) unknownPolicy(arn);
    return arn;
  }

  /** The name that a call is about, which is the caller's own if it names nobody. Undefined for the root of the account. */
  userName(): string | undefined {
    const { principal } = this;
    const name = this.parameters.text('UserName', namePatterns.user);
    if (name !== undefined || principal.type === 'root') return name;
    if (principal.type === 'user') return principal.name;
    throw new S3Error('InvalidArgument', 'Must specify userName when calling with non-User credentials');
  }

  /** The access keys that a call is about. */
  keys(): AccessKeyRecord[] {
    const name = this.userName();
    return name === undefined ? this.identities.keys : this.identities.users.get(name).keys;
  }

  /** The tags that a call sets. */
  tags(options?: TagOptions): Tags { return createTags(this.parameters.tags(), options); }

  providerArn(): string { return this.parameters.required('OpenIDConnectProviderArn', providerArnPattern); }
  provider(): ProviderRecord {
    const arn = this.providerArn();
    return this.identities.findProvider(arn) ?? (() => { throw new S3Error('NoSuchEntity', `OpenIDConnect Provider not found for arn ${arn}`); })();
  }

  /** The audiences or thumbprints of a provider that a call names. */
  providerList(name: 'ClientIDList' | 'ThumbprintList'): string[] {
    const [pattern, quota] = name === 'ClientIDList' ? [clientPattern, quotas.clients] : [/^[\da-fA-F]{40}$/u, quotas.thumbprints];
    const values = this.parameters.list(name, (item) => this.parameters.text(item, pattern));
    assertQuota(values.length, quota, name);
    return [...new Set(values)];
  }

  document(parameter: string, holder: keyof typeof policySizes, others: readonly string[] = []): string {
    const document = this.parameters.required(parameter, documentPattern);
    const kind: PolicyKind = holder === 'trust' ? 'trust' : 'identity';
    parsePolicy(document, { kind });
    const size = [document, ...others].reduce((total, text) => total + text.replace(/\s+/gu, '').length, 0);
    if (size > policySizes[holder]) throw new S3Error('LimitExceeded', `Maximum policy size of ${policySizes[holder]} bytes exceeded`);
    return document;
  }

  /** Users and roles from the configuration of the server have their names as well. */
  assertFree(kind: 'user' | 'role', name: string): void {
    if (this.directory.isConfigured(this.identities.id, kind, name)) {
      throw new S3Error('EntityAlreadyExists', `A ${kind} with name ${name} already exists in the configuration of the server.`);
    }
  }

  /** A part of a list, with what the answer says about the rest. */
  page<T>(items: readonly T[], keyOf: (item: T) => string): { readonly shown: T[]; readonly rest: string } {
    const limit = this.parameters.integer('MaxItems', 1, 1000, 100);
    const marker = this.parameters.text('Marker', /^[\w-]{1,4096}$/u);
    const after = marker === undefined ? undefined : Buffer.from(marker, 'base64url').toString();
    const sorted = items.map((item) => [keyOf(item), item] as const).filter(([key]) => after === undefined || key > after).sort(([a], [b]) => a < b ? -1 : 1);
    const shown = sorted.slice(0, limit);
    const more = sorted.length > limit;
    return {
      shown: shown.map(([, item]) => item),
      rest: xmlElement('IsTruncated', more) + (more ? xmlElement('Marker', Buffer.from(shown.at(-1)![0]).toString('base64url')) : ''),
    };
  }

  /** A part of the records under a path. Only policies can have the same name twice, with different ARNs. */
  records<T extends { readonly name: string; readonly path: string; readonly arn?: string }>(records: Iterable<T>): { readonly shown: T[]; readonly rest: string } {
    const prefix = this.parameters.text('PathPrefix', prefixPattern) ?? '/';
    return this.page([...records].filter(({ path }) => path.startsWith(prefix)), ({ name, arn = '' }) => `${name.toLowerCase()} ${arn}`);
  }
}

function unknownPolicy(arn: string): never { throw new S3Error('NoSuchEntity', `Policy ${arn} does not exist or is not attachable.`); }
function conflict(message: string): never { throw new S3Error('DeleteConflict', `Cannot delete entity, ${message}`); }

// What the answers look like

const date = (time: number) => new Date(time).toISOString().replace(/\.\d+/u, '');
const members = (name: string, items: readonly string[]) => xmlWrap(name, items.map((item) => xmlWrap('member', item)).join(''));
const textMembers = (name: string, items: readonly string[]) => xmlWrap(name, items.map((item) => xmlElement('member', item)).join(''));
const tagMembers = (tags: Tags) => members('Tags', Object.entries(tags).map(([key, value]) => xmlElement('Key', key) + xmlElement('Value', value)));
const optionalTags = (tags: Tags) => Object.keys(tags).length ? tagMembers(tags) : '';
/** Policies come back with URL encoding, which clients take off again. */
const encodedDocument = (name: string, document: string) => xmlElement(name, awsEncode(document));

const userXml = (identities: AccountIdentities, user: UserRecord) => xmlElement('Path', user.path) + xmlElement('UserName', user.name) +
  xmlElement('UserId', user.id) + xmlElement('Arn', identities.arn('user', user)) + xmlElement('CreateDate', date(user.createdAt));
const groupXml = (identities: AccountIdentities, group: GroupRecord) => xmlElement('Path', group.path) + xmlElement('GroupName', group.name) +
  xmlElement('GroupId', group.id) + xmlElement('Arn', identities.arn('group', group)) + xmlElement('CreateDate', date(group.createdAt));
/** Answers of GetUser and GetRole have it, those of lists do not. */
const boundaryXml = (arn: string | undefined) => arn === undefined ? ''
  : xmlWrap('PermissionsBoundary', xmlElement('PermissionsBoundaryType', 'PermissionsBoundaryPolicy') + xmlElement('PermissionsBoundaryArn', arn));
const roleXml = (identities: AccountIdentities, role: RoleRecord) => xmlElement('Path', role.path) + xmlElement('RoleName', role.name) +
  xmlElement('RoleId', role.id) + xmlElement('Arn', identities.arn('role', role)) + xmlElement('CreateDate', date(role.createdAt)) +
  encodedDocument('AssumeRolePolicyDocument', role.trust) + xmlOptional('Description', role.description) + xmlElement('MaxSessionDuration', role.maximumSeconds);

/** A policy of the account or of AWS in the form that answers use. */
function describePolicies(identities: AccountIdentities) {
  const attachments = new Map<string, number>();
  for (const { attached } of identities.holders()) for (const arn of attached) attachments.set(arn, (attachments.get(arn) ?? 0) + 1);
  const boundaries = new Map<string, number>();
  for (const { boundary } of [...identities.users, ...identities.roles]) if (boundary !== undefined) boundaries.set(boundary, (boundaries.get(boundary) ?? 0) + 1);
  const describe = (name: string, id: string, arn: string, path: string, current: string, createdAt: number, updatedAt: number) => ({
    name, path, arn, attached: attachments.get(arn) ?? 0, boundaries: boundaries.get(arn) ?? 0,
    xml: xmlElement('PolicyName', name) + xmlElement('PolicyId', id) + xmlElement('Arn', arn) + xmlElement('Path', path) + xmlElement('DefaultVersionId', current) +
      xmlElement('AttachmentCount', attachments.get(arn) ?? 0) + xmlElement('PermissionsBoundaryUsageCount', boundaries.get(arn) ?? 0) + xmlElement('IsAttachable', true) +
      xmlElement('CreateDate', date(createdAt)) + xmlElement('UpdateDate', date(updatedAt)),
  });
  return {
    own: () => [...identities.policies].map((policy) => describe(policy.name, policy.id, identities.arn('policy', policy), policy.path, policy.current, policy.createdAt, policy.updatedAt)),
    aws: () => [...awsPolicies.values()].map(({ id, name, arn }) => describe(name, id, arn, '/', 'v1', 0, 0)),
  };
}

function versionXml(policy: PolicyRecord, { id, createdAt }: PolicyRecord['versions'][number]): string {
  return xmlElement('VersionId', id) + xmlElement('IsDefaultVersion', id === policy.current) + xmlElement('CreateDate', date(createdAt));
}

// Actions

interface IdentityAction {
  readonly parameters: readonly string[];
  /** The resource that policies have to allow the action on. */
  readonly on: (request: IdentityRequest) => string;
  /** Whether it changes something. */
  readonly changes?: boolean;
  readonly run: (request: IdentityRequest) => string | undefined;
}

type Actions = Record<string, IdentityAction>;

const paging = ['Marker', 'MaxItems'];
/** Two tags of a managed policy or identity provider can differ in capital letters alone. */
const exactTags: TagOptions = { exact: true };
const tagList = 'Tags.member';

function existing(kind: 'user' | 'group' | 'role') {
  return (request: IdentityRequest): string => {
    const name = request.name(kind);
    return request.identities.arn(kind, request.identities[`${kind}s`].find(name) ?? { path: '/', name });
  };
}
const created = (kind: Kind) => (request: IdentityRequest) => request.identities.arn(kind, { path: request.path(), name: request.name(kind) });
const listed = (kind: Kind) => (request: IdentityRequest) => `arn:aws:iam::${request.identities.id}:${kind}${request.parameters.text('PathPrefix', prefixPattern) ?? '/'}`;
const everything = () => '*';
/** The user that a call names, or the caller. */
function userOrCaller(request: IdentityRequest): string {
  const { identities, principal } = request;
  const name = request.userName();
  if (name === undefined || principal.type === 'user' && name === principal.name) return principal.arn;
  return identities.arn('user', identities.users.find(name) ?? { path: '/', name });
}

function newRecord(request: IdentityRequest, kind: Kind) {
  return { name: request.name(kind), path: request.path(), id: randomId(idPrefixes[kind]), createdAt: Date.now() };
}

/** A new name and path need the permission for the resource with them, too. */
function rename(request: IdentityRequest, kind: 'user' | 'group', record: UserRecord | GroupRecord): void {
  const { identities, parameters } = request;
  const name = parameters.text(kind === 'user' ? 'NewUserName' : 'NewGroupName', namePatterns[kind]) ?? record.name;
  const path = parameters.text('NewPath', pathPattern) ?? record.path;
  request.authorize(identities.arn(kind, { name, path }));
  if (kind === 'user' && name.toLowerCase() !== record.name.toLowerCase()) request.assertFree('user', name);
  if (kind === 'user') identities.users.rename(record as UserRecord, name); else identities.groups.rename(record as GroupRecord, name);
  record.path = path;
}

const users: Actions = {
  CreateUser: {
    parameters: ['UserName', 'Path', 'PermissionsBoundary', tagList], on: created('user'), changes: true,
    run: (request) => {
      const { identities } = request;
      request.assertFree('user', request.name('user'));
      const boundary = request.boundary();
      const user = identities.users.add({ ...newRecord(request, 'user'), tags: request.tags(), keys: [], policies: [], attached: [], ...(boundary ? { boundary } : {}) });
      return xmlWrap('User', userXml(identities, user) + boundaryXml(user.boundary) + optionalTags(user.tags));
    },
  },
  GetUser: {
    parameters: ['UserName'], on: userOrCaller,
    run: (request) => {
      const { identities, principal } = request;
      const name = request.userName();
      const user = name === undefined ? undefined : identities.users.find(name);
      if (user) return xmlWrap('User', userXml(identities, user) + boundaryXml(user.boundary) + optionalTags(user.tags));
      // The root, and users from the configuration, can see themselves.
      if (name !== undefined && (principal.type !== 'user' || principal.name !== name)) identities.users.get(name);
      return xmlWrap('User', (name === undefined ? '' : xmlElement('Path', '/') + xmlElement('UserName', name)) + xmlElement('UserId', principal.userId) +
        xmlElement('Arn', principal.arn) + xmlElement('CreateDate', date(0)));
    },
  },
  ListUsers: {
    parameters: ['PathPrefix', ...paging], on: listed('user'),
    run: (request) => {
      const { shown, rest } = request.records(request.identities.users);
      return members('Users', shown.map((user) => userXml(request.identities, user))) + rest;
    },
  },
  UpdateUser: { parameters: ['UserName', 'NewUserName', 'NewPath'], on: existing('user'), changes: true, run: (request) => { rename(request, 'user', request.user()); return undefined; } },
  PutUserPermissionsBoundary: {
    parameters: ['UserName', 'PermissionsBoundary'], on: existing('user'), changes: true,
    run: (request) => { request.user().boundary = request.boundary(true); return undefined; },
  },
  DeleteUserPermissionsBoundary: { parameters: ['UserName'], on: existing('user'), changes: true, run: (request) => { delete request.user().boundary; return undefined; } },
  DeleteUser: {
    parameters: ['UserName'], on: existing('user'), changes: true,
    run: (request) => {
      const user = request.user();
      if (user.keys.length) conflict('must delete access keys first.');
      assertBare(user);
      if (request.identities.groupsOf(user).length) conflict('must remove the user from its groups first.');
      request.identities.users.delete(user);
      return undefined;
    },
  },
  ListGroupsForUser: {
    parameters: ['UserName', ...paging], on: existing('user'),
    run: (request) => {
      const { shown, rest } = request.records(request.identities.groupsOf(request.user()));
      return members('Groups', shown.map((group) => groupXml(request.identities, group))) + rest;
    },
  },
};

const keyXml = (request: IdentityRequest, key: AccessKeyRecord, secret = '') => xmlOptional('UserName', ownerOf(request)) +
  xmlElement('AccessKeyId', key.id) + xmlElement('Status', key.active ? 'Active' : 'Inactive') + secret + xmlElement('CreateDate', date(key.createdAt));

/** The name of a user as it was created. */
function ownerOf(request: IdentityRequest): string | undefined {
  const name = request.userName();
  return name === undefined ? undefined : request.identities.users.get(name).name;
}

function findKey(request: IdentityRequest): AccessKeyRecord {
  const id = request.parameters.required('AccessKeyId', keyIdPattern);
  const key = request.keys().find((item) => item.id === id);
  if (!key) throw new S3Error('NoSuchEntity', `The Access Key with id ${id} cannot be found.`);
  return key;
}

const accessKeys: Actions = {
  CreateAccessKey: {
    parameters: ['UserName'], on: userOrCaller, changes: true,
    run: (request) => {
      const keys = request.keys();
      assertQuota(keys.length + 1, quotas.keys, 'AccessKeysPerUser');
      const key = { id: randomId('AKIA', 16), secret: randomSecret(), active: true, createdAt: Date.now() };
      keys.push(key);
      return xmlWrap('AccessKey', keyXml(request, key, xmlElement('SecretAccessKey', key.secret)));
    },
  },
  ListAccessKeys: {
    parameters: ['UserName', ...paging], on: userOrCaller,
    run: (request) => {
      const { shown, rest } = request.page(request.keys(), ({ id }) => id);
      return members('AccessKeyMetadata', shown.map((key) => keyXml(request, key))) + rest;
    },
  },
  UpdateAccessKey: {
    parameters: ['UserName', 'AccessKeyId', 'Status'], on: userOrCaller, changes: true,
    run: (request) => {
      const active = request.parameters.required('Status', /^(?:Active|Inactive)$/u) === 'Active';
      findKey(request).active = active;
      return undefined;
    },
  },
  DeleteAccessKey: {
    parameters: ['UserName', 'AccessKeyId'], on: userOrCaller, changes: true,
    run: (request) => {
      const keys = request.keys();
      keys.splice(keys.indexOf(findKey(request)), 1);
      return undefined;
    },
  },
};

const groups: Actions = {
  CreateGroup: {
    parameters: ['GroupName', 'Path'], on: created('group'), changes: true,
    run: (request) => {
      const group = request.identities.groups.add({ ...newRecord(request, 'group'), members: [], policies: [], attached: [] });
      return xmlWrap('Group', groupXml(request.identities, group));
    },
  },
  GetGroup: {
    parameters: ['GroupName', ...paging], on: existing('group'),
    run: (request) => {
      const { identities } = request;
      const group = request.group();
      const { shown, rest } = request.records([...identities.users].filter(({ id }) => group.members.includes(id)));
      return xmlWrap('Group', groupXml(identities, group)) + members('Users', shown.map((user) => userXml(identities, user))) + rest;
    },
  },
  ListGroups: {
    parameters: ['PathPrefix', ...paging], on: listed('group'),
    run: (request) => {
      const { shown, rest } = request.records(request.identities.groups);
      return members('Groups', shown.map((group) => groupXml(request.identities, group))) + rest;
    },
  },
  UpdateGroup: { parameters: ['GroupName', 'NewGroupName', 'NewPath'], on: existing('group'), changes: true, run: (request) => { rename(request, 'group', request.group()); return undefined; } },
  DeleteGroup: {
    parameters: ['GroupName'], on: existing('group'), changes: true,
    run: (request) => {
      const group = request.group();
      if (group.members.length) conflict('must remove users from group first.');
      assertBare(group);
      request.identities.groups.delete(group);
      return undefined;
    },
  },
  AddUserToGroup: {
    parameters: ['GroupName', 'UserName'], on: existing('group'), changes: true,
    run: (request) => {
      const [group, user] = [request.group(), request.user()];
      if (group.members.includes(user.id)) return undefined;
      assertQuota(request.identities.groupsOf(user).length + 1, quotas.groupsPerUser, 'GroupsPerUser');
      group.members.push(user.id);
      return undefined;
    },
  },
  RemoveUserFromGroup: {
    parameters: ['GroupName', 'UserName'], on: existing('group'), changes: true,
    run: (request) => {
      const [group, user] = [request.group(), request.user()];
      if (!group.members.includes(user.id)) throw new S3Error('NoSuchEntity', `The user with name ${user.name} is not in group ${group.name}.`);
      group.members = group.members.filter((id) => id !== user.id);
      return undefined;
    },
  },
};

const sessionLength = (parameters: Parameters, standard: number) => parameters.integer('MaxSessionDuration', 3600, 43_200, standard);

const roles: Actions = {
  CreateRole: {
    parameters: ['RoleName', 'Path', 'AssumeRolePolicyDocument', 'Description', 'MaxSessionDuration', 'PermissionsBoundary', tagList], on: created('role'), changes: true,
    run: (request) => {
      const { identities, parameters } = request;
      request.assertFree('role', request.name('role'));
      const description = parameters.text('Description', textPattern);
      const boundary = request.boundary();
      const role = identities.roles.add({
        ...newRecord(request, 'role'), trust: request.document('AssumeRolePolicyDocument', 'trust'), ...(description ? { description } : {}),
        maximumSeconds: sessionLength(parameters, 3600), tags: request.tags(), policies: [], attached: [], ...(boundary ? { boundary } : {}),
      });
      return xmlWrap('Role', roleXml(identities, role) + boundaryXml(role.boundary) + optionalTags(role.tags));
    },
  },
  GetRole: {
    parameters: ['RoleName'], on: existing('role'),
    run: (request) => { const role = request.role(); return xmlWrap('Role', roleXml(request.identities, role) + boundaryXml(role.boundary) + optionalTags(role.tags)); },
  },
  PutRolePermissionsBoundary: {
    parameters: ['RoleName', 'PermissionsBoundary'], on: existing('role'), changes: true,
    run: (request) => { request.role().boundary = request.boundary(true); return undefined; },
  },
  DeleteRolePermissionsBoundary: { parameters: ['RoleName'], on: existing('role'), changes: true, run: (request) => { delete request.role().boundary; return undefined; } },
  ListRoles: {
    parameters: ['PathPrefix', ...paging], on: listed('role'),
    run: (request) => {
      const { shown, rest } = request.records(request.identities.roles);
      return members('Roles', shown.map((role) => roleXml(request.identities, role))) + rest;
    },
  },
  UpdateRole: {
    parameters: ['RoleName', 'Description', 'MaxSessionDuration'], on: existing('role'), changes: true,
    run: (request) => {
      const role = request.role();
      const description = request.parameters.text('Description', textPattern);
      if (description !== undefined) role.description = description;
      role.maximumSeconds = sessionLength(request.parameters, role.maximumSeconds);
      return '';
    },
  },
  UpdateAssumeRolePolicy: {
    parameters: ['RoleName', 'PolicyDocument'], on: existing('role'), changes: true,
    run: (request) => { request.role().trust = request.document('PolicyDocument', 'trust'); return undefined; },
  },
  DeleteRole: {
    parameters: ['RoleName'], on: existing('role'), changes: true,
    run: (request) => {
      const role = request.role();
      assertBare(role);
      request.identities.roles.delete(role);
      return undefined;
    },
  },
};

/** Fails while a user, group or role has policies. */
function assertBare({ policies, attached }: PolicyHolder): void {
  if (policies.length) conflict('must delete policies first.');
  if (attached.length) conflict('must detach all policies first.');
}

/** What users, groups and roles have in common. */
function holderActions(kind: 'user' | 'group' | 'role', title: 'User' | 'Group' | 'Role'): Actions {
  const parameter = nameParameters[kind];
  const on = existing(kind);
  const holder = (request: IdentityRequest): PolicyHolder => request[kind]();
  const policyName = (request: IdentityRequest) => request.name('policy');
  const find = (request: IdentityRequest) => {
    const name = policyName(request);
    const policy = holder(request).policies.find((item) => item.name === name);
    if (!policy) throw new S3Error('NoSuchEntity', `The ${kind} policy with name ${name} cannot be found.`);
    return policy;
  };
  return {
    [`Put${title}Policy`]: {
      parameters: [parameter, 'PolicyName', 'PolicyDocument'], on, changes: true,
      run: (request) => {
        const { policies } = holder(request);
        const [name, others] = [policyName(request), policies.filter((item) => item.name !== request.name('policy'))];
        const document = request.document('PolicyDocument', kind, others.map((item) => item.document));
        const present = policies.find((item) => item.name === name);
        if (present) present.document = document; else policies.push({ name, document });
        return undefined;
      },
    },
    [`Get${title}Policy`]: {
      parameters: [parameter, 'PolicyName'], on,
      run: (request) => {
        const { name, document } = find(request);
        return xmlElement(parameter, holder(request).name) + xmlElement('PolicyName', name) + encodedDocument('PolicyDocument', document);
      },
    },
    [`List${title}Policies`]: {
      parameters: [parameter, ...paging], on,
      run: (request) => {
        const { shown, rest } = request.page(holder(request).policies, ({ name }) => name);
        return textMembers('PolicyNames', shown.map(({ name }) => name)) + rest;
      },
    },
    [`Delete${title}Policy`]: {
      parameters: [parameter, 'PolicyName'], on, changes: true,
      run: (request) => {
        const { policies } = holder(request);
        policies.splice(policies.indexOf(find(request)), 1);
        return undefined;
      },
    },
    [`Attach${title}Policy`]: {
      parameters: [parameter, 'PolicyArn'], on, changes: true,
      run: (request) => {
        const { attached } = holder(request);
        const arn = request.policyArn();
        if (request.identities.managedDocument(arn) === undefined) unknownPolicy(arn);
        if (attached.includes(arn)) return undefined;
        assertQuota(attached.length + 1, quotas.attached, `PoliciesPer${title}`);
        attached.push(arn);
        return undefined;
      },
    },
    [`Detach${title}Policy`]: {
      parameters: [parameter, 'PolicyArn'], on, changes: true,
      run: (request) => {
        const { attached } = holder(request);
        const arn = request.policyArn();
        if (!attached.includes(arn)) throw new S3Error('NoSuchEntity', `Policy ${arn} was not found.`);
        attached.splice(attached.indexOf(arn), 1);
        return undefined;
      },
    },
    [`ListAttached${title}Policies`]: {
      parameters: [parameter, 'PathPrefix', ...paging], on,
      run: (request) => {
        const all = holder(request).attached.map((arn) => ({ arn, name: arn.slice(arn.lastIndexOf('/') + 1), path: arn.slice(arn.indexOf('/'), arn.lastIndexOf('/') + 1) }));
        const { shown, rest } = request.records(all);
        return members('AttachedPolicies', shown.map(({ name, arn }) => xmlElement('PolicyName', name) + xmlElement('PolicyArn', arn))) + rest;
      },
    },
  };
}

/** Tags of users, roles, policies and identity providers. */
function tagActions(
  title: 'User' | 'Role' | 'Policy' | 'OpenIDConnectProvider', parameter: string, on: IdentityAction['on'], find: (request: IdentityRequest) => { tags: Tags }, options?: TagOptions,
): Actions {
  return {
    [`Tag${title}`]: {
      parameters: [parameter, tagList], on, changes: true,
      run: (request) => {
        const record = find(request);
        record.tags = mergeTags(record.tags, request.tags(options), options);
        assertQuota(Object.keys(record.tags).length, quotas.tags, 'TagsPerResource');
        return undefined;
      },
    },
    [`Untag${title}`]: {
      parameters: [parameter, 'TagKeys.member'], on, changes: true,
      run: (request) => {
        const record = find(request);
        record.tags = removeTags(record.tags, request.parameters.tagKeys('TagKeys'), options);
        return undefined;
      },
    },
    [`List${title}Tags`]: {
      parameters: [parameter, ...paging], on,
      run: (request) => {
        const { shown, rest } = request.page(Object.entries(find(request).tags), ([key]) => key);
        return tagMembers(Object.fromEntries(shown)) + rest;
      },
    },
  };
}

const onPolicy = (request: IdentityRequest) => request.policyArn();
const policyVersion = (request: IdentityRequest, policy: PolicyRecord) => {
  const id = request.parameters.required('VersionId', /^v\d{1,9}$/u);
  const version = policy.versions.find((item) => item.id === id);
  if (!version) throw new S3Error('NoSuchEntity', `Policy version ${id} does not exist.`);
  return version;
};

/** A policy that can be read, which those of AWS can be too. */
function readablePolicy(request: IdentityRequest): PolicyRecord {
  const policy = awsPolicies.get(request.policyArn());
  if (!policy) return request.policy();
  const { id, name, description, document } = policy;
  return { id, name, description, path: '/', createdAt: 0, updatedAt: 0, tags: {}, current: 'v1', created: 1, versions: [{ id: 'v1', document, createdAt: 0 }] };
}

const policies: Actions = {
  CreatePolicy: {
    parameters: ['PolicyName', 'Path', 'PolicyDocument', 'Description', tagList], on: created('policy'), changes: true,
    run: (request) => {
      const { identities, parameters } = request;
      const [record, document, description] = [newRecord(request, 'policy'), request.document('PolicyDocument', 'policy'), parameters.text('Description', textPattern)];
      const policy = identities.policies.add({
        ...record, ...(description ? { description } : {}), tags: request.tags(exactTags), updatedAt: record.createdAt, current: 'v1', created: 1,
        versions: [{ id: 'v1', document, createdAt: record.createdAt }],
      });
      const arn = identities.arn('policy', policy);
      return xmlWrap('Policy', describePolicies(identities).own().find((item) => item.arn === arn)!.xml + xmlOptional('Description', description || undefined) + optionalTags(policy.tags));
    },
  },
  GetPolicy: {
    parameters: ['PolicyArn'], on: onPolicy,
    run: (request) => {
      const { description, tags } = readablePolicy(request);
      const known = describePolicies(request.identities);
      return xmlWrap('Policy', [...known.own(), ...known.aws()].find(({ arn }) => arn === request.policyArn())!.xml + xmlOptional('Description', description) + optionalTags(tags));
    },
  },
  ListPolicies: {
    parameters: ['Scope', 'OnlyAttached', 'PathPrefix', 'PolicyUsageFilter', ...paging], on: listed('policy'),
    run: (request) => {
      const { parameters } = request;
      const scope = parameters.text('Scope', /^(?:All|AWS|Local)$/u) ?? 'All';
      const attached = parameters.text('OnlyAttached', /^(?:true|false)$/u) === 'true';
      // The policies in use for permissions, or as boundaries.
      const usage = parameters.text('PolicyUsageFilter', /^(?:PermissionsPolicy|PermissionsBoundary)$/u);
      const known = describePolicies(request.identities);
      const all = [...(scope === 'AWS' ? [] : known.own()), ...(scope === 'Local' ? [] : known.aws())];
      const used = (item: { readonly attached: number; readonly boundaries: number }) =>
        (!attached || item.attached > 0) && (usage === undefined || (usage === 'PermissionsBoundary' ? item.boundaries : item.attached) > 0);
      const { shown, rest } = request.records(all.filter(used));
      return members('Policies', shown.map(({ xml }) => xml)) + rest;
    },
  },
  DeletePolicy: {
    parameters: ['PolicyArn'], on: onPolicy, changes: true,
    run: (request) => {
      const policy = request.policy();
      if (request.identities.holders().some(({ attached }) => attached.includes(request.policyArn()))) conflict('must detach the policy from all users, groups and roles first.');
      if ([...request.identities.users, ...request.identities.roles].some(({ boundary }) => boundary === request.policyArn())) {
        conflict('must remove the policy as the permissions boundary of all users and roles first.');
      }
      if (policy.versions.length > 1) conflict('must delete all versions but the default one first.');
      request.identities.policies.delete(policy);
      return undefined;
    },
  },
  CreatePolicyVersion: {
    parameters: ['PolicyArn', 'PolicyDocument', 'SetAsDefault'], on: onPolicy, changes: true,
    run: (request) => {
      const policy = request.policy();
      const document = request.document('PolicyDocument', 'policy');
      assertQuota(policy.versions.length + 1, quotas.versions, 'VersionsPerPolicy');
      const version = { id: `v${policy.created += 1}`, document, createdAt: Date.now() };
      policy.versions.push(version);
      policy.updatedAt = version.createdAt;
      if (request.parameters.text('SetAsDefault', /^(?:true|false)$/u) === 'true') policy.current = version.id;
      return xmlWrap('PolicyVersion', versionXml(policy, version));
    },
  },
  GetPolicyVersion: {
    parameters: ['PolicyArn', 'VersionId'], on: onPolicy,
    run: (request) => {
      const policy = readablePolicy(request);
      const version = policyVersion(request, policy);
      return xmlWrap('PolicyVersion', encodedDocument('Document', version.document) + versionXml(policy, version));
    },
  },
  ListPolicyVersions: {
    parameters: ['PolicyArn', ...paging], on: onPolicy,
    run: (request) => {
      const policy = readablePolicy(request);
      const { shown, rest } = request.page(policy.versions, ({ id }) => id.slice(1).padStart(9, '0'));
      return members('Versions', shown.map((version) => versionXml(policy, version))) + rest;
    },
  },
  SetDefaultPolicyVersion: {
    parameters: ['PolicyArn', 'VersionId'], on: onPolicy, changes: true,
    run: (request) => { const policy = request.policy(); policy.current = policyVersion(request, policy).id; policy.updatedAt = Date.now(); return undefined; },
  },
  DeletePolicyVersion: {
    parameters: ['PolicyArn', 'VersionId'], on: onPolicy, changes: true,
    run: (request) => {
      const policy = request.policy();
      const version = policyVersion(request, policy);
      if (version.id === policy.current) conflict('the default version of a policy cannot be deleted.');
      policy.versions = policy.versions.filter((item) => item !== version);
      return undefined;
    },
  },
  ListEntitiesForPolicy: {
    parameters: ['PolicyArn', 'EntityFilter', 'PathPrefix', 'PolicyUsageFilter', ...paging], on: onPolicy,
    run: (request) => {
      const { identities, parameters } = request;
      readablePolicy(request);
      const filter = parameters.text('EntityFilter', /^(?:User|Role|Group|LocalManagedPolicy|AWSManagedPolicy)$/u);
      const usage = parameters.text('PolicyUsageFilter', /^(?:PermissionsPolicy|PermissionsBoundary)$/u);
      const prefix = parameters.text('PathPrefix', prefixPattern) ?? '/';
      const arn = request.policyArn();
      const holders = ([['Group', identities.groups], ['Role', identities.roles], ['User', identities.users]] as const).flatMap(([title, records]) =>
        filter === undefined || filter === title ? [...records].map((record) => ({ title, record })) : []);
      const uses = (record: PolicyHolder & { boundary?: string }) =>
        usage !== 'PermissionsBoundary' && record.attached.includes(arn) || usage !== 'PermissionsPolicy' && record.boundary === arn;
      const { shown, rest } = request.page(holders.filter(({ record }) => record.path.startsWith(prefix) && uses(record)),
        ({ title, record }) => title + ' ' + record.name.toLowerCase());
      return (['Group', 'User', 'Role'] as const).map((title) => members(`Policy${title}s`, shown.filter((item) => item.title === title)
        .map(({ record }) => xmlElement(title + 'Name', record.name) + xmlElement(title + 'Id', record.id)))).join('') + rest;
    },
  },
};

const providerParameter = 'OpenIDConnectProviderArn';
const onProvider = (request: IdentityRequest) => request.providerArn();

/** OpenID Connect providers, whose users can assume the roles that trust them. */
const providers: Actions = {
  CreateOpenIDConnectProvider: {
    parameters: ['Url', 'ClientIDList.member', 'ThumbprintList.member', tagList], changes: true,
    on: (request) => request.identities.arn('oidc-provider', { name: providerName(request) }),
    run: (request) => {
      const { context, identities } = request;
      const name = providerName(request);
      if (!context.settings.tokenVerifier?.accepts('https://' + name)) {
        throw new S3Error('InvalidArgument', `The operator of this server has to allow tokens of https://${name} first`);
      }
      const provider = identities.providers.add({
        name, createdAt: Date.now(), secret: randomSecret(), clients: request.providerList('ClientIDList'), thumbprints: request.providerList('ThumbprintList'),
        tags: request.tags(exactTags),
      });
      return xmlElement(providerParameter, identities.arn('oidc-provider', provider)) + optionalTags(provider.tags);
    },
  },
  GetOpenIDConnectProvider: {
    parameters: [providerParameter], on: onProvider,
    run: (request) => {
      const { name, clients, thumbprints, createdAt, tags } = request.provider();
      // AWS leaves out https://. It has no providers with a port, and Terraform does not understand one without the rest of the URL.
      return xmlElement('Url', (/^[^/]*:/u.test(name) ? 'https://' : '') + name) + textMembers('ClientIDList', clients) + textMembers('ThumbprintList', thumbprints) + xmlElement('CreateDate', date(createdAt)) + optionalTags(tags);
    },
  },
  ListOpenIDConnectProviders: {
    parameters: [], on: everything,
    run: ({ identities }) => members('OpenIDConnectProviderList', [...identities.providers].map((provider) => xmlElement('Arn', identities.arn('oidc-provider', provider)))),
  },
  DeleteOpenIDConnectProvider: {
    parameters: [providerParameter], on: onProvider, changes: true,
    run: (request) => { request.identities.providers.delete(request.provider()); return undefined; },
  },
  AddClientIDToOpenIDConnectProvider: {
    parameters: [providerParameter, 'ClientID'], on: onProvider, changes: true,
    run: (request) => {
      const provider = request.provider();
      const clients = [...new Set([...provider.clients, request.parameters.required('ClientID', clientPattern)])];
      assertQuota(clients.length, quotas.clients, 'ClientIdsPerOpenIdConnectProvider');
      provider.clients = clients;
      return undefined;
    },
  },
  RemoveClientIDFromOpenIDConnectProvider: {
    parameters: [providerParameter, 'ClientID'], on: onProvider, changes: true,
    run: (request) => {
      const [provider, client] = [request.provider(), request.parameters.required('ClientID', clientPattern)];
      provider.clients = provider.clients.filter((item) => item !== client);
      return undefined;
    },
  },
  UpdateOpenIDConnectProviderThumbprint: {
    parameters: [providerParameter, 'ThumbprintList.member'], on: onProvider, changes: true,
    run: (request) => { request.provider().thumbprints = request.providerList('ThumbprintList'); return undefined; },
  },
};

function providerName(request: IdentityRequest): string { return request.parameters.required('Url', /^https:\/\/[\u0021-\u007e]{1,247}$/u).slice('https://'.length); }

function emptyList(name: string, parameters: readonly string[], on: IdentityAction['on']): IdentityAction {
  return { parameters: [...parameters, ...paging], on, run: () => members(name, []) + xmlElement('IsTruncated', false) };
}

function noLoginProfile(request: IdentityRequest): never {
  throw new S3Error('NoSuchEntity', `Login Profile for User ${request.userName() ?? 'root'} cannot be found.`);
}

const account: Actions = {
  GetAccountSummary: {
    parameters: [], on: everything,
    run: ({ identities }) => xmlWrap('SummaryMap', Object.entries({
      Users: identities.users.size, UsersQuota: quotas.users, Groups: identities.groups.size, GroupsQuota: quotas.groups, Roles: identities.roles.size,
      RolesQuota: quotas.roles, Policies: identities.policies.size, PoliciesQuota: quotas.policies, AccessKeysPerUserQuota: quotas.keys,
      GroupsPerUserQuota: quotas.groupsPerUser, AttachedPoliciesPerUserQuota: quotas.attached, AttachedPoliciesPerGroupQuota: quotas.attached,
      AttachedPoliciesPerRoleQuota: quotas.attached, VersionsPerPolicyQuota: quotas.versions, PolicySizeQuota: policySizes.policy,
      UserPolicySizeQuota: policySizes.user, GroupPolicySizeQuota: policySizes.group, Providers: identities.providers.size,
      AccountAccessKeysPresent: identities.keys.length ? 1 : 0, AccountMFAEnabled: 0,
    }).map(([key, value]) => xmlWrap('entry', xmlElement('key', key) + xmlElement('value', value))).join('')),
  },
  ListAccountAliases: emptyList('AccountAliases', [], everything),
};

/** What this server does not have. Tools look for it anyway, most of all before they delete a user or role. */
const absent: Actions = {
  ListInstanceProfilesForRole: emptyList('InstanceProfiles', ['RoleName'], existing('role')),
  ListMFADevices: emptyList('MFADevices', ['UserName'], userOrCaller),
  ListServiceSpecificCredentials: emptyList('ServiceSpecificCredentials', ['UserName', 'ServiceName'], userOrCaller),
  ListSigningCertificates: emptyList('Certificates', ['UserName'], userOrCaller),
  ListSSHPublicKeys: emptyList('SSHPublicKeys', ['UserName'], userOrCaller),
  ListVirtualMFADevices: emptyList('VirtualMFADevices', ['AssignmentStatus'], everything),
  GetLoginProfile: { parameters: ['UserName'], on: userOrCaller, run: noLoginProfile },
  DeleteLoginProfile: { parameters: ['UserName'], on: userOrCaller, run: noLoginProfile },
};

const actions: Actions = {
  ...users, ...accessKeys, ...groups, ...roles, ...policies, ...providers, ...account, ...absent, ...holderActions('user', 'User'), ...holderActions('group', 'Group'), ...holderActions('role', 'Role'),
  ...tagActions('User', 'UserName', existing('user'), (request) => request.user()), ...tagActions('Role', 'RoleName', existing('role'), (request) => request.role()),
  ...tagActions('Policy', 'PolicyArn', onPolicy, (request) => request.policy(), exactTags),
  ...tagActions('OpenIDConnectProvider', providerParameter, onProvider, (request) => request.provider(), exactTags),
};

function queryAction(name: string, { parameters, on, changes, run }: IdentityAction): QueryAction {
  return {
    parameters,
    run: (call) => {
      const { settings: { identities: directory }, principal } = call.context;
      if (!directory) throw new S3Error('NotImplemented', 'This server does not manage users');
      // Otherwise a session could outlive itself, by creating an access key.
      if (call.temporary && principal.roleArn === undefined) throw new S3Error('InvalidToken', 'IAM takes permanent access keys and sessions of roles only');
      const accountId = principal.account!.id;
      const perform = (identities: AccountIdentities) => {
        const request = new IdentityRequest('iam:' + name, call, directory, identities);
        request.authorize(on(request));
        // Something new can only have tags if the caller may tag it.
        if (name.startsWith('Create') && call.parameters.tags().length) request.authorize(on(request), 'iam:Tag' + name.slice('Create'.length));
        return run(request);
      };
      return changes ? directory.change(accountId, perform) : perform(directory.account(accountId));
    },
  };
}

/** AWS Identity and Access Management: users, groups, roles, access keys, policies and identity providers. */
export const identityService: QueryService = {
  name: 'iam',
  version: '2010-05-08',
  errorCodes: {
    ExpiredToken: ['ExpiredToken', 403],
    InvalidAccessKeyId: ['InvalidClientTokenId', 403],
    InvalidArgument: ['ValidationError', 400],
    InvalidToken: ['InvalidClientTokenId', 403],
    MalformedPolicy: ['MalformedPolicyDocument', 400],
    NotImplemented: ['InvalidAction', 400],
    OperationAborted: ['ConcurrentModification', 409],
  },
  actions: Object.fromEntries(Object.entries(actions).map(([name, action]) => [name, queryAction(name, action)])),
};
