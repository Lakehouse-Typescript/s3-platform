import { effectiveOwnership, publicAccess } from './bucket-access.js';
import type { RequestContext } from './context.js';
import {
  aclPermissions, cannedAcl, isPublicAcl, knownGroups, maximumGrants, privateAcl, type Acl, type AclPermission, type Grant, type Grantee,
} from '../iam/acl.js';
import { anonymousCanonicalId } from '../iam/principal.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

const grantHeaders: Readonly<Record<string, AclPermission>> = {
  'x-amz-grant-read': 'READ', 'x-amz-grant-write': 'WRITE', 'x-amz-grant-read-acp': 'READ_ACP',
  'x-amz-grant-write-acp': 'WRITE_ACP', 'x-amz-grant-full-control': 'FULL_CONTROL',
};

export function displayName(context: RequestContext, canonicalId: string): string {
  return context.settings.accounts?.byCanonicalId(canonicalId)?.displayName ??
    (canonicalId === context.settings.account.canonicalId ? context.settings.account.displayName : canonicalId === anonymousCanonicalId ? 'anonymous' : '');
}

export function ownerXml(context: RequestContext, canonicalId: string, element = 'Owner'): string {
  const name = displayName(context, canonicalId);
  return xmlWrap(element, xmlElement('ID', canonicalId) + (name ? xmlElement('DisplayName', name) : ''));
}

function userGrantee(context: RequestContext, id: string): Grantee {
  // Without a directory there is nothing to check an ID against.
  const { accounts, account } = context.settings;
  if (accounts && !accounts.byCanonicalId(id) && id !== account.canonicalId) throw new S3Error('InvalidArgument', 'Invalid id', { details: { ArgumentName: 'CanonicalUser/ID', ArgumentValue: id } });
  return { type: 'CanonicalUser', id };
}

function groupGrantee(uri: string): Grantee {
  if (!knownGroups.has(uri)) throw new S3Error('InvalidArgument', 'Invalid group uri', { details: { ArgumentName: 'Group/URI', ArgumentValue: uri } });
  return { type: 'Group', uri };
}

function emailGrantee(context: RequestContext, email: string): Grantee {
  const account = context.settings.accounts?.byEmail(email);
  if (!account) {
    throw new S3Error('UnresolvableGrantByEmailAddress', 'The e-mail address you provided does not match any account on record.', { details: { Email: email } });
  }
  return { type: 'CanonicalUser', id: account.canonicalId };
}

/** The access control list that request headers ask for, if any. */
export function requestedAcl(context: RequestContext, owner: string, bucketOwner = owner): { readonly acl: Acl; readonly canned?: string } | undefined {
  const canned = context.option('x-amz-acl');
  const grants: Grant[] = [];
  for (const [name, permission] of Object.entries(grantHeaders)) {
    const value = context.option(name);
    if (value === undefined) continue;
    for (const entry of value.split(',')) {
      const match = /^\s*(id|uri|emailAddress)\s*=\s*"?([^"]*)"?\s*$/iu.exec(entry);
      if (!match) throw new S3Error('InvalidArgument', 'Argument format not recognized', { details: { ArgumentName: name, ArgumentValue: value } });
      const type = match[1]!.toLowerCase();
      grants.push({ permission, grantee: type === 'id' ? userGrantee(context, match[2]!) : type === 'uri'
        ? groupGrantee(match[2]!) : emailGrantee(context, match[2]!) });
    }
  }
  if (canned !== undefined && grants.length) throw new S3Error('InvalidRequest', 'Specifying both Canned ACLs and Header Grants is not allowed');
  if (canned !== undefined) return { acl: cannedAcl(canned, owner, bucketOwner), canned };
  return grants.length ? { acl: { owner, grants } } : undefined;
}

export function parseAcl(context: RequestContext, root: XmlNode, owner: string): Acl {
  const malformed = (message = 'The XML you provided was not well-formed or did not validate against our published schema'): never => {
    throw new S3Error('MalformedACLError', message);
  };
  const ownerNode = childElement(root, 'Owner');
  const ownerId = ownerNode && childText(ownerNode, 'ID');
  if (ownerId === undefined) return malformed();
  if (ownerId !== owner) throw new S3Error('AccessDenied', 'Access Denied');
  const list = childElement(root, 'AccessControlList');
  if (!list) return malformed();
  const grants = childElements(list, 'Grant').map((node): Grant => {
    const grantee = childElement(node, 'Grantee');
    const permission = childText(node, 'Permission');
    if (!grantee || permission === undefined || !aclPermissions.has(permission)) return malformed();
    const type = (grantee.attributes.type ?? grantee.attributes['xsi:type'] ?? '').replace(/^.*:/u, '');
    const [id, uri, email] = [childText(grantee, 'ID'), childText(grantee, 'URI'), childText(grantee, 'EmailAddress')];
    let value: Grantee;
    if (type === 'CanonicalUser' && id !== undefined) value = userGrantee(context, id);
    else if (type === 'Group' && uri !== undefined) value = groupGrantee(uri);
    else if (type === 'AmazonCustomerByEmail' && email !== undefined) value = emailGrantee(context, email);
    else return malformed();
    return { grantee: value, permission: permission as AclPermission };
  });
  if (grants.length > maximumGrants) malformed(`The number of grants exceeds the limit of ${maximumGrants}`);
  return { owner, grants };
}

export function aclXml(context: RequestContext, acl: Acl): string {
  // Groups come first, the order in which most tools print grants.
  const ordered = [...acl.grants].sort((a, b) => Number(a.grantee.type !== 'Group') - Number(b.grantee.type !== 'Group'));
  const grants = ordered.map(({ grantee, permission }) => {
    const name = grantee.type === 'CanonicalUser' ? displayName(context, grantee.id) : '';
    const body = grantee.type === 'Group' ? xmlElement('URI', grantee.uri)
      : xmlElement('ID', grantee.id) + (name ? xmlElement('DisplayName', name) : '');
    return `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="${grantee.type}">${body}</Grantee>${xmlElement('Permission', permission)}</Grant>`;
  }).join('');
  return ownerXml(context, acl.owner) + xmlWrap('AccessControlList', grants);
}

export function assertAclAccepted(bucket: BucketInfo, acl: Acl): void {
  if (publicAccess(bucket)?.blockPublicAcls && isPublicAcl(acl)) {
    throw new S3Error('AccessDenied', 'Access Denied because public ACLs are blocked by the BlockPublicAcls setting in S3 Block Public Access.');
  }
}

export function aclsNotSupported(): S3Error { return new S3Error('AccessControlListNotSupported', 'The bucket does not allow ACLs'); }

function givesBucketOwnerControl(acl: Acl, bucketOwner: string): boolean {
  return acl.grants.some(({ grantee, permission }) => permission === 'FULL_CONTROL' && grantee.type === 'CanonicalUser' && grantee.id === bucketOwner);
}

/** Who owns what the caller creates in a bucket. */
export function writerId(context: RequestContext, bucket: BucketInfo): string {
  return effectiveOwnership(bucket) === 'BucketOwnerEnforced' ? bucket.owner : context.principal.account?.canonicalId ?? anonymousCanonicalId;
}

export interface NewObjectAccess {
  readonly owner: string;
  readonly acl?: Acl;
  /** Whether the request itself named an access control list, which needs its own permission. */
  readonly explicit: boolean;
}

/** Who owns a new object, and its access control list where the bucket still uses them. */
export function newObjectAccess(context: RequestContext, bucket: BucketInfo): NewObjectAccess {
  const writer = context.principal.account?.canonicalId ?? anonymousCanonicalId;
  const requested = requestedAcl(context, writer, bucket.owner);
  const ownership = effectiveOwnership(bucket);
  if (ownership === 'BucketOwnerEnforced') {
    const harmless = !requested || requested.canned === 'bucket-owner-full-control' ||
      requested.canned === undefined && requested.acl.grants.length === 1 && givesBucketOwnerControl(requested.acl, bucket.owner);
    if (!harmless) throw aclsNotSupported();
    return { owner: bucket.owner, explicit: false };
  }
  if (requested) assertAclAccepted(bucket, requested.acl);
  if (ownership === 'BucketOwnerPreferred' && requested?.canned === 'bucket-owner-full-control') {
    return { owner: bucket.owner, acl: privateAcl(bucket.owner), explicit: true };
  }
  return { owner: writer, acl: requested?.acl ?? privateAcl(writer), explicit: requested !== undefined };
}
