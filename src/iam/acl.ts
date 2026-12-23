import { S3Error } from '../protocol/errors.js';

/** What an ACL can permit. */
export type AclPermission = 'FULL_CONTROL' | 'READ' | 'WRITE' | 'READ_ACP' | 'WRITE_ACP';

/** Who an ACL gives a permission to: an account, or a predefined group. */
export type Grantee =
  | { readonly type: 'CanonicalUser'; readonly id: string }
  | { readonly type: 'Group'; readonly uri: string };

/** One permission for one grantee. */
export interface Grant {
  readonly grantee: Grantee;
  readonly permission: AclPermission;
}

/** An access control list with its owner. */
export interface Acl {
  /** Canonical ID of the owner. */
  readonly owner: string;
  readonly grants: readonly Grant[];
}

export const allUsers = 'http://acs.amazonaws.com/groups/global/AllUsers';
export const authenticatedUsers = 'http://acs.amazonaws.com/groups/global/AuthenticatedUsers';
export const logDelivery = 'http://acs.amazonaws.com/groups/s3/LogDelivery';
export const knownGroups: ReadonlySet<string> = new Set([allUsers, authenticatedUsers, logDelivery]);
export const aclPermissions: ReadonlySet<string> = new Set<AclPermission>(['FULL_CONTROL', 'READ', 'WRITE', 'READ_ACP', 'WRITE_ACP']);
export const maximumGrants = 100;

const group = (uri: string, permission: AclPermission): Grant => ({ grantee: { type: 'Group', uri }, permission });
const user = (id: string, permission: AclPermission): Grant => ({ grantee: { type: 'CanonicalUser', id }, permission });

export function privateAcl(owner: string): Acl { return { owner, grants: [user(owner, 'FULL_CONTROL')] }; }

export function cannedAcl(name: string, owner: string, bucketOwner = owner): Acl {
  const full = user(owner, 'FULL_CONTROL');
  switch (name) {
    case 'private': return { owner, grants: [full] };
    case 'public-read': return { owner, grants: [full, group(allUsers, 'READ')] };
    case 'public-read-write': return { owner, grants: [full, group(allUsers, 'READ'), group(allUsers, 'WRITE')] };
    case 'authenticated-read': return { owner, grants: [full, group(authenticatedUsers, 'READ')] };
    case 'log-delivery-write': return { owner, grants: [full, group(logDelivery, 'WRITE'), group(logDelivery, 'READ_ACP')] };
    case 'aws-exec-read': return { owner, grants: [full] };
    case 'bucket-owner-read': return { owner, grants: bucketOwner === owner ? [full] : [full, user(bucketOwner, 'READ')] };
    case 'bucket-owner-full-control': return { owner, grants: bucketOwner === owner ? [full] : [full, user(bucketOwner, 'FULL_CONTROL')] };
    default: throw new S3Error('InvalidArgument', 'The canned ACL is not valid', { details: { ArgumentName: 'x-amz-acl', ArgumentValue: name } });
  }
}

export interface AclSubject {
  /** Undefined for an anonymous request. */
  readonly canonicalId?: string | undefined;
}

export function aclAllows(acl: Acl, subject: AclSubject, permission: AclPermission, options: { readonly ignorePublic?: boolean } = {}): boolean {
  return acl.grants.some(({ grantee, permission: granted }) => {
    if (granted !== permission && granted !== 'FULL_CONTROL') return false;
    if (grantee.type === 'CanonicalUser') return grantee.id === subject.canonicalId;
    if (options.ignorePublic) return false;
    return grantee.uri === allUsers || grantee.uri === authenticatedUsers && subject.canonicalId !== undefined;
  });
}

/** Whether an ACL gives access to everybody, or to everybody with any account. */
export function isPublicAcl(acl: Acl): boolean {
  return acl.grants.some(({ grantee }) => grantee.type === 'Group' && (grantee.uri === allUsers || grantee.uri === authenticatedUsers));
}
