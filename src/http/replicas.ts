import type { RequestContext } from './context.js';
import type { NewObjectAccess } from './acls.js';
import { authorizeAccess } from './object-options.js';
import type { ObjectAction } from '../iam/actions.js';
import { S3Error } from '../protocol/errors.js';
import { replicaHeaders } from '../protocol/replica-headers.js';
import { idSequence } from '../storage/records.js';
import type { BucketInfo, ReplicaIdentity } from '../storage/types.js';

const maximumLeadMs = 86_400_000;

function replicaHeader(context: RequestContext, name: string): string | undefined {
  const value = context.header(name);
  // Whoever could add this header to the request of somebody else could change its meaning.
  if (value !== undefined && (context.signature?.type !== 'REST-HEADER' || context.signature.version !== 'AWS4-HMAC-SHA256')) {
    throw new S3Error('InvalidRequest', `The header ${name} needs a request with an AWS Signature Version 4 in its headers.`);
  }
  return value;
}

function invalid(name: string, value: string): never {
  throw new S3Error('InvalidArgument', `The value of ${name} is not valid`, { details: { ArgumentName: name, ArgumentValue: value } });
}

function time(name: string, value: string): number {
  if (!/^\d{1,15}$/u.test(value) || Number(value) > Date.now() + maximumLeadMs) return invalid(name, value);
  return Number(value);
}

/** Tells which version a request brings from another server, if it does so. */
export function replicaIdentity(context: RequestContext): ReplicaIdentity | undefined {
  const versionId = replicaHeader(context, replicaHeaders.version);
  if (versionId === undefined) return;
  const sequence = idSequence(versionId);
  // A version from the distant future would stay the current one whatever happens.
  if (sequence === undefined || sequence > (Date.now() + maximumLeadMs) * 1000) return invalid(replicaHeaders.version, versionId);
  return { versionId, lastModified: time(replicaHeaders.modified, replicaHeader(context, replicaHeaders.modified) ?? '') };
}

/** Tells when another server made the change that a request brings. */
export function replicaChange(context: RequestContext): number | undefined {
  const changed = replicaHeader(context, replicaHeaders.changed);
  return changed === undefined ? undefined : time(replicaHeaders.changed, changed);
}

/** Checks the permission to store a version from another server. */
export async function authorizeReplica(
  context: RequestContext, bucket: BucketInfo, key: string, { tags, access }: { readonly tags?: Readonly<Record<string, string>> | undefined; readonly access?: NewObjectAccess } = {},
): Promise<void> {
  const actions: ObjectAction[] = ['s3:ReplicateObject', ...(tags && Object.keys(tags).length ? ['s3:ReplicateTags' as const] : [])];
  for (const action of actions) await context.authorize({ action, bucket, key });
  await authorizeAccess(context, bucket, key, access);
}
