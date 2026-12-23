import type { RequestContext } from './context.js';
import type { Acl } from '../iam/acl.js';
import { isPublicPolicy, parsePolicy, type Policy } from '../iam/policy.js';
import { S3Error } from '../protocol/errors.js';
import type { BucketInfo } from '../storage/types.js';

export type ObjectOwnership = 'BucketOwnerEnforced' | 'BucketOwnerPreferred' | 'ObjectWriter';

export interface PublicAccessBlock {
  readonly blockPublicAcls: boolean;
  readonly ignorePublicAcls: boolean;
  readonly blockPublicPolicy: boolean;
  readonly restrictPublicBuckets: boolean;
}

export function publicAccess(bucket: BucketInfo): PublicAccessBlock | undefined {
  return bucket.configuration.publicAccessBlock as PublicAccessBlock | undefined;
}

/** Buckets without ownership controls behave like buckets from before that setting existed. */
export function effectiveOwnership(bucket: BucketInfo): ObjectOwnership {
  return bucket.configuration.ownershipControls as ObjectOwnership | undefined ?? 'ObjectWriter';
}

/** Whether policies may ask about the tags of a bucket. They can only once somebody has turned that on for the bucket. */
export function usesTagsForAccess(bucket: BucketInfo): boolean { return bucket.configuration.abac === true; }

/** The tag of a bucket that a condition key such as aws:resourcetag/unit names. */
export function bucketTag(bucket: BucketInfo, conditionKey: string): string | undefined {
  const name = /^(?:aws:resourcetag|s3:buckettag)\/(.+)$/u.exec(conditionKey)?.[1];
  if (name === undefined || !usesTagsForAccess(bucket)) return;
  return tagValue(bucket.configuration.tagging as Readonly<Record<string, string>> | undefined, name);
}

/** Finds a value by its name. If there is none, one whose name has other capital letters counts. */
export function tagValue<T>(values: Readonly<Record<string, T>> | undefined, name: string): T | undefined {
  if (!values) return;
  if (Object.hasOwn(values, name)) return values[name];
  return Object.entries(values).find(([other]) => other.toLowerCase() === name.toLowerCase())?.[1];
}

export function bucketAcl(bucket: BucketInfo): Acl | undefined { return bucket.configuration.acl as Acl | undefined; }

export interface ParsedBucketPolicy { readonly policy: Policy; readonly isPublic: boolean }

const parsed = new WeakMap<BucketInfo, ParsedBucketPolicy | null>();

/** The store returns the same object for an unchanged bucket, so the policy is parsed once per change. */
export function parsedBucketPolicy(bucket: BucketInfo): ParsedBucketPolicy | undefined {
  let result = parsed.get(bucket);
  if (result === undefined) {
    const source = bucket.configuration.policy as string | undefined;
    if (source === undefined) result = null;
    else {
      const policy = parsePolicy(source, { kind: 'bucket', stored: true });
      result = { policy, isPublic: isPublicPolicy(policy) };
    }
    parsed.set(bucket, result);
  }
  return result ?? undefined;
}

/** Checks conditions that concern the bucket as a whole, whatever the call does with it. */
export async function admitToBucket(context: RequestContext): Promise<void> {
  const { bucketName } = context;
  const expected = context.option('x-amz-expected-bucket-owner');
  const bucket = await context.bucket().catch((error: unknown) => {
    if (error instanceof S3Error && error.code === 'NoSuchBucket') return;
    throw error;
  });
  if (!bucket || bucketName === undefined) return;
  if (expected !== undefined && expected !== bucket.owner) {
    if (context.accountOf(bucket.owner)?.id !== expected) throw new S3Error('AccessDenied', 'Access Denied');
  }
  assertPayer(context, bucket);
}

/** Checks that callers from other accounts agree to pay, if the bucket wants that. */
export function assertPayer(context: RequestContext, bucket: BucketInfo): void {
  const { principal } = context;
  if (bucket.configuration.requestPayment !== 'Requester' || principal.account?.canonicalId === bucket.owner) return;
  if (principal.type === 'anonymous' || context.option('x-amz-request-payer')?.toLowerCase() !== 'requester') {
    throw new S3Error('AccessDenied', 'Access Denied');
  }
  context.response.setHeader('x-amz-request-charged', 'requester');
}
