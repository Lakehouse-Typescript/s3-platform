import type { Acl } from '../iam/acl.js';
import { isPublicPolicy, parsePolicy, type Policy } from '../iam/policy.js';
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
