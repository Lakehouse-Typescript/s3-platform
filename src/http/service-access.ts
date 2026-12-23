import { bucketTag, parsedBucketPolicy } from './bucket-access.js';
import { evaluatePolicies, type PolicyDecision } from '../iam/policy.js';
import type { Principal } from '../iam/principal.js';
import type { BucketInfo } from '../storage/types.js';

/** What the policy of a bucket says about a part of S3 that wants to write a report about another bucket into it. */
export function serviceDecision(
  service: string, target: BucketInfo, source: BucketInfo, sourceAccount: string | undefined, key: string, conditions: Readonly<Record<string, string | undefined>> = {},
): PolicyDecision {
  const policy = parsedBucketPolicy(target)?.policy;
  if (!policy) return 'none';
  const principal: Principal = { type: 'service', arn: service, userId: service, policies: [] };
  const values: Readonly<Record<string, string | undefined>> = {
    'aws:sourcearn': 'arn:aws:s3:::' + source.name, 'aws:sourceaccount': sourceAccount, 'aws:securetransport': 'true', 'aws:principalisawsservice': 'true', ...conditions,
  };
  return evaluatePolicies([policy], {
    principal, action: 's3:PutObject', resource: `arn:aws:s3:::${target.name}/${key}`,
    condition(name) {
      const value = Object.hasOwn(values, name) ? values[name] : bucketTag(target, name);
      return value === undefined ? undefined : [value];
    },
  });
}
