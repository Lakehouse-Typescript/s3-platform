import type { S3Action, S3AuthorizationRequest } from '../http/context.js';
import type { S3Credential } from '../protocol/sigv4.js';

const actions: ReadonlySet<string> = new Set<S3Action>([
  's3:ListAllMyBuckets', 's3:CreateBucket', 's3:DeleteBucket', 's3:ListBucket',
  's3:GetObject', 's3:PutObject', 's3:DeleteObject', 's3:ListBucketMultipartUploads',
  's3:ListMultipartUploadParts', 's3:AbortMultipartUpload',
]);

export interface AccessGrant {
  readonly bucket: string;
  readonly prefix?: string;
  readonly actions: readonly (S3Action | '*')[];
}

export interface StaticAccessKey extends S3Credential {
  readonly accessKeyId: string;
  readonly grants: readonly AccessGrant[];
}

export interface StaticAuthenticator {
  resolveCredential(accessKeyId: string): S3Credential | undefined;
  authorize(request: S3AuthorizationRequest): boolean;
}

export function createStaticAuthenticator(keys: readonly StaticAccessKey[]): StaticAuthenticator {
  if (!Array.isArray(keys) || !keys.length) throw new TypeError('At least one access key is required');
  const entries = new Map<string, StaticAccessKey>();
  for (const key of keys) {
    if (!key || typeof key.accessKeyId !== 'string' || !/^[A-Za-z0-9_-]{3,128}$/u.test(key.accessKeyId) ||
      typeof key.secretAccessKey !== 'string' || key.secretAccessKey.length < 16 ||
      !Array.isArray(key.grants) || !key.grants.length || entries.has(key.accessKeyId) ||
      key.sessionToken !== undefined && (typeof key.sessionToken !== 'string' || !key.sessionToken)) {
      throw new TypeError('Invalid or duplicate access key configuration');
    }
    const grants: AccessGrant[] = [];
    for (const grant of key.grants) {
      if (!grant || typeof grant.bucket !== 'string' || !grant.bucket ||
        grant.prefix !== undefined && typeof grant.prefix !== 'string' ||
        !Array.isArray(grant.actions) || !grant.actions.length ||
        grant.actions.some((action: string) => action !== '*' && !actions.has(action))) {
        throw new TypeError('Invalid access grant configuration');
      }
      grants.push({ bucket: grant.bucket, actions: [...grant.actions],
        ...(grant.prefix === undefined ? {} : { prefix: grant.prefix }) });
    }
    entries.set(key.accessKeyId, { accessKeyId: key.accessKeyId, secretAccessKey: key.secretAccessKey, grants,
      ...(key.sessionToken === undefined ? {} : { sessionToken: key.sessionToken }) });
  }
  return {
    resolveCredential(accessKeyId) {
      const key = entries.get(accessKeyId);
      return key && { secretAccessKey: key.secretAccessKey, ...(key.sessionToken ? { sessionToken: key.sessionToken } : {}) };
    },
    authorize({ accessKeyId, action, bucket, key, prefix }) {
      return entries.get(accessKeyId)?.grants.some((grant) => {
        if (!grant.actions.includes('*') && !grant.actions.includes(action)) return false;
        if (bucket === undefined) return grant.bucket === '*' && !grant.prefix;
        if (grant.bucket !== '*' && grant.bucket !== bucket) return false;
        if (!grant.prefix) return true;
        if (key !== undefined) return key.startsWith(grant.prefix);
        if (prefix !== undefined) return prefix.startsWith(grant.prefix);
        return false;
      }) ?? false;
    },
  };
}
