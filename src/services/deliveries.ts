import { createWriteKey, type BucketEncryption, type EncryptionRequest } from '../http/encryption.js';
import { effectiveLock } from '../http/object-options.js';
import type { ObjectEvent, S3ServerOptions } from '../http/options.js';
import type { Account } from '../iam/principal.js';
import { createAccount, defaultAccountId } from '../iam/static.js';
import type { ObjectBody } from '../protocol/body.js';
import { S3Error } from '../protocol/errors.js';
import { changeOrigin } from '../storage/notifications.js';
import type { BucketInfo, ObjectStore, ObjectVersion } from '../storage/types.js';

/** What a service needs that writes objects into the buckets of others. Use the same accounts, region and keys as for the server. */
export interface DeliveryOptions extends Pick<S3ServerOptions, 'accounts' | 'defaultAccount' | 'eventTargets' | 'keyProvider' | 'region'> {
  readonly store: ObjectStore;
  readonly onEvent?: (event: ObjectEvent) => void;
}

export interface Delivery {
  /** The bucket that the object reports on. */
  readonly source: BucketInfo;
  readonly target: BucketInfo;
  readonly key: string;
  readonly contentType: string;
  /** Replaces the default encryption of the target. */
  readonly encryption?: EncryptionRequest['managed'];
}

export async function findBucket(store: ObjectStore, name: string): Promise<BucketInfo | undefined> {
  try { return await store.getBucket(name); }
  catch (error) {
    if (error instanceof S3Error && error.code === 'NoSuchBucket') return;
    throw error;
  }
}

export function owningAccount({ accounts, defaultAccount }: DeliveryOptions, { owner }: BucketInfo): Account {
  return accounts?.byCanonicalId(owner) ?? defaultAccount ?? createAccount({ id: defaultAccountId });
}

/** Writes an object like any other in the target: with its encryption, its default lock and its notifications. */
export async function deliver(options: DeliveryOptions, { source, target, key, contentType, encryption }: Delivery, body: ObjectBody): Promise<ObjectVersion> {
  const { store, region, keyProvider, eventTargets, onEvent } = options;
  const managed = encryption ?? target.configuration.encryption as BucketEncryption | undefined;
  const writeKey = await createWriteKey(
    { settings: { region, account: owningAccount(options, source), ...(keyProvider ? { keyProvider } : {}) } }, managed ? { managed } : undefined, target.name, key);
  const stored = await store.putObject({
    bucket: target.name, key, owner: target.owner, metadata: { contentType, userMetadata: {} }, ...writeKey, ...effectiveLock(target, {}),
    ...changeOrigin(target, eventTargets, ['ObjectCreated:Put']),
  }, body);
  onEvent?.({ name: 'ObjectCreated:Put', bucket: target.name, key, versionId: stored.versionId, size: stored.size, etag: stored.etag, at: Date.now() });
  return stored;
}
