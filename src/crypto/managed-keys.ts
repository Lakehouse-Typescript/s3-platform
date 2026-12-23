import { managedKeyId, type KeyProvider } from './key-provider.js';
import { S3Error } from '../protocol/errors.js';
import type { SealedKey } from '../storage/types.js';

/** Binds a wrapped key to the object it belongs to, so it cannot be moved to another one. */
export function keyBinding(bucket: string, key: string, context?: string): string { return JSON.stringify([bucket, key, context ?? '']); }

/** Recovers the data key of an object that a key of this server encrypts. */
export async function openManagedKey(provider: KeyProvider | undefined, { keyId, wrappedKey, context }: SealedKey, bucket: string, key: string): Promise<Uint8Array> {
  if (!provider) throw new S3Error('KMS.NotFoundException', 'The key that encrypts this object is not configured on this server.');
  return provider.unwrap(keyId ?? managedKeyId, wrappedKey, keyBinding(bucket, key, context));
}
