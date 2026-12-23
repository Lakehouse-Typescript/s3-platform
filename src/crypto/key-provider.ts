import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { S3Error } from '../protocol/errors.js';

/** A new data key, in plain form and wrapped for storage. */
export interface GeneratedKey {
  /** The full identifier of the master key that wraps the data key. */
  readonly keyId: string;
  readonly dataKey: Uint8Array;
  /** The data key, encrypted by the master key. */
  readonly wrappedKey: string;
}

/** Wraps the data keys of encrypted objects. Implement it to connect a key management service. */
export interface KeyProvider {
  /** Creates a data key under the named master key. The context must be presented again to unwrap it. */
  generate(keyId: string, context: string): GeneratedKey | Promise<GeneratedKey>;
  unwrap(keyId: string, wrappedKey: string, context: string): Uint8Array | Promise<Uint8Array>;
}

/** Master key for server-side encryption with keys that the server manages (SSE-S3). */
export const managedKeyId = 'aws/s3';

/** Encrypts a data key. The context must be the same to unwrap it. */
export function wrapKey(masterKey: Uint8Array, dataKey: Uint8Array, context: string): string {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', masterKey, nonce).setAAD(Buffer.from(context));
  return Buffer.concat([nonce, cipher.update(dataKey), cipher.final(), cipher.getAuthTag()]).toString('base64');
}

/** Decrypts a wrapped key. Fails if it, or its context, was changed. */
export function unwrapKey(masterKey: Uint8Array, wrappedKey: string, context: string): Buffer {
  const bytes = Buffer.from(wrappedKey, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', masterKey, bytes.subarray(0, 12))
    .setAAD(Buffer.from(context)).setAuthTag(bytes.subarray(-16));
  return Buffer.concat([decipher.update(bytes.subarray(12, -16)), decipher.final()]);
}

/** Master keys kept in memory, usually read from a private file. */
export class LocalKeyProvider implements KeyProvider {
  private readonly keys = new Map<string, Buffer>();

  /** Maps key IDs to 32 byte keys in base64. The entry aws/s3 is the default. */
  constructor(keys: Readonly<Record<string, string>>) {
    for (const [id, value] of Object.entries(keys)) {
      const key = typeof value === 'string' ? Buffer.from(value, 'base64') : Buffer.alloc(0);
      if (!/^[\w/:.-]{1,256}$/u.test(id) || key.length !== 32) throw new TypeError(`Encryption key ${JSON.stringify(id)} must be 32 bytes in base64`);
      this.keys.set(id, key);
    }
    if (!this.keys.has(managedKeyId)) throw new TypeError(`The encryption keys must include ${managedKeyId}`);
  }

  private find(keyId: string): Buffer {
    const key = this.keys.get(keyId) ?? this.keys.get(/^arn:aws[a-z-]*:kms:[^:]*:[^:]*:(?:key|alias)\/(.+)$/u.exec(keyId)?.[1] ?? '') ??
      this.keys.get(keyId.replace(/^alias\//u, ''));
    if (!key) throw new S3Error('KMS.NotFoundException', `Key '${keyId}' does not exist`);
    return key;
  }

  generate(keyId: string, context: string): GeneratedKey {
    const master = this.find(keyId);
    const dataKey = randomBytes(32);
    return { keyId, dataKey, wrappedKey: wrapKey(master, dataKey, context) };
  }

  unwrap(keyId: string, wrappedKey: string, context: string): Uint8Array { return unwrapKey(this.find(keyId), wrappedKey, context); }
}
