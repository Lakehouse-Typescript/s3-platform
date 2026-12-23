import { createHash, randomBytes } from 'node:crypto';
import type { RequestContext, ServerSettings } from './context.js';
import { managedKeyId, unwrapKey, wrapKey } from '../crypto/key-provider.js';
import { S3Error } from '../protocol/errors.js';
import type { BucketInfo, SealedKey } from '../storage/types.js';

export interface BucketEncryption {
  readonly algorithm: 'AES256' | 'aws:kms' | 'aws:kms:dsse';
  readonly keyId?: string;
  readonly bucketKey?: boolean;
  /** Encryption types that requests may not use, such as SSE-C. */
  readonly blocked?: readonly string[];
}

/** A data key for new data, with the sealed form that is stored next to it. */
export interface WriteKey {
  readonly dataKey: Uint8Array;
  readonly encryption: SealedKey;
}

const prefix = 'x-amz-server-side-encryption';
const sourcePrefix = 'x-amz-copy-source-server-side-encryption';

interface CustomerKey { readonly key: Buffer; readonly md5: string }

function customerKey(context: RequestContext, base: string): CustomerKey | undefined {
  const [algorithm, encoded, md5] = ['-customer-algorithm', '-customer-key', '-customer-key-md5'].map((suffix) => context.option(base + suffix));
  if (algorithm === undefined && encoded === undefined && md5 === undefined) return;
  if (!context.secure && !context.settings.allowInsecureCustomerKeys) {
    throw new S3Error('InvalidRequest', 'Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.');
  }
  const missing = (what: string): never => {
    throw new S3Error('InvalidArgument', `Requests specifying Server Side Encryption with Customer provided keys must provide ${what}.`);
  };
  if (algorithm === undefined) return missing('a valid encryption algorithm');
  if (algorithm !== 'AES256') {
    throw new S3Error('InvalidEncryptionAlgorithmError', 'The encryption request you specified is not valid. The valid value is AES256.', {
      details: { ArgumentName: base + '-customer-algorithm', ArgumentValue: algorithm },
    });
  }
  if (encoded === undefined) return missing('an appropriate secret key');
  if (md5 === undefined) return missing('the client calculated MD5 of the secret key');
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32) throw new S3Error('InvalidArgument', 'The secret key was invalid for the specified algorithm.');
  if (createHash('md5').update(key).digest('base64') !== md5) {
    throw new S3Error('InvalidArgument', 'The calculated MD5 hash of the key did not match the hash that was provided.');
  }
  return { key, md5 };
}

/** Binds a wrapped key to the object it belongs to, so it cannot be moved to another one. */
function binding(bucket: string, key: string, context?: string): string { return JSON.stringify([bucket, key, context ?? '']); }

function encryptionContext(context: RequestContext): string | undefined {
  const encoded = context.option(prefix + '-context');
  if (encoded === undefined) return;
  try {
    const value = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')) as unknown;
    if (typeof value === 'object' && value !== null && !Array.isArray(value) && Object.values(value).every((item) => typeof item === 'string')) return encoded;
  } catch { /* Reported below. */ }
  throw new S3Error('InvalidArgument', 'The header \'x-amz-server-side-encryption-context\' shall be Base64-encoded UTF-8 string holding JSON which represents a string-string map');
}

export interface EncryptionRequest {
  readonly customer?: CustomerKey;
  readonly managed?: Omit<BucketEncryption, 'blocked'> & { readonly context?: string };
}

/** Reads the encryption that a write asks for, falling back to the default of the bucket. */
export function requestedEncryption(context: RequestContext, bucket: BucketInfo): EncryptionRequest | undefined {
  const customer = customerKey(context, prefix);
  const algorithm = context.option(prefix);
  const keyId = context.option(prefix + '-aws-kms-key-id');
  const details = encryptionContext(context);
  const bucketKeyValue = context.option(prefix + '-bucket-key-enabled');
  if (bucketKeyValue !== undefined && !/^(?:true|false)$/iu.test(bucketKeyValue)) {
    throw new S3Error('InvalidArgument', 'The value specified for x-amz-server-side-encryption-bucket-key-enabled is not valid.');
  }
  const fallback = bucket.configuration.encryption as BucketEncryption | undefined;
  if (customer) {
    if (algorithm !== undefined || keyId !== undefined) {
      throw new S3Error('InvalidArgument', 'Server Side Encryption with Customer provided key is incompatible with the encryption method specified',
        { details: { ArgumentName: prefix, ArgumentValue: algorithm ?? '' } });
    }
    if (fallback?.blocked?.includes('SSE-C')) throw new S3Error('AccessDenied', 'The bucket does not accept server-side encryption with customer-provided keys.');
    return { customer };
  }
  if (algorithm === undefined) {
    if (keyId !== undefined || details !== undefined) {
      throw new S3Error('InvalidArgument', 'Server Side Encryption with AWS KMS managed key requires HTTP header x-amz-server-side-encryption : aws:kms');
    }
    if (!fallback) return;
    const { blocked: _blocked, ...managed } = fallback;
    return { managed };
  }
  if (algorithm !== 'AES256' && algorithm !== 'aws:kms' && algorithm !== 'aws:kms:dsse') {
    throw new S3Error('InvalidArgument', 'The encryption method specified is not supported', { details: { ArgumentName: prefix, ArgumentValue: algorithm } });
  }
  if (algorithm === 'AES256' && (keyId !== undefined || details !== undefined)) {
    throw new S3Error('InvalidArgument', 'Server Side Encryption with AWS KMS managed key requires HTTP header x-amz-server-side-encryption : aws:kms',
      { details: { ArgumentName: prefix, ArgumentValue: algorithm } });
  }
  const selected = keyId ?? (algorithm !== 'AES256' && fallback?.algorithm === algorithm ? fallback.keyId : undefined);
  const bucketKey = bucketKeyValue === undefined ? fallback?.bucketKey : bucketKeyValue.toLowerCase() === 'true';
  return { managed: {
    algorithm, ...(selected === undefined ? {} : { keyId: selected }), ...(details === undefined ? {} : { context: details }),
    ...(algorithm === 'AES256' || bucketKey === undefined ? {} : { bucketKey }),
  } };
}

/** The part of a request that creating a key needs. Background services write objects without a request. */
export interface KeyContext { readonly settings: Pick<ServerSettings, 'account' | 'keyProvider' | 'region'> }

/** The complete name of a KMS key, as S3 reports it. */
function keyName(context: KeyContext, keyId: string | undefined): string {
  return keyId ?? `arn:aws:kms:${context.settings.region}:${context.settings.account.id}:alias/${managedKeyId}`;
}

export async function createWriteKey(
  context: KeyContext, request: EncryptionRequest | undefined, bucket: string, key: string,
): Promise<WriteKey | undefined> {
  if (!request) return;
  if (request.customer) {
    const dataKey = randomBytes(32);
    return { dataKey, encryption: { algorithm: 'SSE-C', wrappedKey: wrapKey(request.customer.key, dataKey, binding(bucket, key)) } };
  }
  const { algorithm, keyId, context: details, bucketKey } = request.managed!;
  const provider = context.settings.keyProvider;
  if (!provider) throw new S3Error('InvalidRequest', 'This server has no encryption keys configured, so it cannot encrypt objects.');
  const name = algorithm === 'AES256' ? managedKeyId : keyName(context, keyId);
  const generated = await provider.generate(name, binding(bucket, key, details));
  return { dataKey: generated.dataKey, encryption: {
    algorithm, wrappedKey: generated.wrappedKey, keyId: generated.keyId, ...(details === undefined ? {} : { context: details }), ...(bucketKey ? { bucketKey } : {}),
  } };
}

/** Recovers the data key of an object or upload, checking the customer key that came with the request. */
export async function openKey(
  context: RequestContext, encryption: SealedKey | undefined, bucket: string, key: string, source: 'request' | 'copy-source' | 'upload' = 'request',
): Promise<Uint8Array | undefined> {
  const customer = customerKey(context, source === 'copy-source' ? sourcePrefix : prefix);
  if (encryption?.algorithm !== 'SSE-C') {
    if (customer) throw new S3Error('InvalidRequest', 'The encryption parameters are not applicable to this object.');
    if (!encryption) return;
    const provider = context.settings.keyProvider;
    if (!provider) throw new S3Error('KMS.NotFoundException', 'The key that encrypts this object is not configured on this server.');
    return provider.unwrap(encryption.keyId ?? managedKeyId, encryption.wrappedKey, binding(bucket, key, encryption.context));
  }
  if (!customer) {
    throw new S3Error('InvalidRequest', source === 'upload'
      ? 'The multipart upload initiate requested encryption. Subsequent part requests must include the appropriate encryption parameters.'
      : 'The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.');
  }
  try { return unwrapKey(customer.key, encryption.wrappedKey, binding(bucket, key)); }
  catch {
    if (source === 'upload') {
      throw new S3Error('InvalidRequest', 'The provided encryption parameters did not match the ones used originally.');
    }
    throw new S3Error('AccessDenied', 'Access Denied');
  }
}

/** Fails like a read would when the customer key is missing or wrong, without reading anything. */
export async function assertReadable(context: RequestContext, encryption: SealedKey | undefined, bucket: string, key: string): Promise<void> {
  if (encryption?.algorithm === 'SSE-C' || context.option(prefix + '-customer-algorithm') !== undefined) await openKey(context, encryption, bucket, key);
}

export function encryptionHeaders(context: RequestContext, encryption: SealedKey | undefined): Record<string, string> {
  if (!encryption) return {};
  if (encryption.algorithm === 'SSE-C') {
    const md5 = context.option(prefix + '-customer-key-md5');
    return { [prefix + '-customer-algorithm']: 'AES256', ...(md5 === undefined ? {} : { [prefix + '-customer-key-MD5']: md5 }) };
  }
  if (encryption.algorithm === 'AES256') return { [prefix]: 'AES256' };
  return {
    [prefix]: encryption.algorithm, [prefix + '-aws-kms-key-id']: encryption.keyId ?? '',
    ...(encryption.bucketKey ? { [prefix + '-bucket-key-enabled']: 'true' } : {}),
    ...(encryption.context === undefined ? {} : { [prefix + '-context']: encryption.context }),
  };
}
