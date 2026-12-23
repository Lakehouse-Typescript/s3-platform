import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

/**
 * Encrypted blobs are a 16 byte salt followed by AES-256-GCM chunks of 64 KiB
 * plaintext, each with its own tag. A range read decrypts only the chunks it
 * touches, and any change to a stored byte makes the read fail.
 */
export const sealedChunkBytes = 65_536;
const saltBytes = 16;
const tagBytes = 16;
const cipherName = 'aes-256-gcm';

export function sealedSize(size: number): number {
  return saltBytes + size + Math.ceil(size / sealedChunkBytes) * tagBytes;
}

/** The byte position of a chunk inside the stored blob. */
export function sealedOffset(chunk: number): number {
  return saltBytes + chunk * (sealedChunkBytes + tagBytes);
}

function blobKey(dataKey: Uint8Array, salt: Uint8Array): Buffer {
  return Buffer.from(hkdfSync('sha256', dataKey, salt, 's3-platform blob v1', 32));
}

/** A nonce never repeats: the key is unique to the blob and the counter to the chunk. */
function nonce(chunk: number): Buffer {
  const result = Buffer.alloc(12);
  result.writeBigUInt64BE(BigInt(chunk), 4);
  return result;
}

export class Sealer {
  private readonly key: Buffer;
  private chunk = 0;
  private buffered: Uint8Array[] = [];
  private bufferedBytes = 0;
  readonly salt = randomBytes(saltBytes);

  constructor(dataKey: Uint8Array) { this.key = blobKey(dataKey, this.salt); }

  private seal(plain: Uint8Array): Uint8Array[] {
    const cipher = createCipheriv(cipherName, this.key, nonce(this.chunk++));
    const data = cipher.update(plain);
    cipher.final();
    return [data, cipher.getAuthTag()];
  }

  push(bytes: Uint8Array): Uint8Array[] {
    this.buffered.push(bytes);
    this.bufferedBytes += bytes.byteLength;
    if (this.bufferedBytes < sealedChunkBytes) return [];
    const data = this.buffered.length === 1 ? bytes : Buffer.concat(this.buffered, this.bufferedBytes);
    const result: Uint8Array[] = [];
    let offset = 0;
    for (; data.byteLength - offset >= sealedChunkBytes; offset += sealedChunkBytes) {
      result.push(...this.seal(data.subarray(offset, offset + sealedChunkBytes)));
    }
    this.buffered = offset === data.byteLength ? [] : [data.subarray(offset)];
    this.bufferedBytes = data.byteLength - offset;
    return result;
  }

  finish(): Uint8Array[] {
    if (this.bufferedBytes === 0) return [];
    const data = Buffer.concat(this.buffered, this.bufferedBytes);
    this.buffered = [];
    this.bufferedBytes = 0;
    return this.seal(data);
  }
}

export function sealBuffer(dataKey: Uint8Array, plain: Uint8Array): Buffer {
  const sealer = new Sealer(dataKey);
  return Buffer.concat([sealer.salt, ...sealer.push(plain), ...sealer.finish()]);
}

export class Unsealer {
  private readonly key: Buffer;

  constructor(dataKey: Uint8Array, salt: Uint8Array) { this.key = blobKey(dataKey, salt); }

  open(chunk: number, sealed: Uint8Array): Buffer {
    if (sealed.byteLength < tagBytes) throw new Error('The encrypted object data is truncated');
    const decipher = createDecipheriv(cipherName, this.key, nonce(chunk));
    decipher.setAuthTag(sealed.subarray(sealed.byteLength - tagBytes));
    const plain = decipher.update(sealed.subarray(0, sealed.byteLength - tagBytes));
    decipher.final();
    return plain;
  }
}

export const sealedSaltBytes = saltBytes;
export const sealedTagBytes = tagBytes;
