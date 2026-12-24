import { randomBytes } from 'node:crypto';
import type { Checksums, ChecksumType } from '../protocol/checksums.js';
import { S3Error } from '../protocol/errors.js';
import type {
  BucketInfo, MultipartUploadInfo, ObjectAttributes, ObjectLockSettings, ObjectVersion, ReplicatedAttribute, ReplicationState, VersioningStatus,
} from './types.js';

export type Row = Record<string, string | number | bigint | Uint8Array | null>;

/**
 * Where the bytes of an object or part are, as stored in the blob column.
 * "i:<rowid>" is a row of inline_blobs, "f:<path>" a file below blobs/, and
 * "u:<upload id>" the completed parts of a multipart upload.
 */
export type BlobReference = string;

/** crcs holds the CRC-32 of each block of the data as stored, encrypted or not, four bytes each. Plain reads compare with them, and checks of the files. */
export type StagedBlob = ({ readonly inline: Uint8Array } | { readonly file: string; readonly term?: number }) & { readonly crcs?: Uint8Array };

/** The JSON column of an object row. */
export interface StoredInfo extends Omit<ObjectAttributes, 'owner' | 'storageClass'> {
  readonly checksums?: Checksums;
  readonly checksumType?: ChecksumType;
  readonly partCount?: number;
  readonly replica?: boolean;
  readonly replication?: Readonly<Record<string, ReplicationState>>;
  readonly changed?: Readonly<Partial<Record<ReplicatedAttribute, number>>>;
}

export const nullVersion = 'null';

/** Version and upload IDs start with their sequence number, so finding or sorting by one needs no extra index. */
export function sequencedId(sequence: number, ending = randomBytes(9).toString('hex')): string {
  return sequence.toString(16).padStart(14, '0') + ending;
}

export function idSequence(id: string): number | undefined {
  return /^[0-9a-f]{32}$/u.test(id) ? Number.parseInt(id.slice(0, 14), 16) : undefined;
}

export function versionSequence(versionId: string): number {
  const sequence = idSequence(versionId);
  if (sequence === undefined) {
    throw new S3Error('InvalidArgument', 'Invalid version id specified', { details: { ArgumentName: 'versionId', ArgumentValue: versionId } });
  }
  return sequence;
}

/**
 * How far below the sequence number in its ID a version can be. Two servers that replicate to each other
 * may give out the same number, and then one of the two versions moves down.
 */
export const sequenceSlack = 999;

let lastSequence = 0;

/**
 * Microseconds since the epoch, never repeating within the process, and higher than the number that came before in the
 * same history. If that one is from the future, only its own history goes on from there.
 */
export function nextSequence(after = 0): number {
  lastSequence = Math.max(Date.now() * 1000, lastSequence + 1);
  return Math.max(lastSequence, after + 1);
}

export const keyBytes = (key: string): Buffer => Buffer.from(key, 'utf8');
export const keyString = (value: Row[string]): string => {
  const bytes = value as Uint8Array;
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8');
};

/** The first byte string after every string that starts with prefix. */
export function prefixEnd(prefix: Uint8Array): Buffer | null {
  const result = Buffer.from(prefix);
  for (let index = result.length - 1; index >= 0; index--) {
    if (result[index] !== 255) {
      result[index] = result[index]! + 1;
      return result.subarray(0, index + 1);
    }
  }
  return null;
}

interface StoredBucketInfo {
  readonly versioning?: VersioningStatus;
  readonly objectLock?: ObjectLockSettings;
  readonly configuration: Readonly<Record<string, unknown>>;
}

export function bucketFromRow(row: Row): BucketInfo {
  const info = JSON.parse(String(row.info)) as StoredBucketInfo;
  return {
    name: String(row.name), owner: String(row.owner), createdAt: Number(row.created), revision: Number(row.revision), ...info,
  };
}

export function versionFromRow(row: Row, isLatest: boolean, key = keyString(row.key!)): ObjectVersion {
  const info = JSON.parse(String(row.info)) as StoredInfo;
  return {
    ...info, key, versionId: row.version === null ? nullVersion : String(row.version), isLatest, deleteMarker: row.marker === 1,
    lastModified: Number(row.modified), size: Number(row.size), etag: String(row.etag), owner: String(row.owner),
    storageClass: String(row.class),
  };
}

export function uploadFromRow(row: Row): MultipartUploadInfo {
  return { ...JSON.parse(String(row.info)) as Omit<MultipartUploadInfo, 'uploadId' | 'key'>, uploadId: String(row.id), key: keyString(row.key!) };
}

export function noSuchBucket(bucket: string): S3Error {
  return new S3Error('NoSuchBucket', 'The specified bucket does not exist', { details: { BucketName: bucket } });
}

export function noSuchKey(key: string): S3Error {
  return new S3Error('NoSuchKey', 'The specified key does not exist.', { details: { Key: key } });
}

export function noSuchVersion(key: string, versionId: string): S3Error {
  return new S3Error('NoSuchVersion', 'The specified version does not exist.', { details: { Key: key, VersionId: versionId } });
}

export function noSuchUpload(uploadId: string): S3Error {
  return new S3Error('NoSuchUpload', 'The specified upload does not exist. The upload ID may be invalid, ' +
    'or the upload may have been aborted or completed.', { details: { UploadId: uploadId } });
}
