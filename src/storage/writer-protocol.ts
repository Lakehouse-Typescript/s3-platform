import type { ChecksumAlgorithm, Checksums, ChecksumType } from '../protocol/checksums.js';
import type { WriteConditions } from '../protocol/conditions.js';
import { isS3ErrorCode, S3Error } from '../protocol/errors.js';
import type { StagedBlob } from './records.js';
import type { ReplicationResult, ReplicationScan } from './replication.js';
import type {
  BucketChange, BucketInfo, ChangeOrigin, CompletedPart, CompleteUploadInput, CreateBucketInput, DeleteObjectInput, DeleteObjectResult,
  MultipartUploadInfo, ObjectAddress, ObjectAttributes, ObjectChange, ObjectVersion, PartInfo, ReplicaIdentity, UpdateObjectOptions, UploadAddress,
} from './types.js';

export interface PublishInput {
  readonly bucket: string;
  readonly key: string;
  readonly attributes: ObjectAttributes;
  readonly size: number;
  readonly etag: string;
  readonly checksums?: Checksums;
  readonly checksumType?: ChecksumType;
  readonly blob: StagedBlob;
  readonly conditions: WriteConditions;
  readonly origin?: ChangeOrigin;
  readonly replica?: ReplicaIdentity;
}

export interface PublishPartInput extends UploadAddress {
  readonly part: Omit<PartInfo, 'lastModified'>;
  readonly blob: StagedBlob;
}

/** Versions that a search for existing ones has found, and where it goes on. Without a next position it is over. */
export interface ExistingVersions {
  readonly target: string;
  readonly bucket: string;
  readonly versions: readonly { readonly key: string; readonly versionId: string }[];
  readonly verify?: boolean;
  readonly next?: ReplicationScan;
}

export interface Commands {
  createBucket: { args: CreateBucketInput; result: BucketInfo };
  updateBucket: { args: { bucket: string; change: BucketChange }; result: void };
  deleteBucket: { args: { bucket: string }; result: void };
  publishObject: { args: PublishInput; result: ObjectVersion };
  updateObject: { args: { address: ObjectAddress; change: ObjectChange } & UpdateObjectOptions; result: ObjectVersion };
  deleteObjects: { args: { inputs: readonly DeleteObjectInput[] }; result: (DeleteObjectResult | SerializedError)[] };
  createUpload: { args: { bucket: string; upload: MultipartUploadInfo }; result: void };
  publishPart: { args: PublishPartInput; result: PartInfo };
  completeUpload: { args: CompleteUploadInput; result: ObjectVersion };
  abortUpload: { args: UploadAddress; result: void };
  putDocument: { args: { kind: string; name: string; value: string; revision?: number }; result: number };
  deleteDocument: { args: { kind: string; name: string }; result: boolean };
  settleReplication: { args: { target: string; name: string; result: ReplicationResult }; result: void };
  resumeReplication: { args: { target: string; name: string }; result: void };
  queueReplication: { args: ExistingVersions; result: void };
  /** In a cluster, an object may already refer to a file that another node sends. */
  reserve: { args: { file: string; instance: string }; result: 'missing' | 'present' | undefined };
  release: { args: { file: string }; result: void };
  lease: { args: { id: string; upload: string; instance: string }; result: void };
  endLease: { args: { id: string }; result: void };
  recover: { args: { instance: string }; result: void };
  /** Gives up the parts of objects that are gone, once nobody reads them any more. */
  dropUploads: { args: undefined; result: void };
  garbage: { args: { limit: number }; result: string[] };
  /** In a cluster: files are here that were missing. */
  arrived: { args: { files: readonly string[] }; result: void };
  /** Deletes the rows of files that are gone. Some may have been kept after all. */
  forget: { args: { files: string[]; kept?: string[] }; result: void };
  checkpoint: { args: undefined; result: void };
  close: { args: undefined; result: void };
}

export type WriterOperation = keyof Commands;
export type WriterArgs<K extends WriterOperation> = Commands[K]['args'];
export type WriterResult<K extends WriterOperation> = Commands[K]['result'];
export type WriterMessage = {
  /** In a cluster, the term in which the files of the operation were sent to the other nodes. */
  [K in WriterOperation]: { readonly id: number; readonly operation: K; readonly args: WriterArgs<K>; readonly term?: number }
}[WriterOperation];

/**
 * Bookkeeping that may be lost in a power failure without harm, because recovery
 * or the garbage collector does the same work again. These commits skip the disk flush.
 */
export const relaxedOperations: ReadonlySet<WriterOperation> = new Set<WriterOperation>([
  'release', 'lease', 'endLease', 'recover', 'dropUploads', 'garbage', 'forget', 'arrived', 'settleReplication', 'resumeReplication',
]);

export interface SerializedError {
  readonly failure: true;
  readonly message: string;
  readonly code?: string;
  readonly details?: Readonly<Record<string, string | number>>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly stack?: string;
}

export interface WriterReply { readonly id: number; readonly result?: unknown; readonly error?: SerializedError }

export function serializeError(error: unknown): SerializedError {
  const value = error instanceof Error ? error : new Error('Storage operation failed');
  if (value instanceof S3Error) {
    return { failure: true, message: value.message, code: value.code, details: value.details, headers: value.headers };
  }
  if (/database is (?:locked|busy)/iu.test(value.message)) {
    return { failure: true, message: 'Please reduce your request rate.', code: 'SlowDown' };
  }
  return { failure: true, message: value.message, ...(value.stack === undefined ? {} : { stack: value.stack }) };
}

export function restoreError(value: SerializedError): Error {
  if (value.code !== undefined && isS3ErrorCode(value.code)) {
    return new S3Error(value.code, value.message, {
      ...(value.details ? { details: value.details } : {}), ...(value.headers ? { headers: value.headers } : {}),
    });
  }
  const error = new Error(value.message);
  if (value.stack) error.stack = value.stack;
  return error;
}

export type { ChecksumAlgorithm, CompletedPart };
