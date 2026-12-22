import type { CompletedPart, MultipartUploadInfo, ObjectInfo, PartInfo, WriteConditions, BucketInfo } from './types.js';
import type { ChecksumAlgorithm } from '../protocol/checksums.js';

export interface ObjectAddress {
  readonly bucket: string;
  readonly key: string;
}

export interface UploadAddress extends ObjectAddress {
  readonly uploadId: string;
}

export interface StoredPart {
  readonly blobId: string;
  readonly info: PartInfo;
}

export interface PinnedObject {
  readonly blobId: string;
  readonly info: ObjectInfo;
}

export interface Pin {
  readonly pinId: string;
  readonly pid: number;
  readonly host: string;
}

interface Commands {
  listBuckets: { args: undefined; result: BucketInfo[] };
  createBucket: { args: { bucket: string }; result: void };
  headBucket: { args: { bucket: string }; result: BucketInfo };
  deleteBucket: { args: { bucket: string }; result: void };
  beginListing: { args: { id: string; bucket: string }; result: void };
  endListing: { args: { id: string }; result: void };
  listObjects: { args: { id: string; bucket: string; prefix: string; after?: string; limit: number }; result: ObjectInfo[] };
  reserveBlob: { args: { id: string; pid: number; host: string }; result: void };
  abandonBlob: { args: { id: string }; result: void };
  publishObject: { args: ObjectAddress & { blobId: string; info: ObjectInfo; conditions: WriteConditions }; result: void };
  pinObject: { args: ObjectAddress & Pin; result: PinnedObject };
  deleteObject: { args: ObjectAddress & { conditions: WriteConditions }; result: void };
  createUpload: { args: { bucket: string; upload: MultipartUploadInfo }; result: void };
  getUpload: { args: UploadAddress; result: MultipartUploadInfo };
  publishPart: { args: UploadAddress & { blobId: string; info: PartInfo }; result: void };
  listParts: { args: UploadAddress; result: { upload: MultipartUploadInfo; parts: PartInfo[] } };
  snapshotParts: { args: UploadAddress & { parts: readonly CompletedPart[] }; result: { upload: MultipartUploadInfo; parts: StoredPart[] } };
  pinPart: { args: UploadAddress & Pin & { partNumber: number; blobId: string }; result: void };
  unpin: { args: { pinId: string }; result: boolean };
  pins: { args: { host: string }; result: { pinId: string; pid: number }[] };
  completeUpload: { args: UploadAddress & { blobId: string; info: ObjectInfo; parts: StoredPart[]; conditions: WriteConditions }; result: void };
  abortUpload: { args: UploadAddress; result: void };
  listUploads: { args: { id: string; bucket: string; afterKey?: string; afterId?: string; limit: number }; result: MultipartUploadInfo[] };
  garbage: { args: { limit: number }; result: string[] };
  forgetGarbage: { args: { ids: string[] }; result: void };
  staged: { args: { host: string }; result: { id: string; pid: number }[] };
  close: { args: undefined; result: void };
}

export type DbOperation = keyof Commands;
export type DbArgs<K extends DbOperation> = Commands[K]['args'];
export type DbResult<K extends DbOperation> = Commands[K]['result'];
export type DbMessage = {
  [K in DbOperation]: { readonly id: number; readonly operation: K; readonly args: DbArgs<K> }
}[DbOperation];

export type DbReply = { readonly id: number; readonly result?: unknown; readonly error?: {
  readonly name: string; readonly message: string; readonly code?: string; readonly stack?: string;
} };

export interface UploadChecksum {
  readonly algorithm: ChecksumAlgorithm;
  readonly type?: 'FULL_OBJECT' | 'COMPOSITE';
}
