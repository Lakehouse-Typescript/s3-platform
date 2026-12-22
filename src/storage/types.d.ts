import type { ChecksumAlgorithm } from '../protocol/checksums.js';

export interface BucketInfo {
  readonly name: string;
  readonly createdAt: number;
}

export interface ObjectMetadata {
  readonly contentType?: string;
  readonly contentEncoding?: string;
  readonly contentDisposition?: string;
  readonly contentLanguage?: string;
  readonly cacheControl?: string;
  readonly expires?: string;
  readonly userMetadata: Readonly<Record<string, string>>;
}

export interface ObjectInfo extends ObjectMetadata {
  readonly key: string;
  readonly size: number;
  /** The entity tag without HTTP quotes. */
  readonly etag: string;
  readonly lastModified: number;
  readonly checksums?: Readonly<Partial<Record<ChecksumAlgorithm, string>>>;
  readonly checksumType?: 'FULL_OBJECT' | 'COMPOSITE';
  readonly partCount?: number;
}

export interface WriteConditions {
  readonly ifMatch?: string;
  readonly ifNoneMatch?: string;
}

export interface ByteRange {
  readonly start: number;
  /** Exclusive end, following the usual JavaScript range convention. */
  readonly end: number;
}

export interface OpenObject {
  readonly info: ObjectInfo;
  /** Reads the same object snapshot described by info. */
  read(range?: ByteRange): AsyncIterable<Uint8Array>;
  close(): Promise<void>;
}

export interface MultipartUploadInfo extends ObjectMetadata {
  readonly key: string;
  readonly uploadId: string;
  readonly initiatedAt: number;
  readonly checksumAlgorithm?: ChecksumAlgorithm;
  readonly checksumType?: 'FULL_OBJECT' | 'COMPOSITE';
}

export interface PartInfo {
  readonly partNumber: number;
  readonly etag: string;
  readonly size: number;
  readonly lastModified: number;
  readonly checksums?: Readonly<Partial<Record<ChecksumAlgorithm, string>>>;
}

export interface CompletedPart {
  readonly partNumber: number;
  readonly etag: string;
  readonly checksums?: Readonly<Partial<Record<ChecksumAlgorithm, string>>>;
}

/**
 * Storage operations used by the S3 endpoint. Writes consume the entire input
 * before publishing and evaluate conditions atomically with publication.
 */
export interface ObjectStore {
  listBuckets(): Promise<readonly BucketInfo[]>;
  createBucket(bucket: string): Promise<void>;
  headBucket(bucket: string): Promise<BucketInfo>;
  deleteBucket(bucket: string): Promise<void>;
  /** Objects are yielded in ascending UTF-8 byte order. */
  listObjects(bucket: string, prefix: string, after?: string): AsyncIterable<ObjectInfo>;
  openObject(bucket: string, key: string): Promise<OpenObject>;
  putObject(
    bucket: string, key: string, body: AsyncIterable<Uint8Array>,
    metadata: ObjectMetadata, conditions: WriteConditions, checksum?: ChecksumAlgorithm,
  ): Promise<ObjectInfo>;
  deleteObject(bucket: string, key: string, conditions: WriteConditions): Promise<void>;
  createMultipartUpload(
    bucket: string, key: string, metadata: ObjectMetadata,
    checksum?: { readonly algorithm: ChecksumAlgorithm; readonly type?: 'FULL_OBJECT' | 'COMPOSITE' },
  ): Promise<MultipartUploadInfo>;
  putPart(
    bucket: string, key: string, uploadId: string, partNumber: number, body: AsyncIterable<Uint8Array>,
    checksum?: ChecksumAlgorithm,
  ): Promise<PartInfo>;
  completeMultipartUpload(
    bucket: string, key: string, uploadId: string, parts: readonly CompletedPart[], conditions: WriteConditions,
    checksum?: { readonly algorithm: ChecksumAlgorithm; readonly value: string },
    checksumType?: 'FULL_OBJECT' | 'COMPOSITE',
  ): Promise<ObjectInfo>;
  abortMultipartUpload(bucket: string, key: string, uploadId: string): Promise<void>;
  listParts(bucket: string, key: string, uploadId: string): Promise<{
    readonly upload: MultipartUploadInfo;
    readonly parts: readonly PartInfo[];
  }>;
  /** Uploads are yielded in ascending key and upload ID order. */
  listMultipartUploads(bucket: string): AsyncIterable<MultipartUploadInfo>;
}
