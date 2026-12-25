import type { Acl } from '../iam/acl.js';
import type { ObjectBody } from '../protocol/body.js';
import type { ChecksumAlgorithm, Checksums, ChecksumType } from '../protocol/checksums.js';
import type { ByteRange, WriteConditions } from '../protocol/conditions.js';

export type { ByteRange, WriteConditions } from '../protocol/conditions.js';

/** Whether a bucket keeps old versions. A bucket that never had versioning has no status. */
export type VersioningStatus = 'Enabled' | 'Suspended';
/** Governance can be lifted with a permission, compliance by nobody. */
export type RetentionMode = 'GOVERNANCE' | 'COMPLIANCE';

/** Protects a version from deletion until a date. */
export interface Retention {
  readonly mode: RetentionMode;
  /** Milliseconds since the epoch. */
  readonly until: number;
}

/** Object Lock of a bucket, and the retention of new objects. */
export interface ObjectLockSettings {
  readonly defaultRetention?: { readonly mode: RetentionMode; readonly days?: number; readonly years?: number };
}

/** Bucket subresources, kept as validated JSON. The HTTP layer owns their meaning. */
export type BucketConfiguration = Readonly<Record<string, unknown>>;

/** A bucket and its settings. */
export interface BucketInfo {
  readonly name: string;
  readonly createdAt: number;
  /** Canonical ID of the owning account. */
  readonly owner: string;
  readonly versioning?: VersioningStatus;
  readonly objectLock?: ObjectLockSettings;
  readonly configuration: BucketConfiguration;
  /** Changes whenever the bucket changes. */
  readonly revision: number;
}

/** A new bucket. */
export interface CreateBucketInput {
  readonly name: string;
  readonly owner: string;
  readonly versioning?: VersioningStatus;
  readonly objectLock?: ObjectLockSettings;
  readonly configuration?: BucketConfiguration;
}

/** Changes to a bucket. What is missing stays as it is. */
export interface BucketChange {
  readonly versioning?: VersioningStatus;
  readonly objectLock?: ObjectLockSettings;
  /** Replaces the named entries. A null value removes one. */
  readonly configuration?: Readonly<Record<string, unknown>>;
  /** Makes the change only if the bucket still has this revision. Otherwise it fails with ConditionalRequestConflict. */
  readonly ifRevision?: number;
}

/** Counts all versions, but not unfinished uploads. */
export interface BucketUsage {
  readonly objects: number;
  readonly bytes: number;
}

/** Headers that come back with an object. */
export interface ObjectMetadata {
  readonly contentType?: string;
  readonly contentEncoding?: string;
  readonly contentDisposition?: string;
  readonly contentLanguage?: string;
  readonly cacheControl?: string;
  readonly expires?: string;
  readonly websiteRedirectLocation?: string;
  readonly userMetadata: Readonly<Record<string, string>>;
}

/** How to recover the data key of an encrypted object. The key itself is never stored. */
export interface SealedKey {
  readonly algorithm: 'AES256' | 'aws:kms' | 'aws:kms:dsse' | 'SSE-C';
  readonly wrappedKey: string;
  readonly keyId?: string;
  readonly context?: string;
  readonly bucketKey?: boolean;
}

/** A temporary copy of an archived object. */
export interface RestoreStatus {
  readonly expires: number;
  readonly requestedAt: number;
}

/** How far a version has come on its way to one replication destination. */
export interface ReplicationState {
  /** A failed version is tried again later. */
  readonly status: 'PENDING' | 'COMPLETED' | 'FAILED';
  /** The last job for the version, while one is waiting. */
  readonly job?: string;
  /** The version ID at the destination, once the data is there. */
  readonly versionId?: string;
}

/** The attributes of a version that can change, and whose changes are replicated. */
export type ReplicatedAttribute = 'tags' | 'retention' | 'legalHold';

/** Marks a version that comes from another server. It takes its place in the history of the key by its version ID. */
export interface ReplicaIdentity {
  readonly versionId: string;
  readonly lastModified: number;
}

/** What a version has besides its data. */
export interface ObjectAttributes {
  readonly metadata: ObjectMetadata;
  readonly owner: string;
  readonly storageClass?: string;
  readonly tags?: Readonly<Record<string, string>>;
  readonly acl?: Acl;
  readonly retention?: Retention;
  readonly legalHold?: boolean;
  readonly encryption?: SealedKey;
  readonly restore?: RestoreStatus;
}

/** A version of an object, or a delete marker. */
export interface ObjectVersion extends ObjectAttributes {
  readonly key: string;
  /** The version ID, or "null" for an object written without versioning. */
  readonly versionId: string;
  readonly isLatest: boolean;
  readonly deleteMarker: boolean;
  /** Milliseconds since the epoch. */
  readonly lastModified: number;
  readonly size: number;
  /** The entity tag without HTTP quotes. */
  readonly etag: string;
  readonly storageClass: string;
  readonly checksums?: Checksums;
  readonly checksumType?: ChecksumType;
  /** Set for objects that were created by a multipart upload. */
  readonly partCount?: number;
  /** Part boundaries from this exact generation, when requested with includeParts. */
  readonly parts?: readonly ObjectPart[];
  /** Whether replication brought the version here. */
  readonly replica?: boolean;
  /** Where replication takes the version, by the ARN of the destination. */
  readonly replication?: Readonly<Record<string, ReplicationState>>;
  /** When attributes were changed after the version was written. Two servers use it to agree on the last change. */
  readonly changed?: Readonly<Partial<Record<ReplicatedAttribute, number>>>;
}

/** Changes to a version. Null removes a value, and what is missing stays as it is. */
export interface ObjectChange {
  readonly tags?: Readonly<Record<string, string>> | null;
  readonly acl?: Acl | null;
  readonly retention?: Retention | null;
  readonly legalHold?: boolean;
  readonly storageClass?: string;
  readonly restore?: RestoreStatus | null;
}

/** How to change a version. */
export interface UpdateObjectOptions {
  readonly bypassGovernance?: boolean;
  readonly origin?: ChangeOrigin;
  /** For a change that comes from another server: when it was made there. It has no effect after a later change. */
  readonly replicatedAt?: number;
}

/** Names an object, or one of its versions. */
export interface ObjectAddress {
  readonly bucket: string;
  readonly key: string;
  readonly versionId?: string | undefined;
}

export interface ObjectRead extends ObjectAddress {
  /** Return parts together with multipart metadata in a single snapshot. */
  readonly includeParts?: boolean;
}

/** What can be chosen when an object is written. Only the owner is required. */
export interface NewObjectAttributes extends Omit<ObjectAttributes, 'metadata' | 'restore'> {
  readonly metadata?: Partial<ObjectMetadata>;
}

/** What caused a change. The store uses it to record events for the notifications of the bucket, together with the change. */
export interface ChangeOrigin {
  /** S3 event names, such as ObjectCreated:Put. For deletions only the part before the colon, since the outcome decides about the rest. */
  readonly events: readonly string[];
  /** The destinations that may receive them. */
  readonly targets: readonly string[];
  readonly requestId?: string;
  readonly principalId?: string;
  readonly remoteAddress?: string;
}

/** A new object. */
export interface PutObjectInput extends NewObjectAttributes {
  readonly bucket: string;
  readonly key: string;
  readonly conditions?: WriteConditions;
  /** Encrypts the stored data. Its sealed form goes into encryption. */
  readonly dataKey?: Uint8Array;
  readonly checksum?: ChecksumAlgorithm;
  readonly origin?: ChangeOrigin;
  readonly replica?: ReplicaIdentity;
}

/** A new object with the data of another one. */
export interface CopyDataInput extends PutObjectInput {
  readonly source: OpenObject;
}

/** An object or version to delete. */
export interface DeleteObjectInput extends ObjectAddress {
  readonly conditions?: WriteConditions;
  readonly bypassGovernance?: boolean;
  readonly origin?: ChangeOrigin;
  /** The account recorded as the owner of a new delete marker. */
  readonly owner: string;
  /** For a delete marker that comes from another server. */
  readonly replica?: ReplicaIdentity;
  /** False for a delete marker that replication leaves alone, such as those of lifecycle rules. */
  readonly replicate?: boolean;
}

/** What a deletion did. */
export interface DeleteObjectResult {
  /** The version that was removed, or the delete marker that was created. */
  readonly versionId?: string;
  readonly deleteMarker: boolean;
  /** False when there was nothing to delete. */
  readonly changed: boolean;
}

/** A part of an object that was uploaded in several. */
export interface ObjectPart {
  readonly partNumber: number;
  readonly size: number;
  readonly offset: number;
  /** The entity tag that the part got when it was uploaded. */
  readonly etag: string;
  readonly checksums?: Checksums;
}

/** A version that can be read, even if it is deleted in the meantime. Close it when you are done. */
export interface OpenObject {
  readonly info: ObjectVersion;
  /** Reads the same object snapshot described by info. */
  read(range?: ByteRange, dataKey?: Uint8Array): AsyncIterable<Uint8Array>;
  /** Takes back a piece that read() gave out, to use its memory again. Only call this when nothing refers to the piece any more. */
  recycle?(piece: Uint8Array): void;
  close(): Promise<void>;
}

/** A new multipart upload. */
export interface CreateUploadInput extends NewObjectAttributes {
  readonly bucket: string;
  readonly key: string;
  readonly initiator: string;
  readonly checksumAlgorithm?: ChecksumAlgorithm;
  readonly checksumType?: ChecksumType;
  readonly replica?: ReplicaIdentity;
}

/** An unfinished multipart upload. */
export interface MultipartUploadInfo extends ObjectAttributes {
  readonly key: string;
  readonly uploadId: string;
  readonly initiatedAt: number;
  readonly initiator: string;
  readonly checksumAlgorithm?: ChecksumAlgorithm;
  readonly checksumType?: ChecksumType;
  /** Whether the client chose the checksum algorithm itself. */
  readonly checksumRequested?: boolean;
  readonly replica?: ReplicaIdentity;
}

/** Names a multipart upload. */
export interface UploadAddress {
  readonly bucket: string;
  readonly key: string;
  readonly uploadId: string;
}

/** An uploaded part. */
export interface PartInfo {
  readonly partNumber: number;
  readonly etag: string;
  readonly size: number;
  readonly lastModified: number;
  readonly checksums?: Checksums;
}

/** A part as the client names it on completion. */
export interface CompletedPart {
  readonly partNumber: number;
  readonly etag: string;
  readonly checksums?: Checksums;
}

/** Turns the parts of an upload into an object. */
export interface CompleteUploadInput extends UploadAddress {
  readonly parts: readonly CompletedPart[];
  readonly conditions?: WriteConditions;
  /** Checksum of the whole object, as the client computed it. */
  readonly checksum?: { readonly algorithm: ChecksumAlgorithm; readonly value: string };
  readonly checksumType?: ChecksumType;
  readonly expectedSize?: number;
  readonly origin?: ChangeOrigin;
}

/** What all listings have in common. */
export interface ListInput {
  readonly bucket: string;
  readonly prefix?: string;
  readonly delimiter?: string;
  readonly limit: number;
}

/** Which objects to list. */
export interface ListObjectsInput extends ListInput {
  /** Only return keys and common prefixes after this one. */
  readonly after?: string;
}

/** Which versions to list. */
export interface ListVersionsInput extends ListInput {
  readonly keyMarker?: string;
  readonly versionIdMarker?: string;
}

/** Which unfinished uploads to list. */
export interface ListUploadsInput extends ListInput {
  readonly keyMarker?: string;
  readonly uploadIdMarker?: string;
}

/** Entries are in ascending UTF-8 byte order of key or prefix. */
export type ListEntry<T> = { readonly item: T; readonly prefix?: undefined } | { readonly item?: undefined; readonly prefix: string };

/** One page of a listing. */
export interface ListPage<T> {
  readonly entries: readonly ListEntry<T>[];
  readonly truncated: boolean;
}

/**
 * Storage operations behind the S3 endpoint. Writes consume the entire body
 * before publishing, and evaluate conditions atomically with publication.
 */
export interface ObjectStore {
  listBuckets(input: { readonly owner?: string; readonly prefix?: string; readonly after?: string; readonly limit?: number }): Promise<readonly BucketInfo[]>;
  createBucket(input: CreateBucketInput): Promise<BucketInfo>;
  /** Fails with NoSuchBucket when the bucket does not exist. */
  getBucket(bucket: string): Promise<BucketInfo>;
  updateBucket(bucket: string, change: BucketChange): Promise<void>;
  deleteBucket(bucket: string): Promise<void>;
  bucketUsage(bucket: string): Promise<BucketUsage>;

  listObjects(input: ListObjectsInput): Promise<ListPage<ObjectVersion>>;
  listVersions(input: ListVersionsInput): Promise<ListPage<ObjectVersion>>;

  /** Returns delete markers too. Fails with NoSuchKey or NoSuchVersion when there is no such version. */
  getObject(address: ObjectRead): Promise<ObjectVersion>;
  openObject(address: ObjectRead): Promise<OpenObject>;
  objectParts(address: ObjectAddress): Promise<readonly ObjectPart[]>;
  putObject(input: PutObjectInput, body: ObjectBody): Promise<ObjectVersion>;
  copyObject(input: CopyDataInput, sourceDataKey?: Uint8Array): Promise<ObjectVersion>;
  deleteObject(input: DeleteObjectInput): Promise<DeleteObjectResult>;
  /** Deletes a batch. Failures are returned in place, so one refused key does not stop the others. */
  deleteObjects(inputs: readonly DeleteObjectInput[]): Promise<readonly (DeleteObjectResult | Error)[]>;
  updateObject(address: ObjectAddress, change: ObjectChange, options?: UpdateObjectOptions): Promise<ObjectVersion>;

  createUpload(input: CreateUploadInput): Promise<MultipartUploadInfo>;
  getUpload(address: UploadAddress, options?: { readonly completed?: boolean }): Promise<MultipartUploadInfo>;
  putPart(address: UploadAddress, partNumber: number, body: ObjectBody, dataKey?: Uint8Array): Promise<PartInfo>;
  listParts(address: UploadAddress, after: number, limit: number): Promise<{ readonly parts: readonly PartInfo[]; readonly truncated: boolean }>;
  completeUpload(input: CompleteUploadInput): Promise<ObjectVersion>;
  abortUpload(address: UploadAddress): Promise<void>;
  listUploads(input: ListUploadsInput): Promise<ListPage<MultipartUploadInfo>>;
}
