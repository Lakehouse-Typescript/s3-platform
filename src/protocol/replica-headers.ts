/** Headers with which one s3-platform server brings versions to another one. Other servers never see them. */
export const replicaHeaders = {
  /** The version ID that a new version or delete marker has on the server that it comes from. */
  version: 'x-s3-platform-replica-version',
  /** When it was written there, in milliseconds since the epoch. */
  modified: 'x-s3-platform-replica-modified',
  /** When the tags or the lock of a version were changed there. */
  changed: 'x-s3-platform-replica-changed',
  /** Response header of GetBucketVersioning that shows that a server knows the others. */
  accepted: 'x-s3-platform-replicas',
} as const;
