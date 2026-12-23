export { attachS3Handler, createS3RequestHandler, createS3Server, type S3RequestHandler } from './http/server.js';
export type { ObjectEvent, RelatedObject, RequestRecord, S3AuthorizationRequest, S3ServerOptions } from './http/options.js';
export type { S3Action } from './iam/actions.js';
export {
  createAccount, createStaticAuthenticator, type AccessCredential, type AccessGrant, type AccountConfiguration, type AuthenticatorOptions, type RoleConfiguration,
  type StaticAccessKey, type StaticAuthenticator, type StaticConfiguration,
} from './iam/static.js';
export { accountDirectory, anonymous, rootPrincipal, type Account, type AccountDirectory, type Principal } from './iam/principal.js';
export { parsePolicy, type Policy } from './iam/policy.js';
export { IdentityDirectory, type IdentityStore } from './iam/directory.js';
export { SessionIssuer, type IdentityProvider, type IdentitySource, type Role, type SessionRequest, type TemporaryCredentials } from './iam/sessions.js';
export { TokenVerifier, type TokenClaims, type WebToken } from './iam/web-identity.js';
export type { Acl, AclPermission, Grant, Grantee } from './iam/acl.js';
export { LocalKeyProvider, type GeneratedKey, type KeyProvider } from './crypto/key-provider.js';
export { InventoryWorker, type InventoryReport, type InventoryWorkerOptions } from './services/inventory.js';
export { LifecycleWorker, type LifecycleReport, type LifecycleWorkerOptions } from './services/lifecycle.js';
export { EventDispatcher, type EventDispatcherOptions, type EventTarget } from './services/events.js';
export { Replicator, type ReplicationProgress, type ReplicationTarget, type ReplicatorOptions } from './services/replication.js';
export type { DocumentStore, ReplicationStore } from './services/documents.js';
export { AccessLogWriter, accessLogLine, type AccessLogWriterOptions } from './services/access-logs.js';
export { Metrics, type MetricsSnapshot } from './services/metrics.js';
export { S3Error, type S3ErrorCode, type S3ErrorOptions } from './protocol/errors.js';
export { assertWriteConditions } from './protocol/conditions.js';
export type { CredentialResolver, S3Credential, SignatureOptions } from './protocol/sigv4.js';
export type { ChecksumAlgorithm, Checksums, ChecksumType } from './protocol/checksums.js';
export { objectBody, type BodyDigests, type ObjectBody } from './protocol/body.js';
export { FileObjectStore, type FileObjectStoreOptions, type VerificationReport } from './storage/file-store.js';
export type { EventTargets } from './storage/notifications.js';
export type { ReplicationResult, ReplicationScan, ReplicationTargets } from './storage/replication.js';
export type { ExistingVersions } from './storage/writer-protocol.js';
export type * from './storage/types.js';
