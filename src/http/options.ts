import type { IncomingMessage } from 'node:http';
import type { KeyProvider } from '../crypto/key-provider.js';
import type { S3Action } from '../iam/actions.js';
import type { Account, AccountDirectory, Principal } from '../iam/principal.js';
import type { IdentityDirectory } from '../iam/directory.js';
import type { SessionIssuer } from '../iam/sessions.js';
import type { AccessCredential } from '../iam/static.js';
import type { TokenVerifier } from '../iam/web-identity.js';
import type { SignatureOptions } from '../protocol/sigv4.js';
import type { EventTargets } from '../storage/notifications.js';
import type { ReplicationTargets } from '../storage/replication.js';
import type { ObjectStore } from '../storage/types.js';

/** What the authorize option gets to decide on. */
export interface S3AuthorizationRequest {
  /** Undefined for an anonymous request. */
  readonly accessKeyId?: string;
  readonly principal: Principal;
  readonly action: S3Action;
  readonly bucket?: string;
  readonly key?: string;
  readonly prefix?: string;
}

/** What is known about a request once its response has been sent. */
export interface RequestRecord {
  readonly requestId: string;
  /** The value of the x-amz-id-2 header. */
  readonly hostId: string;
  readonly operation: string;
  readonly method: string;
  /** The path and query as the client sent them, without signatures and keys. */
  readonly target: string;
  readonly status: number;
  /** False when the client went away before it had the whole response. */
  readonly completed: boolean;
  readonly errorCode?: string;
  readonly startedAt: number;
  readonly durationMs: number;
  /** Time until the first byte of the response. */
  readonly turnaroundMs: number;
  readonly bytesReceived: number;
  readonly bytesSent: number;
  readonly remoteAddress: string;
  readonly principal?: Principal;
  readonly accessKeyId?: string;
  readonly bucket?: string;
  readonly bucketOwner?: string;
  readonly key?: string;
  readonly versionId?: string;
  readonly objectSize?: number;
  readonly userAgent?: string;
  readonly referer?: string;
  readonly host?: string;
  readonly signatureVersion?: string;
  readonly authenticationType?: string;
  readonly tlsVersion?: string;
  readonly cipher?: string;
  /** Whether only an access control list permitted the request. */
  readonly aclRequired?: boolean;
  /** The IDs of the metrics configurations of the bucket that the request matches. */
  readonly metricsFilters?: readonly string[];
  /** Other objects that the request was about: each deletion of a batch, and the source of a copy. */
  readonly related?: readonly RelatedObject[];
}

/** Another object that a request touched. */
export interface RelatedObject {
  readonly role: 'deletion' | 'copy-source';
  readonly bucket: string;
  readonly bucketOwner: string;
  readonly key: string;
  readonly versionId?: string;
  readonly size?: number;
  readonly errorCode?: string;
  readonly status: number;
}

/** A change to an object, reported after it is durable. */
export interface ObjectEvent {
  /** The S3 event name, such as ObjectCreated:Put. */
  readonly name: string;
  readonly bucket: string;
  readonly key: string;
  readonly versionId?: string;
  readonly size?: number;
  readonly etag?: string;
  readonly at: number;
  readonly requestId?: string;
  readonly principal?: Principal;
  readonly remoteAddress?: string;
}

/** The connection that a request came over. */
export interface ClientConnection {
  readonly address: string;
  readonly secure: boolean;
  readonly tlsVersion?: string;
  readonly cipher?: string;
}

/** Settings of a server or request handler. The store, the region and resolveCredential are required. */
export interface S3ServerOptions extends SignatureOptions<AccessCredential> {
  readonly store: ObjectStore;
  /** Known accounts, used for display names, email grants and expected bucket owners. */
  readonly accounts?: AccountDirectory;
  /** The account of access keys that come without a principal. */
  readonly defaultAccount?: Account;
  /** Hands out temporary credentials. Comes from createStaticAuthenticator, together with a resolveCredential that knows them. */
  readonly sessions?: SessionIssuer;
  /** Lets the IAM API manage users, groups, roles and policies. Comes from createStaticAuthenticator, if that is given a store. */
  readonly identities?: IdentityDirectory;
  /** Lets accounts trust OpenID Connect providers, whose users then assume roles with their tokens. */
  readonly tokenVerifier?: TokenVerifier;
  /** An additional check that runs after policies allowed a request. Return false to refuse it. */
  readonly authorize?: (request: S3AuthorizationRequest) => boolean | Promise<boolean>;
  /** Host suffixes for virtual-hosted bucket requests, such as s3.example.com. */
  readonly virtualHostSuffix?: string | readonly string[];
  /** Host suffixes that serve static websites, such as s3-website.example.com. */
  readonly websiteHostSuffix?: string | readonly string[];
  /** Enables server-side encryption with managed keys. */
  readonly keyProvider?: KeyProvider;
  /** Accept customer encryption keys over plain HTTP, for a server behind a proxy that terminates TLS. */
  readonly allowInsecureCustomerKeys?: boolean;
  /**
   * Where to accept the older AWS Signature Version 2. boto3 and the AWS CLI still sign presigned URLs and
   * upload forms with it, so "links" is the default. "all" also accepts it in the Authorization header.
   */
  readonly signatureV2?: 'none' | 'links' | 'all';
  /**
   * What a new bucket starts with. "secure" follows AWS since 2023: access control
   * lists are off and public access is blocked. "legacy" leaves both open.
   */
  readonly bucketDefaults?: 'secure' | 'legacy';
  /** Take the client address and protocol from the X-Forwarded headers of a trusted proxy. */
  readonly trustProxy?: boolean;
  /** Knows the connections of requests that another server has passed on. For all others it returns undefined. */
  readonly clientOf?: (request: IncomingMessage) => ClientConnection | undefined;
  /** Largest object accepted in one request, and largest part. 5 GiB by default, as at AWS. */
  readonly maximumObjectBytes?: number;
  /** Destinations that bucket notifications may name, by ARN. */
  readonly eventTargets?: EventTargets;
  /** Destinations that replication rules may name. Usually a Replicator. */
  readonly replicationTargets?: ReplicationTargets;
  readonly onError?: (error: unknown, requestId: string) => void;
  readonly onRequest?: (record: RequestRecord) => void;
  readonly onEvent?: (event: ObjectEvent) => void;
}
