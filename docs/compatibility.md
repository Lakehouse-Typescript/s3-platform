# S3 compatibility

What the server supports, how that was checked, and where it knowingly differs from AWS.

## Operations

| Area | Supported | Not supported |
| --- | --- | --- |
| Buckets | Create, head, delete, list with paging, location, tags | |
| Objects | Put, get, head, copy, delete, batch delete, attributes, tags, browser uploads (POST) | Torrent, annotations, rename, adding data to an object, a change of the encryption in place |
| Select | SQL over CSV and JSON, also with GZIP and BZIP2, and over Parquet, with scan ranges and progress. See [S3 Select](#s3-select) | The types TIME, INTERVAL, FLOAT16 and BSON of Parquet, and its codec LZO |
| Listings | ListObjects v1 and v2, versions, uploads, parts, prefixes, delimiters, URL encoding | |
| Conditions | `If-Match` and `If-None-Match` on writes, copies, completions and deletions, together with the change | |
| Multipart | Create, upload, copy parts, list, complete, abort, composite and full object checksums | |
| Integrity | CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256, SHA-512, MD5, XXHASH64, XXHASH3, XXHASH128, `Content-MD5`, trailers, signed and unsigned chunks | |
| Versioning | Versions, delete markers, suspension | MFA delete |
| Object Lock | Governance, compliance, legal hold, bucket defaults | Event holds |
| Encryption | SSE-S3, SSE-KMS with local keys, SSE-C, bucket defaults | Two layers for `aws:kms:dsse`. It is accepted, but data is encrypted once |
| Access | Signature V4 and V2, presigned URLs, bucket and IAM policies, ACLs, ownership controls, public access block, several accounts | |
| IAM API | Users, groups, roles, access keys, inline and managed policies with versions, tags, paths, paging. Permissions boundaries, with `iam:PermissionsBoundary` in conditions. Five policies of AWS: `AdministratorAccess`, `AmazonS3FullAccess`, `AmazonS3ReadOnlyAccess`, `IAMFullAccess`, `IAMReadOnlyAccess`. OpenID Connect providers | Passwords, MFA, instance profiles, SAML, when a key was last used. Calls that ask for them are refused |
| Temporary credentials | AssumeRole, AssumeRoleWithWebIdentity, GetSessionToken, GetFederationToken, GetCallerIdentity, trust policies, session policies and managed policies as session policies, external IDs, session tags, source identities | SAML, MFA. Requests that ask for them are refused |
| Lifecycle | Expiration, transitions between storage classes, noncurrent versions, abandoned uploads, restore | |
| Replication | Rules with prefixes, tags and priorities, delete markers, existing objects, changes to replicas, SSE-S3 and SSE-KMS, storage class and key of the replicas | Replication Time Control, change of the owner. It is accepted, but the owner of the destination bucket always owns the replicas |
| Bucket settings | CORS, static websites, logging, notifications to webhooks, request payment, inventories as CSV and Parquet, request metrics with filters, access control by bucket tags | Analytics, archive tiers of intelligent tiering, acceleration, metadata tables, inventories as ORC |

What the server cannot do gets an error, such as `NotImplemented`, and is never ignored. That also goes for calls it does not know, which would otherwise end up as the plain call for the object, and for unknown elements in a document. A misspelled filter in a lifecycle rule would otherwise delete the whole bucket.

Storage classes are labels here. A transition changes the class of an object and what a client may do with it, but all data stays in the same directory.

## Ceph s3-tests

The [Ceph S3 test suite](https://github.com/ceph/s3-tests) is the most thorough public test of S3 servers. Its file `test_s3.py` gives 1,278 passed, 134 failed and 89 skipped tests. The same tests pass on a cluster of three nodes, asked through a node that does not lead. Each failure was looked at one by one. In all of them, the test and the behaviour that AWS documents disagree, the test uses something only Ceph has, or the feature is listed as not supported above.

| Tests | Number | Why they fail |
| --- | --- | --- |
| Bucket logging | 39 | Ceph's own logging extension, or policies and error codes that AWS does not have |
| `copy_part_enc` with a customer key and 8 MiB | 36 | Demands the key on completion although no checksum algorithm was chosen |
| `lifecycle_transition_encrypted` to a warmer class | 12 | AWS refuses transitions to STANDARD, and from ONEZONE_IA to STANDARD_IA |
| `lifecycle_expiration_*` with several conditions | 6 | AWS refuses several conditions outside `And` |
| Usage, unordered listings, tenants, anonymous ListBuckets | 8 | Only in Ceph |
| `*_get_part` | 5 | AWS answers 416 InvalidPartNumber, the tests want 400 InvalidPart |
| `delete_object*_if_match` | 3 | AWS answers 404 for a missing object, the tests want 204 |
| `object_raw_*` with a wrong expiry | 3 | AWS answers 400 AuthorizationQueryParametersError, the tests want 403 |
| `put_excess_tags`, `sse_kms_no_key`, `encryption_sse_c_other_key`, `object_checksum_*` | 6 | Other error codes than those of AWS, or an error where AWS uses its default key |
| `bucket_policy_*` | 3 | A policy that AWS refuses, a request without the tags it should send, and a denial that the owner is not subject to |
| `bucket_recreate_*_acl`, `bucket_listv2_continuationtoken_empty` | 3 | Creating a bucket that you own succeeds in us-east-1, and AWS refuses an empty token |
| `delete_marker_*` | 2 | Expect `x-amz-delete-marker: false`, a header that AWS only sends when it is true |
| `object_set_get_unicode_metadata`, `object_read_unreadable`, `bucket_list_prefix_unreadable` | 3 | The client library decodes the answer differently, or the key is valid after all |
| `post_object_tags_anonymous_request` | 1 | Would let anonymous visitors set tags |
| `get_object_torrent` | 1 | Not supported |
| `list_buckets_paginated`, `atomic_*` | 3 | Pass alone on an empty server and over HTTPS. The suite runs them in parallel with others and over HTTP |

In the other files of the suite, `test_headers.py` gives 38 passed and 10 failed tests, where the client library repairs the header that the test had broken.

`test_s3select.py` gives 28 passed and 6 failed tests. Its comparisons accept any result that is not empty. With strict ones, it is 24 and 10. The failures come from the SQL of Ceph: aliases of columns in `WHERE`, `FROM stdin`, ranges such as `[y-z]` in `LIKE`, lists that unfold on their own, `null` for empty fields, quotation marks in the middle of a field, and the texts of its errors.

`test_iam.py` and `test_sts.py` give 56 passed and 70 failed tests as they are. Most of the failures come from the setup that they expect: the users, ARNs and tenants of Ceph, and an identity provider without TLS. Adapted to accounts of AWS and to Keycloak over HTTPS, they give this:

| Tests | Passed | Why the others fail |
| --- | --- | --- |
| Users of one account with their policies, and roles | 34 of 36 | Only Ceph behaves like that: status 200 for DeleteObjectTagging, where AWS answers 204, and a bucket for a user without permissions |
| Web identities | 19 of 27 | Tags with several values, two tags with one key, and the condition key `s3:ResourceTag`, which AWS does not have |

## Clients

These were run against the server over HTTP and over HTTPS, with transfers in both directions compared byte by byte.

| Client | Checked with |
| --- | --- |
| AWS CLI 1.46, boto3 1.45 | `sync`, `cp`, `mv`, streams, presigned URLs, multipart, attributes, paging, `sts assume-role` |
| AWS SDK for JavaScript v3 | The test suite of this repository |
| rclone, s5cmd, s3cmd 2.4 | Copy, sync, check, server side copy, purge |
| MinIO `mc`, minio-py | Mirror, versions, undo, retention, legal hold, lifecycle, tags, compose |
| Terraform with the AWS provider 6.75 | Creates 38 resources of S3 and IAM, finds nothing to change in a second plan, and removes them again. Sets, changes and removes permissions boundaries of users and roles without a difference in the next plan |
| Keycloak 26.4 with the AWS CLI | Signs in with ID and access tokens, tags from the token, and new signing keys while the server runs |
| Credentials per table of iceberg-typescript | Assumes a role with a policy for one table, then reads and writes with it |
| Delta Lake (delta-rs 1.7) | 40 concurrent commits with conditional writes, compaction |
| PyIceberg 0.12, PyArrow 27, DuckDB 2.0, obstore 0.12, s3fs | Tables and partitioned Parquet, conditional writes, ranges |
| Spark 4.3 with Hadoop S3A 3.4 | 2 million rows with the default committer and 700,000 with the magic committer, which leaves no `__magic` objects or open uploads, partitions, overwrite and append, a file of 170 MB in parts of 5 MB read back in ranges, renames and deletions of directories, CSV, listings v1 and v2, a versioned bucket where an old reader keeps its version |

- `s3cmd cp` and `s3cmd modify` set an ACL after each copy. Buckets with default settings refuse that, like at AWS. Use `--acl-private`.
- rclone with `provider = AWS` cannot upload over plain HTTP, because its SDK needs HTTPS for streams. `provider = Other` works with both.

## Broken requests and random policies

`test/fuzz.test.mjs` breaks requests at random:

- every setting of buckets and objects, with its XML or JSON changed in values, elements, characters and entities
- object and bucket requests with odd headers and query parameters
- random SQL for S3 Select, over CSV and JSON
- calls of IAM and STS with random parameters, policies and permissions boundaries, and requests with the keys and sessions that come out of them
- tokens of an identity provider with random claims, and tokens that are expired, not valid yet, from another issuer, for another audience, unsigned, signed with the public key as a secret or changed after signing

None of them may end in a 5xx, an error that the server reports, or no answer within ten seconds. None of the bad tokens may get a session. A second part changes random policies of a user and a bucket and compares the answers before and after. A statement that denies never lets in a request that was refused. One that allows never refuses a request that was let in. A user who is denied everything gets nothing. A permissions boundary never lets in a request that was refused, one that allows everything changes nothing, and one that denies everything leaves nothing. Nobody without a signature gets in unless a statement of the bucket allows everybody.

`npm test` sends about 2,000 of these requests, and `npm run test:fuzz` about 100,000. Four runs of that with other seeds sent more than 400,000 without a failure.

## S3 Select

`SelectObjectContent` knows the SQL that AWS documents: `WHERE`, `LIMIT`, the aggregate functions, `CASE`, `CAST`, `LIKE`, `IN`, `BETWEEN`, and the functions for dates, strings and conditions. Every example of that documentation is a test. The readers are checked with files that PyArrow and Python write, in all encodings of Parquet, with lists, maps and structures in each other. Each row of 70 Parquet files of Spark 4.3, DuckDB 2.0, Polars 2.2, fastparquet 2026.11 and PyArrow 27, in every codec that each writes, came out as these programs read it.

Queries run in threads of their own, one at a time in each, on up to four threads, as far as half of the cores and half of the memory go. A query can take about 1.3 GB, and fails with `OverMaxRecordSize` if it needs more. Accounts take turns. Up to 100 queries of an account wait, and 200 in all, and then clients get `503 Busy`. So does a query that has run for more than a minute while somebody of another account has waited for 30 seconds, if there is no other thread. A query ends when its client leaves.

It differs from AWS in this:

- `SELECT *` works for Parquet and JSON with nested data, and lists and objects can be written as CSV. They come out as JSON text.
- JSON of the type DOCUMENT may have values of up to 16 MB. All other records have the limit of 1 MB that AWS has.
- Parquet can also be compressed with Brotli, ZSTD and LZ4, in a block or as Hadoop writes it.
- Times in 12 bytes (INT96), which Spark and Impala write, come out with nanoseconds.
- In a CSV file without header names, text in double quotation marks that can be no column counts as a string, as in Ceph. AWS wants single quotation marks.
- The quotation mark escapes itself unless the request names another `QuoteEscapeCharacter`.
- Divisions without an exact result have 38 digits.

## Differences from AWS

- Bucket names are unique per server or cluster, and creating a bucket that you own already succeeds, as in us-east-1.
- `If-None-Match` on a write also accepts entity tags. AWS accepts only `*`.
- DeleteObjects works without `Content-MD5` or a checksum.
- Lifecycle rules move small objects to other classes too, unless the configuration asks for `all_storage_classes_128K`. AWS has not done that by default since September 2024.
- Metadata outside ASCII comes back as the UTF-8 bytes that were sent, not in the encoding of RFC 2047.
- Policies refer to users and roles by ARN. A user with the name of a deleted one gets what bucket policies and trust policies still allow it. AWS remembers who was meant.
- `NotPrincipal` makes an exception for exactly whom it names. The ARN of an account stands for its root there, and a session needs its own ARN, as the guide of AWS advises.
- KMS keys come from a file and have no policies. Whoever may write an object can choose any of them, unless a policy limits `s3:x-amz-server-side-encryption-aws-kms-key-id`, and whoever may read it needs no other permission.
- There are no organizations and no VPCs, so condition keys such as `aws:PrincipalOrgID` and `aws:SourceVpce` never have a value.
- An assumed role ends together with the access key that asked for it. At AWS it goes on until it expires.
- The operator lists the identity providers that accounts may use. Thumbprints are stored but not used, because the server checks the certificate of the provider. Trust policies can test every claim of a token, not only the ones that AWS picks for each provider.
- STS and IAM take a signature that leaves out the body over HTTPS only. boto3 sends those with `signature_version='s3v4'`, which is meant for S3.
- Inventories come within minutes after a setting is new or changed, then every day or every Sunday (UTC). There are no fields for event holds. The policy of the destination has to let in `s3.amazonaws.com`, as at AWS.
- Metrics configurations count into the Prometheus metrics in place of CloudWatch. A deletion does not look at the tags of the object, so it does not count for a filter with tags.
- TagResource, UntagResource and ListTagsForResource of S3 Control work for buckets. AWS clients put the account number in front of the host name for them, so `111111111111.s3.example.com` has to lead to the server too.
- Notifications go to webhooks in place of SQS, SNS and Lambda. The JSON is the same.
- A policy that takes very much work to evaluate, such as one with thousands of wildcards against a long header, refuses the request.
- A preflight request can ask for up to 100 different headers.
- Destinations of replication are other servers from a file of the operator. The role in the configuration is not used, and there are no replication events. The access key for them needs the permissions of ordinary writes besides `s3:ReplicateObject` and its kind. A rule in the older form, without a filter, needs no priority and includes delete markers.
- The root of an account may assume roles. AWS allows that only to users and other roles.
- GetSessionToken allows sessions of up to 36 hours to the root of an account too, not just one hour.
