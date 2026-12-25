# Changes

## 0.2.0

Storage

- Every block of 64 KiB of a file has its CRC-32 in the database. Every read compares the blocks that it touches, for whole objects and for ranges, before it sends any byte of them. Open readers retain the original verified ranges across overwrites and deletions. Multipart reads, attributes and replication use part boundaries from the same generation as the object. Reads look up the CRCs in windows, so that an object of terabytes does not need all of them in memory.
- A slow scrub compares all files with their CRCs, once a week by default, encrypted files as well (`--scrub-interval`, `--scrub-rate`). Each pass ends with the file that was the last one when it began, also after a restart, so that new uploads cannot keep it from its end.
- Uploads are hashed in threads of their own, MD5 for several uploads at once.

Clusters

- Three, five or seven machines run as one replicated cluster, with Raft. Nodes talk over TLS with a shared secret.
- Every node answers reads from its own data once it has caught up. Writes go to the node that leads.
- A node that finds damaged data reads it from another node and replaces its own file with a copy that matches. Two repairs run at once, and the scrub waits while many files wait for theirs. A node checks each file that it fetches from another node, and one that does not match stays missing until a good copy is found.
- Tests cut connections, freeze and kill processes, wipe disks, lose packets and pull cables, on network stacks of their own.

API

- Replication of buckets to other servers, and the IAM API with users, groups, roles, policies and permissions boundaries.
- Temporary credentials (STS), also for tokens of identity providers, with session policies and managed policies as session policies, and source identities.
- S3 Select for CSV, JSON and Parquet, also for Parquet with times in 12 bytes, as Spark writes them, and with LZ4, also with the empty block at the end that Hadoop writes after a large page, which PyArrow cannot read.
- Inventories, request metrics, access logs and access by the tags of buckets.
- The SHA-512, MD5 and XXHash checksums.
- Calls that the server does not know, and settings that it would ignore, are refused.

Security

- Fixes from independent reviews of access control, the cluster and the other files.
- `npm run test:fuzz` sends broken requests and random policies, and checks that a statement that denies or a permissions boundary never lets anybody in.

## 0.1.0

The first release: one server with the S3 API on a SQLite database and files.
