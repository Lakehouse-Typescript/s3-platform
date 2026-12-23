# s3-platform

A self-hosted S3-compatible object storage server written in TypeScript. It provides a durable, single-host storage layer for Iceberg, Delta Lake, Lance and other S3 clients.

## Quick start

Use Node.js 24.16 or newer with a patched SQLite build. The server checks the SQLite version when opening a store.

```sh
npm ci
npm run build
export S3_ACCESS_KEY_ID=localadmin
export S3_SECRET_ACCESS_KEY="$(openssl rand -hex 32)"
node dist/bin.js serve --data-dir ./data
```

The endpoint listens on `http://127.0.0.1:9000`. Set `--host`, `--port` and `--region` to customize it. Run `node dist/bin.js serve --help` for all options.

Create a bucket with the AWS CLI.

```sh
export AWS_ACCESS_KEY_ID="$S3_ACCESS_KEY_ID"
export AWS_SECRET_ACCESS_KEY="$S3_SECRET_ACCESS_KEY"
export AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://127.0.0.1:9000 s3api create-bucket --bucket lakehouse
aws --endpoint-url http://127.0.0.1:9000 s3 cp ./data.parquet s3://lakehouse/data.parquet
```

An AWS SDK v3 client can use the same endpoint.

```ts
import { S3Client, GetObjectCommand } from '@aws-sdk/client-s3';

const client = new S3Client({
  endpoint: 'http://127.0.0.1:9000',
  region: 'us-east-1',
  forcePathStyle: true,
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY_ID!,
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY!,
  },
});

const response = await client.send(new GetObjectCommand({
  Bucket: 'lakehouse', Key: 'data.parquet', Range: 'bytes=0-3',
}));
console.log(await response.Body?.transformToByteArray());
client.destroy();
```

## Access keys and TLS

The environment variables above configure an administrator key. For scoped access, supply a private JSON file with `--credentials-file` or `S3_CREDENTIALS_FILE`.

```json
[
  {
    "accessKeyId": "ADMINKEY",
    "secretAccessKey": "replace-with-a-random-secret",
    "grants": [{ "bucket": "*", "actions": ["*"] }]
  },
  {
    "accessKeyId": "ANALYTICSKEY",
    "secretAccessKey": "replace-with-another-random-secret",
    "grants": [{
      "bucket": "lakehouse",
      "prefix": "analytics/",
      "actions": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
    }]
  }
]
```

```sh
chmod 600 ./keys.json
node dist/bin.js serve --data-dir ./data --credentials-file ./keys.json \
  --tls-cert ./server.crt --tls-key ./server.key
```

Secrets must contain at least 16 characters. A prefix grant limits object access and requires listings to use a matching prefix. Conditional replacement with `If-Match` requires both `s3:PutObject` and `s3:GetObject`. Use HTTPS for network deployments. A reverse proxy can terminate TLS when it preserves the signed host and request target.

The CLI also accepts `S3_DATA_DIR`, `S3_HOST`, `S3_PORT` and `S3_REGION`. For virtual-hosted bucket requests, set `--virtual-host-suffix s3.example.com` and configure DNS and TLS for the bucket hosts.

## S3 compatibility

| Area | Operations |
| --- | --- |
| Buckets | Create, head, delete, list and location |
| Objects | Put, get, head, copy, delete and batch delete |
| Listings | ListObjects v1 and v2, prefixes, delimiters and pagination |
| Reads | Byte ranges, metadata, conditional reads and response header overrides |
| Writes | `If-None-Match: *` and `If-Match` with atomic publication |
| Multipart | Initiate, upload or copy parts, list, complete and abort |
| Authentication | AWS Signature V4, presigned URLs and scoped access keys |
| Integrity | CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256, MD5 and AWS chunked uploads |

The current release targets lakehouse data access. Versioning, lifecycle rules, replication, the AWS IAM policy language and server-side encryption are extension areas. Configure encryption on the underlying volume for data at rest.

## Storage and recovery

The data directory contains a SQLite metadata database and immutable object files. Writes stream into staging files, sync their contents, and publish metadata in a SQLite transaction. Conditional writes are evaluated in that same transaction. Reads retain a stable file snapshot while replacements and deletions proceed.

Multiple server processes can share one data directory on the same host. Use a local POSIX filesystem with durable file and directory synchronization, a shared PID namespace and a common hostname. SQLite WAL coordinates processes on the host. Distributed storage and network filesystems are outside the current deployment scope.

Startup and periodic recovery reclaim staging files and read pins left by stopped processes. Multipart uploads remain available until completion or explicit abort. For an offline backup, stop every process using the directory and copy the entire directory together with your separately managed credentials. Restore the complete directory on a compatible local filesystem.

## Library API

```ts
import { createServer } from 'node:http';
import { createS3RequestHandler, createStaticAuthenticator, FileObjectStore } from 's3-typescript';

const store = await FileObjectStore.open({ directory: './data' });
const auth = createStaticAuthenticator([{
  accessKeyId: process.env.S3_ACCESS_KEY_ID!,
  secretAccessKey: process.env.S3_SECRET_ACCESS_KEY!,
  grants: [{ bucket: '*', actions: ['*'] }],
}]);
const handler = createS3RequestHandler({
  store,
  region: 'us-east-1',
  resolveCredential: auth.resolveCredential,
  authorize: auth.authorize,
});
const server = createServer(handler).listen(9000, '127.0.0.1');

async function close() {
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  await handler.waitForIdle();
  await store.close();
}
process.once('SIGTERM', () => { void close(); });
```

`createS3Server` also creates an HTTP server directly. The `ObjectStore` interface allows alternative storage implementations, with atomic conditional publication as part of its contract.

## Development

```sh
npm ci
npm run typecheck
npm test
npm run coverage
npm run test:lakehouse
```

The local coverage command measures production TypeScript across statements, branches, functions and lines, with a 100% threshold.

The lakehouse suite uses built sibling checkouts of `iceberg-typescript`, `iceberg-catalog`, `delta typescript` and `lance-typescript`. Set `S3_PLATFORM_LAKEHOUSE_ROOT` to their parent directory when they live elsewhere. It creates, appends and reads real table data through the S3 endpoint.

The main suite covers signed requests, presigned URLs, multipart uploads, checksums, scoped access, CLI restart, concurrent publication and crash recovery.

## License

Apache-2.0. See [LICENSE](LICENSE).
