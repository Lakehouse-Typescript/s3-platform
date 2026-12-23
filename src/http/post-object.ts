import { createHmac, timingSafeEqual } from 'node:crypto';
import { newObjectAccess } from './acls.js';
import { admitToBucket } from './bucket-access.js';
import { assertSignatureV2, type RequestContext } from './context.js';
import { createWriteKey, encryptionHeaders, requestedEncryption } from './encryption.js';
import { parseTagging } from './object-config.js';
import {
  authorizeWrite, checksumHeaders, effectiveLock, optional, requestedChecksum, requestedLock, requestedMetadata, requestedStorageClass,
  validatorHeaders, writtenVersion,
} from './object-options.js';
import { validateKey } from './validation.js';
import type { Principal } from '../iam/principal.js';
import type { AccessCredential } from '../iam/static.js';
import { RequestBody, type ObjectBody } from '../protocol/body.js';
import type { ChecksumAlgorithm } from '../protocol/checksums.js';
import { writeConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { readFormUpload } from '../protocol/form-data.js';
import { awsEncode, RequestHeaders } from '../protocol/request.js';
import { equalSignatureV2, signV2 } from '../protocol/sigv2.js';
import { parseCredentialScope, resolveAccessKey, signingKey, unsignedPayload } from '../protocol/sigv4.js';
import { xmlDocument, xmlElement } from '../protocol/xml.js';
import { parseDocument } from '../protocol/xml-documents.js';

interface PostPolicy {
  readonly minimum: number;
  readonly maximum: number;
}

type Fields = ReadonlyMap<string, string>;

function invalidPolicy(reason: string): never { throw new S3Error('InvalidPolicyDocument', `Invalid Policy: ${reason}`); }
function refused(reason: string): never { throw new S3Error('AccessDenied', `Invalid according to Policy: ${reason}`); }

/** Fields that need no condition in the policy. Checksums can only make an upload stricter. */
function exempt(name: string): boolean {
  return ['policy', 'file', 'signature', 'awsaccesskeyid', 'x-amz-signature'].includes(name) || name.startsWith('x-ignore-') || name.startsWith('x-amz-checksum-');
}

/** Checks the form against the policy its author signed: every field has to be covered, and every condition met. */
function checkPolicy(source: string, fields: Fields, bucket: string): PostPolicy {
  let document: { readonly expiration?: unknown; readonly conditions?: unknown };
  try { document = JSON.parse(Buffer.from(source, 'base64').toString('utf8')) as typeof document; } catch { return invalidPolicy('Invalid JSON.'); }
  if (typeof document !== 'object' || document === null) return invalidPolicy('Invalid JSON.');
  const { expiration, conditions } = document;
  if (typeof expiration !== 'string') return invalidPolicy('Policy missing expiration.');
  const expires = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u.test(expiration) ? Date.parse(expiration) : NaN;
  if (!Number.isFinite(expires)) return invalidPolicy(`Invalid 'expiration' value: '${expiration}'`);
  if (!Array.isArray(conditions)) return invalidPolicy('Policy missing conditions.');
  if (expires <= Date.now()) return refused('Policy expired.');
  let [minimum, maximum] = [0, Number.MAX_SAFE_INTEGER];
  const covered = new Set<string>();
  const valueOf = (name: string) => name === 'bucket' ? bucket : fields.get(name) ?? '';
  const check = (operator: 'eq' | 'starts-with', field: string, expected: unknown, condition: unknown) => {
    if (typeof expected !== 'string' && typeof expected !== 'number') return invalidPolicy('Invalid Simple-Condition: value must be a string.');
    const name = field.toLowerCase();
    const [value, wanted] = [valueOf(name), String(expected)];
    covered.add(name);
    const prefixes = operator === 'starts-with' && name === 'content-type' ? value.split(',').map((item) => item.trim()) : [value];
    if (operator === 'eq' ? value !== wanted : !prefixes.every((item) => item.startsWith(wanted))) {
      return refused(`Policy Condition failed: ${JSON.stringify(condition)}`);
    }
  };
  for (const condition of conditions as unknown[]) {
    if (Array.isArray(condition)) {
      const [operator, first, second] = condition as unknown[];
      const name = typeof operator === 'string' ? operator.toLowerCase() : '';
      if (condition.length !== 3) return invalidPolicy('Invalid Condition: expected three elements.');
      if (name === 'content-length-range') {
        const limits = [first, second].map((value) => typeof value === 'number' ? value : typeof value === 'string' && /^\d+$/u.test(value) ? Number(value) : NaN);
        if (!limits.every((value) => Number.isSafeInteger(value) && value >= 0)) return invalidPolicy('Invalid content-length-range.');
        minimum = Math.max(minimum, limits[0]!);
        maximum = Math.min(maximum, limits[1]!);
      } else if ((name === 'eq' || name === 'starts-with') && typeof first === 'string' && first.startsWith('$')) check(name, first.slice(1), second, condition);
      else return invalidPolicy('Invalid Condition.');
    } else if (typeof condition === 'object' && condition !== null) {
      const entries = Object.entries(condition);
      if (entries.length !== 1) return invalidPolicy('Invalid Simple-Condition: Simple-Conditions must have exactly one property specified.');
      check('eq', entries[0]![0], entries[0]![1], condition);
    } else return invalidPolicy('Invalid Condition.');
  }
  const extra = ['bucket', ...fields.keys()].filter((name) => !covered.has(name) && !exempt(name));
  if (extra.length) return refused(`Extra input fields: ${extra.join(', ')}`);
  return { minimum, maximum };
}

function requiredField(fields: Fields, name: string): string {
  const value = fields.get(name.toLowerCase());
  if (!value) {
    throw new S3Error('InvalidArgument', `Bucket POST must contain a field named '${name}'.  If it is specified, please check the order of the fields.`, {
      details: { ArgumentName: name, ArgumentValue: '' },
    });
  }
  return value;
}

function mismatch(): never {
  throw new S3Error('SignatureDoesNotMatch', 'The request signature we calculated does not match the signature you provided. Check your key and signing method.');
}

/** Verifies who signed the policy. The signature covers the policy only, and the policy covers the fields. */
async function authenticate(context: RequestContext, fields: Fields, principalOf: (credential: AccessCredential) => Principal): Promise<void> {
  const { settings } = context;
  const policy = fields.get('policy');
  const [algorithm, accessKeyV2] = [fields.get('x-amz-algorithm'), fields.get('awsaccesskeyid')];
  if (policy === undefined) {
    if (algorithm !== undefined || accessKeyV2 !== undefined || fields.has('signature')) requiredField(fields, 'policy');
    return;
  }
  const token = fields.get('x-amz-security-token');
  let credential: AccessCredential;
  let accessKeyId: string;
  if (algorithm !== undefined || fields.has('x-amz-credential') || fields.has('x-amz-signature')) {
    if (algorithm !== 'AWS4-HMAC-SHA256') throw new S3Error('InvalidArgument', "x-amz-algorithm only supports 'AWS4-HMAC-SHA256'");
    const scope = parseCredentialScope(requiredField(fields, 'X-Amz-Credential'), settings.region, ['s3'], (message) => { throw new S3Error('InvalidArgument', message); });
    const [date, signature] = [requiredField(fields, 'X-Amz-Date'), requiredField(fields, 'X-Amz-Signature')];
    if (!/^\d{8}T\d{6}Z$/u.test(date) || !date.startsWith(scope.date)) throw new S3Error('InvalidArgument', 'X-Amz-Date must match the date of the credential scope');
    ({ accessKeyId } = scope);
    credential = await resolveAccessKey(accessKeyId, token, settings.resolveCredential);
    const expected = createHmac('sha256', signingKey(credential.secretAccessKey, scope.date, scope.region, scope.service)).update(policy).digest();
    const supplied = Buffer.from(/^[a-f0-9]{64}$/iu.test(signature) ? signature : '', 'hex');
    if (supplied.length !== expected.length || !timingSafeEqual(expected, supplied)) mismatch();
  } else {
    assertSignatureV2(settings, 'links');
    accessKeyId = requiredField(fields, 'AWSAccessKeyId');
    const signature = requiredField(fields, 'signature');
    credential = await resolveAccessKey(accessKeyId, token, settings.resolveCredential);
    if (!equalSignatureV2(signV2(credential.secretAccessKey, policy), signature)) mismatch();
  }
  context.principal = principalOf(credential);
  context.signature = {
    accessKeyId, credential, type: 'POST', version: algorithm === undefined ? 'AWS' : 'AWS4-HMAC-SHA256', payloadHash: unsignedPayload,
    signedAt: Date.now(), service: 's3', seedSignature: '', verifyChunk: () => false, verifyTrailer: () => false,
  };
}

/** Fields that work like the header of the same name. */
const headerFields = new Set(['cache-control', 'content-type', 'content-disposition', 'content-encoding', 'content-language', 'content-md5', 'expires', 'if-match', 'if-none-match']);

function formHeaders(fields: Fields, fileType: string | undefined): RequestHeaders {
  const headers = new RequestHeaders();
  for (const [name, value] of fields) {
    if (!headerFields.has(name) && !name.startsWith('x-amz-') && name !== 'acl') continue;
    if (/[\r\n\0]/u.test(value)) throw new S3Error('InvalidArgument', `Invalid value for ${name}`);
    // Header values hold bytes, so text has the same form here as in a real header.
    headers.append(name === 'acl' ? 'x-amz-acl' : name, Buffer.from(value, 'utf8').toString('latin1'));
  }
  if (!headers.has('content-type') && fileType !== undefined) headers.append('content-type', fileType);
  return headers;
}

function limited(body: RequestBody, { minimum }: PostPolicy): ObjectBody {
  return {
    async *[Symbol.asyncIterator]() {
      let size = 0;
      for await (const chunk of body) {
        size += chunk.byteLength;
        yield chunk;
      }
      if (size < minimum) {
        throw new S3Error('EntityTooSmall', 'Your proposed upload is smaller than the minimum allowed size', { details: { ProposedSize: size, MinSizeAllowed: minimum } });
      }
    },
    digests: () => body.digests(),
  };
}

function redirectTarget(value: string | undefined): URL | undefined {
  if (!value) return;
  try {
    const url = new URL(value);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url : undefined;
  } catch { return; }
}

/** Uploads an object from an HTML form. */
export async function postObject(context: RequestContext, principalOf: (credential: AccessCredential) => Principal): Promise<void> {
  const bucket = await context.bucket();
  const upload = await readFormUpload(context.rawBody(), context.header('content-type') ?? '');
  const fileName = upload.fileName.replace(/^.*[\\/]/u, '');
  const fields = new Map<string, string>();
  for (const [name, value] of upload.fields) {
    const lower = name.toLowerCase();
    if (fields.has(lower)) throw new S3Error('InvalidArgument', `The form contains the field ${name} more than once.`);
    fields.set(lower, ['policy', 'signature', 'x-amz-signature'].includes(lower) ? value : value.replaceAll('${filename}', () => fileName));
  }
  await authenticate(context, fields, principalOf);
  const key = requiredField(fields, 'key');
  const policySource = fields.get('policy');
  const limits = policySource === undefined ? { minimum: 0, maximum: Number.MAX_SAFE_INTEGER } : checkPolicy(policySource, fields, bucket.name);
  context.key = key;
  validateKey(key);
  context.headers = formHeaders(fields, upload.fileType);
  // Programs that send forms may put these beside the form, and browsers cannot.
  for (const name of ['x-amz-request-payer', 'x-amz-expected-bucket-owner']) {
    const value = fields.has(name) ? undefined : context.sentHeaders.get(name);
    if (value !== undefined) context.headers.append(name, value);
  }
  await admitToBucket(context);
  const access = newObjectAccess(context, bucket);
  const tagging = fields.get('tagging');
  const tags = tagging === undefined ? undefined : parseTagging(parseDocument(Buffer.from(tagging), 'Tagging'), 10);
  const [requested, storageClass, conditions] = [requestedLock(context, bucket), requestedStorageClass(context), writeConditions(context.headers)];
  const metadata = requestedMetadata(context);
  await authorizeWrite(context, bucket, key, { tags, lock: requested, access, replaces: conditions.ifMatch !== undefined });
  const algorithm: ChecksumAlgorithm = requestedChecksum(context) ?? 'crc64nvme';
  const writeKey = await createWriteKey(context, requestedEncryption(context, bucket), bucket.name, key);
  const body = new RequestBody(upload.file, {
    payloadHash: unsignedPayload, seedSignature: '', verifyChunk: () => false, verifyTrailer: () => false,
  }, context.headers, { path: '/', query: [] }, {
    algorithms: [algorithm], etag: true, maximumBytes: Math.min(limits.maximum, context.settings.maximumObjectBytes ?? 5 * 1024 ** 3),
  });
  const stored = await context.store.putObject({
    bucket: bucket.name, key, metadata, owner: access.owner, ...optional('acl', access.acl), ...optional('storageClass', storageClass),
    ...optional('tags', tags), ...effectiveLock(bucket, requested), conditions, ...writeKey, checksum: algorithm,
    ...context.origin(bucket, 'ObjectCreated:Post'),
  }, limited(body, limits));
  context.logged.versionId = stored.versionId;
  context.logged.objectSize = stored.size;
  if (stored.tags) context.logged.tags = stored.tags;
  const { etag } = validatorHeaders(stored);
  const location = `${context.secure ? 'https' : 'http'}://${context.sentHeaders.get('host')}/${context.virtualHost ? '' : bucket.name + '/'}${key.split('/').map(awsEncode).join('/')}`;
  const headers = { etag, location, ...writtenVersion(bucket, stored.versionId), ...checksumHeaders(stored), ...encryptionHeaders(context, stored.encryption) };
  const redirect = redirectTarget(fields.get('success_action_redirect') ?? fields.get('redirect'));
  const status = fields.get('success_action_status');
  if (redirect) {
    const query = `bucket=${awsEncode(bucket.name)}&key=${awsEncode(key)}&etag=${awsEncode(etag!)}`;
    context.respond(303, { ...headers, location: redirect.origin + redirect.pathname + (redirect.search ? redirect.search + '&' : '?') + query });
  } else if (status === '201') {
    const body = xmlElement('Location', location) + xmlElement('Bucket', bucket.name) + xmlElement('Key', key) + xmlElement('ETag', etag!);
    context.respond(201, { ...headers, 'content-type': 'application/xml' }, xmlDocument('PostResponse', body));
  } else context.respond(status === '200' ? 200 : 204, headers);
  context.emit({ name: 'ObjectCreated:Post', versionId: stored.versionId, size: stored.size, etag: stored.etag });
}
