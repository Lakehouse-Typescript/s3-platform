import type { ServerResponse } from 'node:http';
import type { RequestContext } from './context.js';
import { archiveClasses } from './object-options.js';
import type { ObjectAction } from '../iam/actions.js';
import { S3Error } from '../protocol/errors.js';
import type { BucketInfo, ByteRange, ObjectVersion, OpenObject } from '../storage/types.js';

export function requestedVersion(context: RequestContext): string | undefined {
  const versionId = context.query('versionId');
  if (versionId === '') {
    throw new S3Error('InvalidArgument', 'Version id cannot be the empty string', { details: { ArgumentName: 'versionId', ArgumentValue: '' } });
  }
  return versionId;
}

interface ReadTarget {
  readonly includeParts?: boolean;
  readonly bucket: BucketInfo;
  readonly key: string;
  readonly versionId?: string | undefined;
  /** The permission to use, and the one to use instead when the request names a version. */
  readonly actions: readonly [ObjectAction, ObjectAction];
}

const missingCodes = new Set(['NoSuchKey', 'NoSuchVersion']);

/** Hides from callers who may not list a bucket whether an object is missing or only forbidden. */
async function refuseMissing(context: RequestContext, { bucket, key }: ReadTarget, error: unknown): Promise<never> {
  if (!(error instanceof S3Error) || !missingCodes.has(error.code)) throw error;
  if (!await context.isAllowed({ action: 's3:ListBucket', bucket, conditions: { 's3:prefix': key } })) throw new S3Error('AccessDenied', 'Access Denied');
  throw error;
}

async function admit(context: RequestContext, target: ReadTarget, info: ObjectVersion): Promise<void> {
  const { bucket, key, versionId, actions } = target;
  if (info.deleteMarker) {
    const headers = { 'x-amz-delete-marker': 'true', 'x-amz-version-id': info.versionId };
    if (versionId !== undefined) {
      await context.authorize({ action: actions[1], bucket, key, versionId });
      throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.', {
        details: { Method: context.method, ResourceType: 'DeleteMarker' },
        headers: { ...headers, allow: 'DELETE', 'last-modified': new Date(info.lastModified).toUTCString() },
      });
    }
    return refuseMissing(context, target, new S3Error('NoSuchKey', 'The specified key does not exist.', { details: { Key: key }, headers }));
  }
  await context.authorize({ action: actions[versionId === undefined ? 0 : 1], bucket, key, versionId, object: info });
  context.logged.versionId = info.versionId;
  context.logged.objectSize = info.size;
  if (info.tags) context.logged.tags = info.tags;
}

/** Looks an object up and checks that the caller may see it. */
export async function findObject(context: RequestContext, target: ReadTarget): Promise<ObjectVersion> {
  let info: ObjectVersion;
  try { info = await context.store.getObject({ bucket: target.bucket.name, key: target.key, versionId: target.versionId, includeParts: target.includeParts ?? false }); }
  catch (error) { return refuseMissing(context, target, error); }
  await admit(context, target, info);
  return info;
}

export async function openForReading(context: RequestContext, target: ReadTarget): Promise<OpenObject> {
  let opened: OpenObject;
  try { opened = await context.store.openObject({ bucket: target.bucket.name, key: target.key, versionId: target.versionId, includeParts: target.includeParts ?? false }); }
  catch (error) { return refuseMissing(context, target, error); }
  try {
    await admit(context, target, opened.info);
    return opened;
  } catch (error) {
    await opened.close();
    throw error;
  }
}

/** Archived objects have to be restored before anybody can read their data. */
export function assertNotArchived(info: ObjectVersion): void {
  if (!archiveClasses.has(info.storageClass) || info.restore && info.restore.expires > Date.now()) return;
  throw new S3Error('InvalidObjectState', "The operation is not valid for the object's storage class", {
    details: { StorageClass: info.storageClass },
  });
}

/** Waits until everything written so far has been handed to the system. Tells whether that happened before the client went away. */
export function drained(response: ServerResponse): Promise<boolean> {
  return new Promise((resolve) => {
    const end = (flushed: boolean) => { response.off('drain', flush); response.off('close', close); resolve(flushed); };
    const flush = () => { end(true); };
    const close = () => { end(false); };
    response.on('drain', flush);
    response.on('close', close);
  });
}

/** Sends data at the pace of the client. The answer begins with the first piece, so that data that cannot be read gets an error. */
export async function sendData(response: ServerResponse, opened: OpenObject, range: ByteRange, begin: () => void, dataKey?: Uint8Array): Promise<void> {
  let missing = range.end - range.start;
  if (!missing) begin();
  for await (const chunk of opened.read(range, dataKey)) {
    if (response.destroyed) return;
    if (!response.headersSent) begin();
    missing -= chunk.byteLength;
    if (!response.write(chunk) && await drained(response)) opened.recycle?.(chunk);
  }
  // The client must not take the start of the next answer for the rest of this one.
  if (missing) throw new Error('Some data of an object is missing');
  response.end();
}
