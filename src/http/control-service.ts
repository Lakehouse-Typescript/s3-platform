import { admitToBucket } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { tagsXml } from './object-config.js';
import { validateTags } from './validation.js';
import type { BucketAction } from '../iam/actions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlDocument, xmlElement, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childText } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

/** The calls of the S3 Control API that change the tags of a bucket one by one. They come with an account number, which no other call does. */
const path = '/v20180820/tags/';
const namespace = 'http://awss3control.amazonaws.com/doc/2018-08-20/';
const maximumAttempts = 20;

type Tags = Readonly<Record<string, string>>;

export function isControlRequest({ target, sentHeaders }: RequestContext): boolean {
  return target.path.startsWith(path) && sentHeaders.has('x-amz-account-id');
}

/** Finds the bucket that a request names, before anything else is done with the request. */
export function selectResource(context: RequestContext): void {
  context.describeError = (error, requestId) => ({ status: error.status, body: xmlDocument('ErrorResponse', xmlWrap('Error',
    xmlElement('Code', error.code) + xmlElement('Message', error.message)) + xmlElement('RequestId', requestId), namespace) });
  context.bucketName = undefined;
  context.key = undefined;
  const name = /^arn:aws[a-z-]*:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$/u.exec(decodeURIComponent(context.target.path.slice(path.length)))?.[1];
  if (name === undefined) throw new S3Error('InvalidRequest', 'Only general purpose buckets have tags here. The resource must be the ARN of one.');
  context.bucketName = name;
}

async function admit(context: RequestContext, action: BucketAction, bucket: BucketInfo, tags?: Tags, keys?: readonly string[]): Promise<void> {
  if (context.accountOf(bucket.owner)?.id !== context.header('x-amz-account-id')) throw new S3Error('AccessDenied', 'Access Denied');
  await context.authorize({ action, bucket, conditions: {
    ...Object.fromEntries(Object.entries(tags ?? {}).map(([key, value]) => ['aws:requesttag/' + key, value])), ...(keys ? { 'aws:tagkeys': keys } : {}),
  } });
}

/** Changes tags on the basis of those that are there. If somebody else changes the bucket at the same time, it starts again. */
async function change(context: RequestContext, apply: (bucket: BucketInfo, tags: Tags) => Promise<Tags>): Promise<void> {
  const name = context.bucketName!;
  for (let attempt = 1; ; attempt += 1) {
    const bucket = await context.store.getBucket(name);
    const tags = await apply(bucket, bucket.configuration.tagging as Tags | undefined ?? {});
    try { await context.store.updateBucket(name, { configuration: { tagging: Object.keys(tags).length ? tags : null }, ifRevision: bucket.revision }); break; }
    catch (error) { if (!(error instanceof S3Error && error.code === 'ConditionalRequestConflict') || attempt === maximumAttempts) throw error; }
  }
  context.respond(204);
}

export async function handleControlRequest(context: RequestContext): Promise<void> {
  const { method, target } = context;
  const operation = { GET: 'ListTagsForResource', POST: 'TagResource', DELETE: 'UntagResource' }[method];
  if (operation === undefined) throw new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.', { headers: { allow: 'GET, POST, DELETE' } });
  context.operation = operation;
  await admitToBucket(context);
  if (method === 'GET') {
    const bucket = await context.bucket();
    await admit(context, 's3:ListTagsForResource', bucket);
    context.respond(200, { 'content-type': 'application/xml' }, xmlDocument('ListTagsForResourceResult',
      xmlWrap('Tags', tagsXml(bucket.configuration.tagging as Tags | undefined ?? {})), namespace));
  } else if (method === 'POST') {
    const root = await context.xml('TagResourceRequest');
    const list = childElement(root, 'Tags');
    if (!list) throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
    const added = validateTags(childElements(list, 'Tag').map((tag) => [childText(tag, 'Key', true), childText(tag, 'Value', true)] as const), 50);
    await change(context, async (bucket, tags) => {
      await admit(context, 's3:TagResource', bucket, added, Object.keys(added));
      return validateTags(Object.entries({ ...tags, ...added }), 50);
    });
  } else {
    const keys = target.query.filter(({ name }) => name === 'tagKeys').map(({ value }) => value);
    await change(context, async (bucket, tags) => {
      await admit(context, 's3:UntagResource', bucket, undefined, keys);
      return Object.fromEntries(Object.entries(tags).filter(([key]) => !keys.includes(key)));
    });
  }
}
