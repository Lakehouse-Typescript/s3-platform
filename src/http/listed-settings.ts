import type { RequestContext } from './context.js';
import type { BucketAction } from '../iam/actions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import type { DocumentName } from '../protocol/xml-documents.js';
import { childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

type Handler = (context: RequestContext) => Promise<void>;

const maximumConfigurations = 1000;
const pageSize = 100;

/** A bucket setting that exists many times, each time under an ID that the client chooses. */
export interface ListedSetting<T> {
  /** First part of the names in the bucket's configuration. The ID is the second one, so that each entry changes on its own. */
  readonly name: string;
  readonly root: DocumentName;
  readonly listRoot: string;
  readonly read: BucketAction;
  readonly write: BucketAction;
  readonly parse: (root: XmlNode, context: RequestContext, bucket: BucketInfo) => T | Promise<T>;
  readonly render: (value: T) => string;
}

/** All entries of such a setting by their IDs, in the order of the IDs. */
export function listedSettings<T>(bucket: BucketInfo, name: string): (readonly [id: string, value: T])[] {
  const prefix = name + '/';
  return Object.entries(bucket.configuration).filter(([key]) => key.startsWith(prefix))
    .map(([key, value]) => [key.slice(prefix.length), value as T] as const).sort(([a], [b]) => a < b ? -1 : 1);
}

function requiredId(context: RequestContext): string {
  const id = context.query('id');
  if (id === undefined || !/^[\w.-]{1,64}$/u.test(id)) {
    throw new S3Error('InvalidArgument', 'The ID must have 1 to 64 letters, digits, periods, dashes and underscores', { details: { ArgumentName: 'id', ArgumentValue: id ?? '' } });
  }
  return id;
}

export function listedSetting<T>(definition: ListedSetting<T>): { list: Handler; get: Handler; put: Handler; remove: Handler } {
  const { name, root, listRoot, read, write, parse, render } = definition;
  const admit = async (context: RequestContext, action: BucketAction) => {
    const bucket = await context.bucket();
    await context.authorize({ action, bucket });
    return bucket;
  };
  const find = (bucket: BucketInfo, id: string): T => {
    const entry = `${name}/${id}`;
    if (!Object.hasOwn(bucket.configuration, entry)) throw new S3Error('NoSuchConfiguration', 'The specified configuration does not exist.');
    return bucket.configuration[entry] as T;
  };
  const contents = (id: string, value: T) => xmlElement('Id', id) + render(value);
  return {
    async list(context) {
      const bucket = await admit(context, read);
      const token = context.query('continuation-token');
      const after = token === undefined ? undefined : Buffer.from(token, 'base64url').toString();
      if (after !== undefined && (after === '' || Buffer.from(after).toString('base64url') !== token)) {
        throw new S3Error('InvalidArgument', 'The continuation token provided is incorrect', { details: { ArgumentName: 'continuation-token' } });
      }
      const remaining = listedSettings<T>(bucket, name).filter(([id]) => after === undefined || id > after);
      const page = remaining.slice(0, pageSize);
      const next = remaining.length > page.length ? Buffer.from(page.at(-1)![0]).toString('base64url') : undefined;
      context.respondXml(listRoot, xmlOptional('ContinuationToken', token) + page.map(([id, value]) => xmlWrap(root, contents(id, value))).join('') +
        xmlElement('IsTruncated', next !== undefined) + xmlOptional('NextContinuationToken', next));
    },
    async get(context) {
      const bucket = await admit(context, read);
      const id = requiredId(context);
      context.respondXml(root, contents(id, find(bucket, id)));
    },
    async put(context) {
      const bucket = await admit(context, write);
      const id = requiredId(context);
      const document = await context.xml(root);
      if (childText(document, 'Id', true) !== id) throw new S3Error('InvalidArgument', 'The ID in the document is not the one in the request');
      const value = await parse(document, context, bucket);
      const known = listedSettings(bucket, name);
      if (known.length >= maximumConfigurations && !known.some(([other]) => other === id)) {
        throw new S3Error('TooManyConfigurations', 'You are attempting to create a new configuration but have already reached the 1,000-configuration limit.');
      }
      await context.store.updateBucket(bucket.name, { configuration: { [`${name}/${id}`]: value } });
      context.respond(200);
    },
    async remove(context) {
      const bucket = await admit(context, write);
      const id = requiredId(context);
      find(bucket, id);
      await context.store.updateBucket(bucket.name, { configuration: { [`${name}/${id}`]: null } });
      context.respond(204);
    },
  };
}
