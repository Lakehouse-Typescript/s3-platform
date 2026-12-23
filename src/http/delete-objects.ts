import { writerId } from './acls.js';
import type { RequestContext } from './context.js';
import { emitDeletion, governanceBypass } from './objects.js';
import { optional } from './object-options.js';
import type { RelatedObject } from './options.js';
import { validateKey } from './validation.js';
import { parseDeleteConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childBoolean, childElements, childText } from '../protocol/xml-input.js';
import type { DeleteObjectInput } from '../storage/types.js';

interface Item { readonly key: string; readonly versionId?: string; readonly input?: DeleteObjectInput; readonly error?: S3Error }

export async function deleteObjects(context: RequestContext): Promise<void> {
  const bucket = await context.bucket();
  const root = await context.xml('Delete');
  const quiet = childBoolean(root, 'Quiet') ?? false;
  const nodes = childElements(root, 'Object');
  if (!nodes.length || nodes.length > 1000) {
    throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
  }
  context.matchingBudget.extend(nodes.length * 10_000);
  const origin = context.origin(bucket, 'ObjectRemoved');
  const items = await Promise.all(nodes.map(async (node): Promise<Item> => {
    const key = childText(node, 'Key', true);
    const versionId = childText(node, 'VersionId') || undefined;
    const named = { key, ...(versionId === undefined ? {} : { versionId }) };
    try {
      if (!key) throw new S3Error('UserKeyMustBeSpecified', 'The user key must be specified.');
      validateKey(key);
      await context.authorize({ action: versionId === undefined ? 's3:DeleteObject' : 's3:DeleteObjectVersion', bucket, key, versionId });
      const conditions = parseDeleteConditions(childText(node, 'ETag'), childText(node, 'LastModifiedTime'), childText(node, 'Size'));
      if (conditions.ifMatch !== undefined) await context.authorize({ action: 's3:GetObject', bucket, key });
      const bypassGovernance = await governanceBypass(context, bucket, key, versionId);
      return { ...named, input: { bucket: bucket.name, key, versionId, conditions, owner: writerId(context, bucket), bypassGovernance, ...origin } };
    } catch (error) {
      if (error instanceof S3Error && error.code !== 'NoSuchBucket') return { ...named, error };
      throw error;
    }
  }));
  const results = await context.store.deleteObjects(items.flatMap(({ input }) => input ? [input] : []));
  let next = 0;
  let output = '';
  const related: RelatedObject[] = context.logged.related = [];
  for (const { key, versionId, input, error } of items) {
    const result = input ? results[next++]! : error!;
    const item = { role: 'deletion', bucket: bucket.name, bucketOwner: bucket.owner, key, ...optional('versionId', versionId) } as const;
    if (result instanceof Error) {
      if (!(result instanceof S3Error)) context.settings.onError?.(result, context.requestId);
      const [code, message] = result instanceof S3Error ? [result.code, result.message] : ['InternalError', 'We encountered an internal error. Please try again.'];
      related.push({ ...item, status: result instanceof S3Error ? result.status : 500, errorCode: code });
      output += xmlWrap('Error', xmlElement('Key', key) + xmlOptional('VersionId', versionId) + xmlElement('Code', code) + xmlElement('Message', message));
      continue;
    }
    related.push({ ...item, status: 204 });
    if (result.changed) emitDeletion(context, key, versionId, result.versionId);
    if (quiet) continue;
    output += xmlWrap('Deleted', xmlElement('Key', key) + xmlOptional('VersionId', versionId) +
      (result.deleteMarker ? xmlElement('DeleteMarker', true) + xmlOptional('DeleteMarkerVersionId', result.versionId) : ''));
  }
  context.respondXml('DeleteResult', output);
}
