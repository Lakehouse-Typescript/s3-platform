import { writeConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { childElements, childText, parseXml } from '../protocol/xml-input.js';
import { xmlElement } from '../protocol/xml.js';
import { requirePermission, smallBody, xmlResponse, type RequestContext } from './context.js';
import { validateKey } from './validation.js';

export async function deleteObjects(context: RequestContext, bucket: string): Promise<void> {
  const root = parseXml(await smallBody(context, 4 * 1024 ** 2), 'Delete');
  const objects = childElements(root, 'Object');
  if (!objects.length || objects.length > 1000) throw new S3Error('InvalidRequest', 'A list of up to 1000 objects is required');
  const quiet = childText(root, 'Quiet');
  if (quiet !== undefined && quiet !== 'true' && quiet !== 'false') throw new S3Error('MalformedXML', 'Invalid Quiet value');
  let contents = '';
  for (const object of objects) {
    const key = childText(object, 'Key', true)!;
    try {
      validateKey(key);
      await requirePermission(context, 's3:DeleteObject', bucket, key);
      if (childText(object, 'VersionId') !== undefined) throw new S3Error('NotImplemented', 'Object versions are not supported');
      const etag = childText(object, 'ETag');
      const conditions = writeConditions(etag === undefined ? {} : { 'if-match': etag }, true);
      if (etag !== undefined && etag !== '*') await requirePermission(context, 's3:GetObject', bucket, key);
      await context.store.deleteObject(bucket, key, conditions);
      if (quiet !== 'true') contents += '<Deleted>' + xmlElement('Key', key) + '</Deleted>';
    } catch (error) {
      if (!(error instanceof S3Error)) throw error;
      if (error.code === 'NoSuchBucket') throw error;
      contents += '<Error>' + xmlElement('Key', key) + xmlElement('Code', error.code) +
        xmlElement('Message', error.message) + '</Error>';
    }
  }
  xmlResponse(context, 'DeleteResult', contents);
}
