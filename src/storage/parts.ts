import type { ObjectPart, ObjectVersion } from './types.js';

/** A second lookup by key could return the parts of a replacement object. */
export function snapshotParts(info: ObjectVersion): readonly ObjectPart[] {
  if (info.partCount === undefined) return [];
  if (info.parts?.length !== info.partCount) throw new Error('The storage backend must return the requested multipart snapshot');
  return info.parts;
}
