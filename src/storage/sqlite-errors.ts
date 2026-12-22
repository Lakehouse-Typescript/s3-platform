import { S3Error } from '../protocol/errors.js';
import type { DbReply } from './sqlite-protocol.js';

export function serializeStorageError(error: unknown): NonNullable<DbReply['error']> {
  const value = error instanceof Error ? error : new Error('Storage operation failed');
  const code = value instanceof S3Error ? value.code : /database is (?:locked|busy)/iu.test(value.message) ? 'SlowDown' : undefined;
  return {
    name: value.name, message: value.message, ...(code === undefined ? {} : { code }),
    ...(value.stack === undefined ? {} : { stack: value.stack }),
  };
}
