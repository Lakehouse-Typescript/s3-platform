import type { RequestContext } from './context.js';
import { openKey } from './encryption.js';
import { assertNotArchived, drained, openForReading } from './reading.js';
import { S3Error } from '../protocol/errors.js';
import { continuationEvent, endEvent, errorMessage, progressEvent, recordsEvent, statsEvent } from '../select/event-stream.js';
import { runInThread } from '../select/query-threads.js';
import { readSelectRequest } from '../select/request.js';

const progressMs = 1000;
/** After this long without a message, clients get one that says that there is still more to come. */
const silenceMs = 5000;
/** There are only a few threads for queries, so a client that stops reading must not keep one for long. */
const stalledMs = 60_000;

/** Answers with those parts of an object that an SQL expression selects. */
export async function selectObjectContent(context: RequestContext): Promise<void> {
  const { response } = context;
  if (context.principal.type === 'anonymous') throw new S3Error('AccessDenied', 'Access Denied');
  if (context.query('select-type') !== '2') throw new S3Error('InvalidRequest', 'The parameter select-type has to be 2.');
  const bucket = await context.bucket();
  const key = context.key!;
  const opened = await openForReading(context, { bucket, key, actions: ['s3:GetObject', 's3:GetObjectVersion'] });
  try {
    const request = readSelectRequest(await context.xml('SelectObjectContentRequest'));
    const { info } = opened;
    const dataKey = await openKey(context, info.encryption, bucket.name, key);
    assertNotArchived(info);
    const progress = { scanned: 0, processed: 0, returned: 0 };
    const abandoned = new AbortController();
    const abandon = () => { abandoned.abort(); };
    response.once('close', abandon);
    if (response.destroyed) abandon();
    let lastSent = performance.now();
    let sent = 0;
    // A failure before the first message can still be told with a status code.
    const send = (bytes: Buffer): boolean => {
      if (!response.headersSent) context.begin(200, { 'content-type': 'application/octet-stream' });
      sent += bytes.length;
      context.logged.bytesSent = sent;
      lastSent = performance.now();
      return response.write(bytes);
    };
    const timer = setInterval(() => {
      if (response.destroyed || response.writableNeedDrain) return;
      if (request.progress) send(progressEvent(progress));
      else if (performance.now() - lastSent > silenceMs) send(continuationEvent());
    }, progressMs);
    try {
      await runInThread({
        account: context.principal.account?.canonicalId ?? context.principal.arn, request, progress, signal: abandoned.signal,
        source: { size: info.size, read: (start, end) => opened.read({ start, end }, dataKey) },
        output: async (bytes) => {
          if (response.destroyed || send(recordsEvent(bytes))) return;
          const stalled = setTimeout(() => { response.destroy(); }, stalledMs);
          await drained(response);
          clearTimeout(stalled);
        },
      });
      if (request.progress) send(progressEvent(progress));
      send(statsEvent(progress));
      send(endEvent());
    } catch (error) {
      if (!response.headersSent || response.destroyed) throw error;
      const failure = error instanceof S3Error ? error : new S3Error('InternalError', 'We encountered an internal error. Please try again.');
      if (failure !== error) context.settings.onError?.(error, context.requestId);
      context.logged.errorCode = failure.code;
      send(errorMessage(failure.code, failure.message));
    } finally {
      clearInterval(timer);
      response.off('close', abandon);
    }
    response.end();
  } finally { await opened.close(); }
}
