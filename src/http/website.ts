import { assertPayer } from './bucket-access.js';
import type { RequestContext } from './context.js';
import { addCorsHeaders } from './cors.js';
import { objectHeaders } from './objects.js';
import { assertNotArchived, openForReading, sendData } from './reading.js';
import { byteRange, readConditions } from '../protocol/conditions.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlText, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo, OpenObject } from '../storage/types.js';

interface Redirect {
  readonly host?: string;
  readonly protocol?: string;
  readonly status?: number;
  readonly keyPrefix?: string;
  readonly key?: string;
}

interface RoutingRule { readonly prefix?: string; readonly errorStatus?: number; readonly redirect: Redirect }

export interface WebsiteConfiguration {
  readonly index?: string;
  readonly error?: string;
  readonly redirectAll?: { readonly host: string; readonly protocol?: string };
  readonly rules?: readonly RoutingRule[];
}

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}

function protocolOf(node: XmlNode): { protocol?: string } {
  const protocol = childText(node, 'Protocol');
  if (protocol !== undefined && protocol !== 'http' && protocol !== 'https') throw new S3Error('InvalidRequest', 'Invalid protocol, protocol can be http or https. If not defined the protocol will be selected automatically.');
  return protocol === undefined ? {} : { protocol };
}

export function parseWebsite(root: XmlNode): WebsiteConfiguration {
  const all = childElement(root, 'RedirectAllRequestsTo');
  const [index, error] = [childElement(root, 'IndexDocument'), childElement(root, 'ErrorDocument')];
  if (all) {
    if (index || error || childElement(root, 'RoutingRules')) return malformed();
    return { redirectAll: { host: childText(all, 'HostName', true), ...protocolOf(all) } };
  }
  const suffix = index && childText(index, 'Suffix');
  if (!suffix) throw new S3Error('InvalidArgument', 'A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty');
  if (suffix.includes('/')) throw new S3Error('InvalidArgument', 'The IndexDocument Suffix is not well formed');
  const errorKey = error && childText(error, 'Key', true);
  const list = childElement(root, 'RoutingRules');
  const rules = list && childElements(list, 'RoutingRule').map((node): RoutingRule => {
    const [condition, redirect] = [childElement(node, 'Condition'), childElement(node, 'Redirect')];
    if (!redirect) return malformed();
    const [host, keyPrefix, key, status] = [childText(redirect, 'HostName'), childText(redirect, 'ReplaceKeyPrefixWith'),
      childText(redirect, 'ReplaceKeyWith'), childInteger(redirect, 'HttpRedirectCode')];
    if (keyPrefix !== undefined && key !== undefined) throw new S3Error('InvalidRequest', 'You can only define ReplaceKeyPrefix or ReplaceKey but not both.');
    if (status !== undefined && (status < 301 || status > 308)) throw new S3Error('InvalidRequest', `The provided HTTP redirect code (${status}) is not valid. Valid codes are 3XX except 300.`);
    const [prefix, errorStatus] = condition ? [childText(condition, 'KeyPrefixEquals'), childInteger(condition, 'HttpErrorCodeReturnedEquals')] : [];
    return {
      ...(prefix === undefined ? {} : { prefix }), ...(errorStatus === undefined ? {} : { errorStatus }),
      redirect: {
        ...(host === undefined ? {} : { host }), ...protocolOf(redirect), ...(status === undefined ? {} : { status }),
        ...(keyPrefix === undefined ? {} : { keyPrefix }), ...(key === undefined ? {} : { key }),
      },
    };
  });
  return { index: suffix, ...(errorKey === undefined ? {} : { error: errorKey }), ...(rules?.length ? { rules } : {}) };
}

export function websiteXml({ index, error, redirectAll, rules }: WebsiteConfiguration): string {
  if (redirectAll) return xmlWrap('RedirectAllRequestsTo', xmlElement('HostName', redirectAll.host) + xmlOptional('Protocol', redirectAll.protocol));
  return xmlWrap('IndexDocument', xmlElement('Suffix', index!)) + (error === undefined ? '' : xmlWrap('ErrorDocument', xmlElement('Key', error))) +
    (rules ? xmlWrap('RoutingRules', rules.map(({ prefix, errorStatus, redirect }) => xmlWrap('RoutingRule',
      (prefix === undefined && errorStatus === undefined ? '' : xmlWrap('Condition', xmlOptional('HttpErrorCodeReturnedEquals', errorStatus) + xmlOptional('KeyPrefixEquals', prefix))) +
      xmlWrap('Redirect', xmlOptional('Protocol', redirect.protocol) + xmlOptional('HostName', redirect.host) + xmlOptional('ReplaceKeyPrefixWith', redirect.keyPrefix) +
        xmlOptional('ReplaceKeyWith', redirect.key) + xmlOptional('HttpRedirectCode', redirect.status)))).join('')) : '');
}

function redirect(context: RequestContext, location: string, status: number): void { context.respond(status, { location, 'content-type': 'text/html' }); }

function ruleLocation(context: RequestContext, rule: RoutingRule, key: string): string {
  const { host, protocol, keyPrefix, key: replacement } = rule.redirect;
  const target = replacement ?? (keyPrefix === undefined ? key : keyPrefix + key.slice(rule.prefix?.length ?? 0));
  return `${protocol ?? (context.secure ? 'https' : 'http')}://${host ?? context.header('host')!}/${target.split('/').map(encodeURIComponent).join('/')}`;
}

async function open(context: RequestContext, bucket: BucketInfo, key: string): Promise<OpenObject> {
  return openForReading(context, { bucket, key, actions: ['s3:GetObject', 's3:GetObjectVersion'] });
}

async function send(context: RequestContext, bucket: BucketInfo, opened: OpenObject, status: number): Promise<void> {
  const { info } = opened;
  if (info.encryption) throw new S3Error('InvalidRequest', 'Encrypted objects cannot be served as part of a website.');
  if (status === 200 && readConditions(info, context.headers)) { context.respond(304, { etag: `"${info.etag}"` }); return; }
  assertNotArchived(info);
  const requested = context.header('range');
  const range = status === 200 && requested !== undefined ? byteRange(requested, info.size) : undefined;
  const { start, end } = range ?? { start: 0, end: info.size };
  const headers = { ...await objectHeaders(context, bucket, info), 'content-length': end - start, ...(range ? { 'content-range': `bytes ${start}-${end - 1}/${info.size}` } : {}) };
  const begin = () => { context.begin(range ? 206 : status, headers); };
  if (context.method === 'HEAD') { begin(); context.response.end(); } else await sendData(context.response, opened, { start, end }, begin);
}

/** Serves a bucket as a website: index and error documents, redirects, and errors in HTML. */
export async function serveWebsite(context: RequestContext): Promise<void> {
  context.operation = 'WebsiteGet';
  await addCorsHeaders(context);
  if (context.method !== 'GET' && context.method !== 'HEAD') return errorPage(context, new S3Error('MethodNotAllowed', 'The specified method is not allowed against this resource.'));
  try {
    const bucket = await context.bucket();
    const website = bucket.configuration.website as WebsiteConfiguration | undefined;
    if (!website) throw new S3Error('NoSuchWebsiteConfiguration', 'The specified bucket does not have a website configuration');
    // Browsers cannot agree to pay.
    assertPayer(context, bucket);
    const requested = context.key ?? '';
    if (website.redirectAll) {
      const { host, protocol } = website.redirectAll;
      return redirect(context, `${protocol ?? (context.secure ? 'https' : 'http')}://${host}${context.target.path}`, 301);
    }
    const early = website.rules?.find((rule) => rule.errorStatus === undefined && requested.startsWith(rule.prefix ?? ''));
    if (early) return redirect(context, ruleLocation(context, early, requested), early.redirect.status ?? 301);
    const key = requested === '' || requested.endsWith('/') ? requested + website.index! : requested;
    context.key = key;
    let opened: OpenObject;
    try { opened = await open(context, bucket, key); }
    catch (error) {
      if (!(error instanceof S3Error)) throw error;
      if (error.code === 'NoSuchKey' && key === requested) {
        // A directory without its trailing slash.
        const index = await open(context, bucket, key + '/' + website.index!).catch(() => undefined);
        if (index) {
          await index.close();
          // With a leading slash in the key, the path alone would name another host.
          const origin = key.startsWith('/') ? `${context.secure ? 'https' : 'http'}://${context.header('host')!}` : '';
          return redirect(context, `${origin}/${key.split('/').map(encodeURIComponent).join('/')}/`, 302);
        }
      }
      const rule = website.rules?.find((item) => item.errorStatus === error.status && requested.startsWith(item.prefix ?? ''));
      if (rule) return redirect(context, ruleLocation(context, rule, requested), rule.redirect.status ?? 301);
      const page = website.error === undefined ? undefined : await open(context, bucket, website.error).catch(() => undefined);
      if (!page) throw error;
      try { return await send(context, bucket, page, error.status); } finally { await page.close(); }
    }
    try {
      const location = opened.info.metadata.websiteRedirectLocation;
      if (location !== undefined) return redirect(context, location, 301);
      await send(context, bucket, opened, 200);
    } finally { await opened.close(); }
  } catch (error) {
    if (!(error instanceof S3Error)) throw error;
    errorPage(context, error);
  }
}

function errorPage(context: RequestContext, error: S3Error): void {
  const title = `${error.status} ${error.status === 404 ? 'Not Found' : error.status === 403 ? 'Forbidden' : error.code}`;
  const items = [['Code', error.code], ['Message', error.message], ...Object.entries(error.details).map(([name, value]) => [name, String(value)]), ['RequestId', context.requestId]];
  context.respond(error.status, { 'content-type': 'text/html; charset=utf-8', ...error.headers }, `<html>\n<head><title>${xmlText(title)}</title></head>\n<body>\n<h1>${xmlText(title)}</h1>\n<ul>\n${
    items.map(([name, value]) => `<li>${xmlText(name!)}: ${xmlText(value!)}</li>`).join('\n')}\n</ul>\n<hr/>\n</body>\n</html>\n`);
}
