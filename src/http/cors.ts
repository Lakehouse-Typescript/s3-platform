import type { RequestContext } from './context.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

export interface CorsRule {
  readonly id?: string;
  readonly origins: readonly string[];
  readonly methods: readonly string[];
  readonly headers: readonly string[];
  readonly expose: readonly string[];
  readonly maxAge?: number;
}

/** S3 has the same limit. */
export const maximumCorsBytes = 64 * 1024;
/** Every one of them is compared with all the headers that the rules allow. */
const maximumRequestedHeaders = 100;

const methods = new Set(['GET', 'PUT', 'HEAD', 'POST', 'DELETE']);

export function parseCors(root: XmlNode): CorsRule[] {
  const malformed = (): never => { throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema'); };
  const rules = childElements(root, 'CORSRule').map((node): CorsRule => {
    const values = (name: string) => childElements(node, name).map(({ text }) => text.trim());
    const rule = { origins: values('AllowedOrigin'), methods: values('AllowedMethod'), headers: values('AllowedHeader'), expose: values('ExposeHeader') };
    if (!rule.origins.length || !rule.methods.length) return malformed();
    const wrong = rule.methods.find((method) => !methods.has(method));
    if (wrong !== undefined) throw new S3Error('InvalidRequest', `Found unsupported HTTP method in CORS config. Unsupported method is ${wrong}`);
    for (const value of [...rule.origins, ...rule.headers]) {
      if (value.split('*').length > 2) throw new S3Error('InvalidRequest', `AllowedOrigin "${value}" can not have more than one wildcard.`);
    }
    const [id, maxAge] = [childText(node, 'ID'), childInteger(node, 'MaxAgeSeconds')];
    return { ...rule, ...(id === undefined ? {} : { id }), ...(maxAge === undefined ? {} : { maxAge }) };
  });
  return rules.length && rules.length <= 100 ? rules : malformed();
}

export function corsXml(rules: readonly CorsRule[]): string {
  return rules.map((rule) => xmlWrap('CORSRule', xmlOptional('ID', rule.id) + rule.origins.map((value) => xmlElement('AllowedOrigin', value)).join('') +
    rule.methods.map((value) => xmlElement('AllowedMethod', value)).join('') + rule.headers.map((value) => xmlElement('AllowedHeader', value)).join('') +
    rule.expose.map((value) => xmlElement('ExposeHeader', value)).join('') + xmlOptional('MaxAgeSeconds', rule.maxAge))).join('');
}

/** Compares with a pattern that has at most one wildcard. */
function matches(pattern: string, value: string): boolean {
  const star = pattern.indexOf('*');
  if (star < 0) return pattern === value;
  return value.length >= pattern.length - 1 && value.startsWith(pattern.slice(0, star)) && value.endsWith(pattern.slice(star + 1));
}

function findRule(bucket: BucketInfo, origin: string, method: string, headers: readonly string[] = []): CorsRule | undefined {
  return (bucket.configuration.cors as readonly CorsRule[] | undefined)?.find((rule) => rule.methods.includes(method) &&
    rule.origins.some((pattern) => matches(pattern, origin)) &&
    headers.every((header) => rule.headers.some((pattern) => matches(pattern.toLowerCase(), header))));
}

function responseHeaders(rule: CorsRule, origin: string): Record<string, string> {
  const everyone = rule.origins.includes('*');
  return {
    'access-control-allow-origin': everyone ? '*' : origin, 'access-control-allow-methods': rule.methods.join(', '),
    ...(everyone ? {} : { 'access-control-allow-credentials': 'true' }),
    ...(rule.expose.length ? { 'access-control-expose-headers': rule.expose.join(', ') } : {}),
    ...(rule.maxAge === undefined ? {} : { 'access-control-max-age': String(rule.maxAge) }),
    vary: 'Origin, Access-Control-Request-Headers, Access-Control-Request-Method',
  };
}

/** Answers a browser's question whether a page may make a request. It needs no signature. */
export async function preflight(context: RequestContext): Promise<void> {
  const origin = context.header('origin');
  const method = context.header('access-control-request-method');
  if (!origin) throw new S3Error('BadRequest', 'Insufficient information. Origin request header needed.');
  if (!method) throw new S3Error('BadRequest', 'Invalid Access-Control-Request-Method: null');
  const headers = [...new Set((context.headers.all('access-control-request-headers') ?? []).join(',').split(',').map((name) => name.trim().toLowerCase()).filter(Boolean))];
  if (headers.length > maximumRequestedHeaders) throw new S3Error('BadRequest', `Access-Control-Request-Headers can name at most ${maximumRequestedHeaders} headers.`);
  const bucket = context.bucketName === undefined ? undefined : await context.bucket();
  if (bucket && !bucket.configuration.cors) throw new S3Error('CORSResponse', 'CORSResponse: CORS is not enabled for this bucket.');
  const rule = bucket && findRule(bucket, origin, method, headers);
  if (!rule) {
    throw new S3Error('CORSResponse', 'CORSResponse: This CORS request is not allowed. This is usually because the evalution of Origin, ' +
      'request method / Access-Control-Request-Method or Access-Control-Request-Headers are not whitelisted by the resource\'s CORS spec.');
  }
  context.respond(200, { ...responseHeaders(rule, origin), ...(headers.length ? { 'access-control-allow-headers': headers.join(', ') } : {}) });
}

/** Adds the headers that let a page read the response, whatever that turns out to be. */
export async function addCorsHeaders(context: RequestContext): Promise<void> {
  const origin = context.header('origin');
  if (!origin || context.bucketName === undefined) return;
  let bucket: BucketInfo;
  try { bucket = await context.bucket(); } catch { return; }
  const rule = findRule(bucket, origin, context.header('access-control-request-method') ?? context.method);
  if (rule) for (const [name, value] of Object.entries(responseHeaders(rule, origin))) context.response.setHeader(name, value);
}
