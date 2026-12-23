import { listedSetting, listedSettings } from './listed-settings.js';
import { validateTags } from './validation.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

/** Selects the requests that are counted under the ID of the configuration. Without a filter, all of them are. */
export interface MetricsConfiguration {
  readonly prefix?: string;
  readonly tags?: Readonly<Record<string, string>>;
}

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}

function parse(root: XmlNode): MetricsConfiguration {
  const filter = childElement(root, 'Filter');
  if (!filter) return {};
  if (filter.children.length !== 1) return malformed();
  const and = childElement(filter, 'And');
  const source = and ?? filter;
  if (and && and.children.length < 2) return malformed();
  if (childElement(source, 'AccessPointArn')) throw new S3Error('NotImplemented', 'This server has no access points');
  const prefix = childText(source, 'Prefix');
  const tags = childElements(source, 'Tag').map((tag) => [childText(tag, 'Key', true), childText(tag, 'Value', true)] as const);
  return { ...(prefix === undefined ? {} : { prefix }), ...(tags.length ? { tags: validateTags(tags, 50) } : {}) };
}

function render({ prefix, tags = {} }: MetricsConfiguration): string {
  const list = Object.entries(tags);
  const contents = xmlOptional('Prefix', prefix) + list.map(([key, value]) => xmlWrap('Tag', xmlElement('Key', key) + xmlElement('Value', value))).join('');
  const parts = list.length + (prefix === undefined ? 0 : 1);
  return parts ? xmlWrap('Filter', parts > 1 ? xmlWrap('And', contents) : contents) : '';
}

const metricsSetting = 'metrics';
export const metrics = listedSetting<MetricsConfiguration>({
  name: metricsSetting, root: 'MetricsConfiguration', listRoot: 'ListMetricsConfigurationsResult',
  read: 's3:GetMetricsConfiguration', write: 's3:PutMetricsConfiguration', parse, render,
});

/** Calls on the bucket itself that count. As in AWS, those that only concern its settings do not. */
const countedCalls = new Set(['ListObjects', 'ListObjectsV2', 'ListObjectVersions', 'ListMultipartUploads', 'DeleteObjects', 'PostObject']);

/** The IDs of the configurations that a request counts for. */
export function matchingMetrics(bucket: BucketInfo, operation: string, key: string | undefined, tags: Readonly<Record<string, string>> | undefined): string[] {
  if (key === undefined && !countedCalls.has(operation)) return [];
  return listedSettings<MetricsConfiguration>(bucket, metricsSetting).filter(([, filter]) => (filter.prefix === undefined || key?.startsWith(filter.prefix) === true) &&
    Object.entries(filter.tags ?? {}).every(([name, value]) => tags?.[name] === value)).map(([id]) => id);
}
