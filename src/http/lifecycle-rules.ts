import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo, MultipartUploadInfo, ObjectVersion } from '../storage/types.js';
import { storageClasses } from './object-options.js';
import { validateTags } from './validation.js';

export interface LifecycleFilter {
  readonly prefix?: string;
  readonly tags?: Readonly<Record<string, string>>;
  readonly sizeGreaterThan?: number;
  readonly sizeLessThan?: number;
}

export interface LifecycleTransition { readonly days?: number; readonly date?: number; readonly storageClass: string }
export interface NoncurrentTransition { readonly days: number; readonly newerVersions?: number; readonly storageClass: string }

export interface LifecycleRule {
  readonly id: string;
  readonly enabled: boolean;
  readonly filter: LifecycleFilter;
  /** How the filter was written, so that it reads back the same way. */
  readonly filterStyle: 'prefix' | 'filter' | 'and' | 'none';
  readonly expiration?: { readonly days?: number; readonly date?: number; readonly deleteMarkers?: boolean };
  readonly noncurrentExpiration?: { readonly days: number; readonly newerVersions?: number };
  readonly transitions?: readonly LifecycleTransition[];
  readonly noncurrentTransitions?: readonly NoncurrentTransition[];
  readonly abortUploadsAfterDays?: number;
}

export type TransitionMinimumSize = 'all_storage_classes_128K' | 'varies_by_storage_class';

export interface LifecycleConfiguration {
  readonly rules: readonly LifecycleRule[];
  /** Which transitions leave objects below 128 KiB alone. Without it, every object moves. */
  readonly transitionMinimumSize?: TransitionMinimumSize;
}

function invalid(message: string): never { throw new S3Error('InvalidArgument', message); }
function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}

function midnight(value: string): number {
  const time = /^\d{4}-\d{2}-\d{2}(?:T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/u.test(value) ? Date.parse(value.includes('T') ? value : value + 'T00:00:00Z') : NaN;
  if (!Number.isFinite(time)) return malformed();
  if (time % 86_400_000 !== 0) return invalid("'Date' must be at midnight GMT");
  return time;
}

const maximumDays = 2 ** 31 - 1;

function positive(value: number | undefined, name: string, minimum = 1): number {
  if (value === undefined) return malformed();
  if (value < minimum) return invalid(`'${name}' for ${minimum === 1 ? 'Expiration action must be a positive integer' : 'Transition action must be nonnegative'}`);
  if (value > maximumDays) return invalid(`'${name}' must not be greater than ${maximumDays}`);
  return value;
}

function daysOrDate(node: XmlNode, minimum: number): { days?: number; date?: number } {
  const days = childInteger(node, 'Days');
  const date = childText(node, 'Date');
  if (days !== undefined && date !== undefined || days === undefined && date === undefined) return malformed();
  return date === undefined ? { days: positive(days, 'Days', minimum) } : { date: midnight(date) };
}

function transitionClass(node: XmlNode): string {
  const storageClass = childText(node, 'StorageClass');
  if (storageClass === undefined || !storageClasses.has(storageClass) || storageClass === 'STANDARD' || storageClass === 'REDUCED_REDUNDANCY') return malformed();
  return storageClass;
}

function parseTag(node: XmlNode): [string, string] { return [childText(node, 'Key', true), childText(node, 'Value') ?? '']; }

function parseFilter(rule: XmlNode): Pick<LifecycleRule, 'filter' | 'filterStyle'> {
  const direct = childText(rule, 'Prefix');
  const node = childElement(rule, 'Filter');
  if (direct !== undefined && node) return malformed();
  if (!node) return direct === undefined ? malformed() : { filter: direct === '' ? {} : { prefix: direct }, filterStyle: 'prefix' };
  const and = childElement(node, 'And');
  if (node.children.length > 1) return malformed();
  const source = and ?? node;
  const prefix = childText(source, 'Prefix');
  const tags = childElements(source, 'Tag').map(parseTag);
  const [greater, less] = [childInteger(source, 'ObjectSizeGreaterThan'), childInteger(source, 'ObjectSizeLessThan')];
  if (greater !== undefined && greater < 0 || less !== undefined && less < 1) return invalid('Object size filters must be positive');
  if (greater !== undefined && less !== undefined && less <= greater + 1) return invalid("'ObjectSizeLessThan' has to be a value greater than 'ObjectSizeGreaterThan'");
  return {
    filterStyle: and ? 'and' : 'filter',
    filter: {
      ...(prefix === undefined || prefix === '' && !and ? {} : { prefix }), ...(tags.length ? { tags: validateTags(tags, 50) } : {}),
      ...(greater === undefined ? {} : { sizeGreaterThan: greater }), ...(less === undefined ? {} : { sizeLessThan: less }),
    },
  };
}

function parseRule(node: XmlNode, index: number): LifecycleRule {
  const status = childText(node, 'Status');
  if (status !== 'Enabled' && status !== 'Disabled') return malformed();
  const id = childText(node, 'ID');
  if (id !== undefined && id.length > 255) return invalid('ID length should not exceed allowed limit of 255');
  const selection = parseFilter(node);
  const expirationNode = childElement(node, 'Expiration');
  let expiration: LifecycleRule['expiration'];
  if (expirationNode) {
    const marker = childText(expirationNode, 'ExpiredObjectDeleteMarker');
    if (marker !== undefined && marker !== 'true' && marker !== 'false') return malformed();
    if (marker !== undefined && expirationNode.children.length > 1) return malformed();
    expiration = marker === undefined ? daysOrDate(expirationNode, 1) : { deleteMarkers: marker === 'true' };
    if (marker !== undefined && (selection.filter.sizeGreaterThan !== undefined || selection.filter.sizeLessThan !== undefined)) {
      return invalid('ExpiredObjectDeleteMarker cannot be specified with object size filters');
    }
  }
  const noncurrentNode = childElement(node, 'NoncurrentVersionExpiration');
  const newer = (parent: XmlNode) => {
    const value = childInteger(parent, 'NewerNoncurrentVersions');
    if (value !== undefined && (value < 1 || value > 100)) return invalid("'NewerNoncurrentVersions' must be between 1 and 100");
    return value === undefined ? {} : { newerVersions: value };
  };
  const transitions = childElements(node, 'Transition').map((item) => ({ ...daysOrDate(item, 0), storageClass: transitionClass(item) }));
  const noncurrentTransitions = childElements(node, 'NoncurrentVersionTransition').map((item) => ({
    days: positive(childInteger(item, 'NoncurrentDays'), 'NoncurrentDays', 0), ...newer(item), storageClass: transitionClass(item),
  }));
  const abort = childElement(node, 'AbortIncompleteMultipartUpload');
  if (abort && (selection.filter.tags || selection.filter.sizeGreaterThan !== undefined || selection.filter.sizeLessThan !== undefined)) {
    return invalid('AbortIncompleteMultipartUpload cannot be specified with Tags');
  }
  const rule: LifecycleRule = {
    id: id || `rule-${index + 1}-${Date.now().toString(36)}`, enabled: status === 'Enabled', ...selection,
    ...(expiration ? { expiration } : {}),
    ...(noncurrentNode ? { noncurrentExpiration: { days: positive(childInteger(noncurrentNode, 'NoncurrentDays'), 'NoncurrentDays'), ...newer(noncurrentNode) } } : {}),
    ...(transitions.length ? { transitions } : {}), ...(noncurrentTransitions.length ? { noncurrentTransitions } : {}),
    ...(abort ? { abortUploadsAfterDays: positive(childInteger(abort, 'DaysAfterInitiation'), 'DaysAfterInitiation') } : {}),
  };
  if (!expiration && !noncurrentNode && !transitions.length && !noncurrentTransitions.length && !abort) {
    return invalid('At least one action needs to be specified in a rule');
  }
  return rule;
}

export function parseLifecycle(root: XmlNode, transitionMinimumSize?: string): LifecycleConfiguration {
  const nodes = childElements(root, 'Rule');
  if (!nodes.length || nodes.length > 1000) return malformed();
  const rules = nodes.map(parseRule);
  if (new Set(rules.map(({ id }) => id)).size !== rules.length) return invalid('Rule ID must be unique. Found same ID for more than one rule');
  if (transitionMinimumSize === undefined) return { rules };
  if (transitionMinimumSize !== 'all_storage_classes_128K' && transitionMinimumSize !== 'varies_by_storage_class') {
    return invalid('The value of x-amz-transition-default-minimum-object-size is not valid');
  }
  return { rules, transitionMinimumSize };
}

function when({ days, date }: { days?: number; date?: number }): string {
  return xmlOptional('Days', days) + xmlOptional('Date', date === undefined ? undefined : new Date(date).toISOString());
}

export function lifecycleXml({ rules }: LifecycleConfiguration): string {
  return rules.map((rule) => {
    const { prefix, tags, sizeGreaterThan, sizeLessThan } = rule.filter;
    const tagXml = Object.entries(tags ?? {}).map(([key, value]) => xmlWrap('Tag', xmlElement('Key', key) + xmlElement('Value', value))).join('');
    const parts = xmlOptional('Prefix', prefix) + tagXml + xmlOptional('ObjectSizeGreaterThan', sizeGreaterThan) + xmlOptional('ObjectSizeLessThan', sizeLessThan);
    const filter = rule.filterStyle === 'prefix' ? xmlElement('Prefix', prefix ?? '')
      : xmlWrap('Filter', rule.filterStyle === 'and' ? xmlWrap('And', parts) : parts || xmlElement('Prefix', ''));
    const { expiration, noncurrentExpiration, abortUploadsAfterDays } = rule;
    return xmlWrap('Rule', xmlElement('ID', rule.id) + filter + xmlElement('Status', rule.enabled ? 'Enabled' : 'Disabled') +
      (rule.transitions ?? []).map((item) => xmlWrap('Transition', when(item) + xmlElement('StorageClass', item.storageClass))).join('') +
      (expiration ? xmlWrap('Expiration', when(expiration) + xmlOptional('ExpiredObjectDeleteMarker', expiration.deleteMarkers)) : '') +
      (rule.noncurrentTransitions ?? []).map((item) => xmlWrap('NoncurrentVersionTransition', xmlElement('NoncurrentDays', item.days) +
        xmlOptional('NewerNoncurrentVersions', item.newerVersions) + xmlElement('StorageClass', item.storageClass))).join('') +
      (noncurrentExpiration ? xmlWrap('NoncurrentVersionExpiration', xmlElement('NoncurrentDays', noncurrentExpiration.days) +
        xmlOptional('NewerNoncurrentVersions', noncurrentExpiration.newerVersions)) : '') +
      (abortUploadsAfterDays === undefined ? '' : xmlWrap('AbortIncompleteMultipartUpload', xmlElement('DaysAfterInitiation', abortUploadsAfterDays))));
  }).join('');
}

export function matchesFilter(filter: LifecycleFilter, object: Pick<ObjectVersion, 'key' | 'size' | 'tags'>): boolean {
  if (filter.prefix !== undefined && !object.key.startsWith(filter.prefix)) return false;
  if (filter.sizeGreaterThan !== undefined && object.size <= filter.sizeGreaterThan) return false;
  if (filter.sizeLessThan !== undefined && object.size >= filter.sizeLessThan) return false;
  return Object.entries(filter.tags ?? {}).every(([key, value]) => object.tags?.[key] === value);
}

const smallObjectBytes = 131_072;

/** Whether an object is too small for a transition. A rule with a size filter of its own decides that itself. */
export function tooSmall({ transitionMinimumSize }: LifecycleConfiguration, { filter }: LifecycleRule, size: number, storageClass: string): boolean {
  if (transitionMinimumSize === undefined || size >= smallObjectBytes || filter.sizeGreaterThan !== undefined || filter.sizeLessThan !== undefined) return false;
  return transitionMinimumSize === 'all_storage_classes_128K' || storageClass !== 'GLACIER' && storageClass !== 'DEEP_ARCHIVE';
}

/** No Date can be later. */
const latest = 8.64e15;

/** Lifecycle days end at the next midnight UTC. A test server may use shorter days, which end exactly on time. */
export function dueAfter(since: number, days: number, dayMs = 86_400_000): number {
  const due = Math.min(since + days * dayMs, latest);
  return dayMs === 86_400_000 ? Math.ceil(due / dayMs) * dayMs : due;
}

export function currentExpiration(
  configuration: LifecycleConfiguration, object: Pick<ObjectVersion, 'key' | 'size' | 'tags' | 'lastModified'>, dayMs?: number,
): { readonly at: number; readonly rule: LifecycleRule } | undefined {
  let result: { at: number; rule: LifecycleRule } | undefined;
  for (const rule of configuration.rules) {
    const { expiration } = rule;
    if (!rule.enabled || !expiration || expiration.days === undefined && expiration.date === undefined || !matchesFilter(rule.filter, object)) continue;
    const at = expiration.date ?? dueAfter(object.lastModified, expiration.days!, dayMs);
    if (!result || at < result.at) result = { at, rule };
  }
  return result;
}

/** When an unfinished upload will be removed, and the rule that says so. */
export function uploadExpiration(
  { rules }: LifecycleConfiguration, { key, initiatedAt }: Pick<MultipartUploadInfo, 'key' | 'initiatedAt'>, dayMs?: number,
): { readonly at: number; readonly rule: LifecycleRule } | undefined {
  return rules.filter(({ enabled, abortUploadsAfterDays, filter }) => enabled && abortUploadsAfterDays !== undefined && key.startsWith(filter.prefix ?? ''))
    .map((rule) => ({ at: dueAfter(initiatedAt, rule.abortUploadsAfterDays!, dayMs), rule }))
    .sort((a, b) => a.at - b.at)[0];
}

export function bucketLifecycle(bucket: BucketInfo): LifecycleConfiguration | undefined {
  return bucket.configuration.lifecycle as LifecycleConfiguration | undefined;
}

export function expirationHeader(bucket: BucketInfo, info: ObjectVersion): Record<string, string> {
  const configuration = bucketLifecycle(bucket);
  const expiration = configuration && info.isLatest ? currentExpiration(configuration, info) : undefined;
  return expiration ? { 'x-amz-expiration': `expiry-date="${new Date(expiration.at).toUTCString()}", rule-id="${encodeURIComponent(expiration.rule.id)}"` } : {};
}

export function abortHeaders(bucket: BucketInfo, upload: MultipartUploadInfo): Record<string, string> {
  const configuration = bucketLifecycle(bucket);
  const expiration = configuration && uploadExpiration(configuration, upload);
  return expiration ? { 'x-amz-abort-date': new Date(expiration.at).toUTCString(), 'x-amz-abort-rule-id': encodeURIComponent(expiration.rule.id) } : {};
}
