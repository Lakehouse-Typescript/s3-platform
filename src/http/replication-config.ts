import type { RequestContext } from './context.js';
import { storageClasses } from './object-options.js';
import { validateTags } from './validation.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlOptional, xmlWrap } from '../protocol/xml.js';
import { childElement, childElements, childInteger, childText, type XmlNode } from '../protocol/xml-input.js';
import type { ReplicationConfiguration, ReplicationDestination, ReplicationRule } from '../storage/replication.js';
import type { BucketInfo } from '../storage/types.js';

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema');
}
function invalid(message: string): never { throw new S3Error('InvalidRequest', message); }

const guide = 'Please refer to S3 Developer Guide for more information.';

/** The Status in an element that turns something on or off. */
function status(parent: XmlNode, name: string): boolean | undefined {
  const node = childElement(parent, name);
  if (!node) return;
  const value = childText(node, 'Status', true);
  return value === 'Enabled' || value !== 'Disabled' && malformed();
}

function parseFilter(rule: XmlNode): Pick<ReplicationRule, 'filter' | 'filterStyle'> {
  const direct = childText(rule, 'Prefix');
  const node = childElement(rule, 'Filter');
  if ((direct === undefined) === (node === undefined)) return malformed();
  if (!node) return { filter: { prefix: direct! }, filterStyle: 'prefix' };
  const and = childElement(node, 'And');
  if (node.children.length > 1) return malformed();
  const prefix = childText(and ?? node, 'Prefix');
  const tags = childElements(and ?? node, 'Tag').map((tag) => [childText(tag, 'Key', true), childText(tag, 'Value') ?? ''] as const);
  return {
    filterStyle: and ? 'and' : 'filter',
    filter: { ...(prefix === undefined ? {} : { prefix }), ...(tags.length ? { tags: validateTags(tags, 50) } : {}) },
  };
}

function parseDestination(rule: XmlNode): ReplicationDestination {
  const node = childElement(rule, 'Destination');
  if (!node) return malformed();
  const bucket = childText(node, 'Bucket', true).trim();
  const [account, storageClass] = [childText(node, 'Account'), childText(node, 'StorageClass')];
  if (!/^arn:[^:]*:s3:::[^:*/]+$/u.test(bucket)) throw new S3Error('InvalidArgument', 'Invalid bucket ARN.');
  if (storageClass !== undefined && !storageClasses.has(storageClass)) return malformed();
  if (status(node, 'ReplicationTime')) throw new S3Error('NotImplemented', 'This server gives no guarantee for the time that replication takes.');
  const translation = childElement(node, 'AccessControlTranslation');
  if (translation && (childText(translation, 'Owner') !== 'Destination' || account === undefined)) return malformed();
  const encryption = childElement(node, 'EncryptionConfiguration');
  const kmsKeyId = encryption && childText(encryption, 'ReplicaKmsKeyID');
  const metrics = childElement(node, 'Metrics');
  const threshold = metrics && childElement(metrics, 'EventThreshold');
  const minutes = threshold && childInteger(threshold, 'Minutes');
  return {
    bucket, ...(account === undefined ? {} : { account }), ...(storageClass === undefined ? {} : { storageClass }),
    ...(kmsKeyId === undefined ? {} : { kmsKeyId }), ...(translation ? { ownerOverride: true } : {}),
    ...(metrics ? { metrics: { enabled: status(node, 'Metrics')!, ...(minutes === undefined ? {} : { minutes }) } } : {}),
  };
}

function parseRule(node: XmlNode, index: number): ReplicationRule {
  const id = childText(node, 'ID');
  if (id !== undefined && id.length > 255) throw new S3Error('InvalidArgument', 'Rule Id must not exceed 255 characters.');
  const state = childText(node, 'Status', true);
  if (state !== 'Enabled' && state !== 'Disabled') return malformed();
  const selection = parseFilter(node);
  const [priority, markers] = [childInteger(node, 'Priority'), status(node, 'DeleteMarkerReplication')];
  if (selection.filterStyle !== 'prefix') {
    if (priority === undefined) return invalid(`Priority must be specified for this version of Cross Region Replication configuration schema. ${guide}`);
    if (markers === undefined) return invalid(`DeleteMarkerReplication must be specified for this version of Cross Region Replication configuration schema. ${guide}`);
    if (markers && selection.filter.tags) return invalid(`Delete marker replication is not supported if any Tag filter is specified. ${guide}`);
  } else if (priority !== undefined || markers !== undefined) return invalid(`Filter must be specified for this version of Cross Region Replication configuration schema. ${guide}`);
  const criteria = childElement(node, 'SourceSelectionCriteria');
  const [encryptedObjects, replicaModifications] = criteria ? [status(criteria, 'SseKmsEncryptedObjects'), status(criteria, 'ReplicaModifications')] : [];
  const existingObjects = status(node, 'ExistingObjectReplication');
  const destination = parseDestination(node);
  if (encryptedObjects && destination.kmsKeyId === undefined) return invalid('ReplicaKmsKeyID must be specified if SseKmsEncryptedObjects tag is present.');
  if (destination.kmsKeyId !== undefined && !encryptedObjects) return invalid('SseKmsEncryptedObjects must be specified if EncryptionConfiguration is present.');
  return {
    id: id || `rule-${index + 1}-${Date.now().toString(36)}`, enabled: state === 'Enabled', ...(priority === undefined ? {} : { priority }), ...selection, destination,
    // Rules in the older form always include delete markers.
    deleteMarkers: markers ?? true, ...(existingObjects === undefined ? {} : { existingObjects }),
    ...(encryptedObjects === undefined ? {} : { encryptedObjects }), ...(replicaModifications === undefined ? {} : { replicaModifications }),
  };
}

export async function parseReplication(root: XmlNode, context: RequestContext, bucket: BucketInfo): Promise<ReplicationConfiguration> {
  const nodes = childElements(root, 'Rule');
  if (!nodes.length || nodes.length > 1000) return malformed();
  const configuration = { role: childText(root, 'Role') ?? '', rules: nodes.map(parseRule) };
  const { rules } = configuration;
  if (new Set(rules.map(({ id }) => id)).size !== rules.length) throw new S3Error('InvalidArgument', 'Rule Id must be unique. Found same Id for more than one rule');
  const styled = rules.filter(({ filterStyle }) => filterStyle !== 'prefix');
  if (styled.length && styled.length < rules.length) return invalid(`Rules with a Filter cannot be combined with rules without one. ${guide}`);
  if (new Set(styled.map(({ priority }) => priority)).size !== styled.length) {
    throw new S3Error('InvalidArgument', 'Found duplicate priority. The priority must be unique across all rules in the replication configuration.');
  }
  if (bucket.versioning !== 'Enabled') return invalid("Versioning must be 'Enabled' on the bucket to apply a replication configuration");
  const { replicationTargets: targets } = context.settings;
  for (const arn of new Set(rules.map(({ destination }) => destination.bucket))) {
    if (!targets?.has(arn, bucket.owner)) return invalid('Destination bucket must exist.');
    await targets.check?.(arn);
  }
  return configuration;
}

const switchXml = (name: string, value: boolean | undefined, more = '') => value === undefined ? ''
  : xmlWrap(name, xmlElement('Status', value ? 'Enabled' : 'Disabled') + more);

function destinationXml({ bucket, account, storageClass, kmsKeyId, ownerOverride, metrics }: ReplicationDestination): string {
  return xmlWrap('Destination', xmlElement('Bucket', bucket) + xmlOptional('Account', account) + xmlOptional('StorageClass', storageClass) +
    (ownerOverride ? xmlWrap('AccessControlTranslation', xmlElement('Owner', 'Destination')) : '') +
    (kmsKeyId === undefined ? '' : xmlWrap('EncryptionConfiguration', xmlElement('ReplicaKmsKeyID', kmsKeyId))) +
    switchXml('Metrics', metrics?.enabled, metrics?.minutes === undefined ? '' : xmlWrap('EventThreshold', xmlElement('Minutes', metrics.minutes))));
}

export function replicationXml({ role, rules }: ReplicationConfiguration): string {
  return xmlElement('Role', role) + rules.map((rule) => {
    const { filter: { prefix, tags = {} }, filterStyle } = rule;
    const parts = xmlOptional('Prefix', prefix) + Object.entries(tags).map(([key, value]) => xmlWrap('Tag', xmlElement('Key', key) + xmlElement('Value', value))).join('');
    const filter = filterStyle === 'prefix' ? xmlElement('Prefix', prefix ?? '')
      : xmlWrap('Filter', filterStyle === 'and' ? xmlWrap('And', parts) : parts || xmlElement('Prefix', ''));
    const criteria = switchXml('ReplicaModifications', rule.replicaModifications) + switchXml('SseKmsEncryptedObjects', rule.encryptedObjects);
    return xmlWrap('Rule', xmlElement('ID', rule.id) + xmlOptional('Priority', rule.priority) + filter + xmlElement('Status', rule.enabled ? 'Enabled' : 'Disabled') +
      (criteria ? xmlWrap('SourceSelectionCriteria', criteria) : '') + switchXml('ExistingObjectReplication', rule.existingObjects) + destinationXml(rule.destination) +
      (filterStyle === 'prefix' ? '' : switchXml('DeleteMarkerReplication', rule.deleteMarkers)));
  }).join('');
}
