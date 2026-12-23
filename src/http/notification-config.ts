import type { RequestContext } from './context.js';
import { S3Error } from '../protocol/errors.js';
import { xmlElement, xmlWrap } from '../protocol/xml.js';
import { matchesEvent, type NotificationConfiguration, type NotificationRule, type TargetType } from '../storage/notifications.js';
import { childElement, childElements, childText, type XmlNode } from '../protocol/xml-input.js';
import type { BucketInfo } from '../storage/types.js';

export const eventNames: readonly string[] = [
  'ObjectCreated:Put', 'ObjectCreated:Post', 'ObjectCreated:Copy', 'ObjectCreated:CompleteMultipartUpload', 'ObjectRemoved:Delete',
  'ObjectRemoved:DeleteMarkerCreated', 'ObjectRestore:Post', 'ObjectRestore:Completed', 'ObjectRestore:Delete', 'ObjectTagging:Put',
  'ObjectTagging:Delete', 'ObjectAcl:Put', 'LifecycleExpiration:Delete', 'LifecycleExpiration:DeleteMarkerCreated', 'LifecycleTransition',
];
/** Names S3 accepts for features that never produce events here. */
const silentEvents = ['ReducedRedundancyLostObject', 'Replication:*', 'Replication:OperationFailedReplication', 'Replication:OperationMissedThreshold',
  'Replication:OperationReplicatedAfterThreshold', 'Replication:OperationNotTracked', 'IntelligentTiering'];

const elements: Readonly<Record<TargetType, string>> = { Topic: 'Topic', Queue: 'Queue', CloudFunction: 'CloudFunction' };

/** S3 has the same limit. Each rule can add an event to every change. */
const maximumRules = 100;

const related = (left = '', right = '') => left.startsWith(right) || right.startsWith(left);
const reversed = (text = '') => [...text].reverse().join('');

/** Whether one change could match both rules. */
function overlap(left: NotificationRule, right: NotificationRule): boolean {
  return related(left.prefix, right.prefix) && related(reversed(left.suffix), reversed(right.suffix)) &&
    left.events.some((one) => right.events.some((other) => matchesEvent(one, other.replace(/^s3:/u, '')) || matchesEvent(other, one.replace(/^s3:/u, ''))));
}

export function parseNotification(root: XmlNode, context: RequestContext, bucket: BucketInfo): NotificationConfiguration | null {
  const malformed = (): never => { throw new S3Error('MalformedXML', 'The XML you provided was not well-formed or did not validate against our published schema'); };
  if (childElement(root, 'EventBridgeConfiguration')) throw new S3Error('NotImplemented', 'EventBridge notifications are not supported');
  const rules = (Object.keys(elements) as TargetType[]).flatMap((type) => childElements(root, type + 'Configuration').map((node, index): NotificationRule => {
    const target = childText(node, elements[type], true).trim();
    const events = childElements(node, 'Event').map(({ text }) => text.trim());
    if (!events.length) return malformed();
    for (const event of events) {
      const known = event.startsWith('s3:') && (eventNames.some((name) => matchesEvent(event, name)) || silentEvents.includes(event.slice(3)));
      if (!known) throw new S3Error('InvalidArgument', 'The event is not supported for notifications', { details: { ArgumentName: 'Event', ArgumentValue: event } });
    }
    const key = childElement(node, 'Filter') && childElement(childElement(node, 'Filter')!, 'S3Key');
    const filters = new Map<string, string>();
    for (const rule of key ? childElements(key, 'FilterRule') : []) {
      const name = childText(rule, 'Name', true).trim().toLowerCase();
      if (name !== 'prefix' && name !== 'suffix' || filters.has(name)) throw new S3Error('InvalidArgument', 'filter rule name must be either prefix or suffix');
      filters.set(name, childText(rule, 'Value') ?? '');
    }
    const [prefix, suffix] = [filters.get('prefix'), filters.get('suffix')];
    return {
      id: childText(node, 'Id') || `${type.toLowerCase()}-${index + 1}-${Date.now().toString(36)}`, type, target, events,
      ...(prefix ? { prefix } : {}), ...(suffix ? { suffix } : {}),
    };
  }));
  const targets = context.settings.eventTargets;
  const unknown = rules.find(({ target }) => !targets?.has(target, bucket.owner));
  if (unknown) {
    throw new S3Error('InvalidArgument', 'Unable to validate the following destination configurations', { details: { ArgumentName: unknown.target, ArgumentValue: 'null' } });
  }
  if (new Set(rules.map(({ id }) => id)).size !== rules.length) throw new S3Error('InvalidArgument', 'Same ID used for multiple configurations. IDs must be unique');
  if (rules.length > maximumRules) throw new S3Error('InvalidArgument', `A bucket can have at most ${maximumRules} notification configurations`);
  if (rules.some((rule, index) => rules.slice(index + 1).some((other) => overlap(rule, other)))) {
    throw new S3Error('InvalidArgument', 'Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the prefixes are overlapping for the same event type.');
  }
  return rules.length ? { rules } : null;
}

export function notificationXml({ rules }: NotificationConfiguration): string {
  return rules.map((rule) => {
    const filters = (['prefix', 'suffix'] as const).flatMap((name) => rule[name] === undefined ? [] :
      [xmlWrap('FilterRule', xmlElement('Name', name) + xmlElement('Value', rule[name]))]).join('');
    return xmlWrap(rule.type + 'Configuration', xmlElement('Id', rule.id) + xmlElement(elements[rule.type], rule.target) +
      rule.events.map((event) => xmlElement('Event', event)).join('') + (filters ? xmlWrap('Filter', xmlWrap('S3Key', filters)) : ''));
  }).join('');
}
