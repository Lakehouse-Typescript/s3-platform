import type { BucketInfo, ChangeOrigin } from './types.js';

export type TargetType = 'Topic' | 'Queue' | 'CloudFunction';

export interface NotificationRule {
  readonly id: string;
  readonly type: TargetType;
  readonly target: string;
  readonly events: readonly string[];
  readonly prefix?: string;
  readonly suffix?: string;
}

export interface NotificationConfiguration { readonly rules: readonly NotificationRule[] }

/** Tells which event destinations exist. */
export interface EventTargets {
  /** Whether a destination exists and, if the canonical ID of an account is given, whether that account may use it. */
  has(arn: string, owner?: string): boolean;
}

/** An event as it waits for delivery. */
export interface StoredEvent extends Omit<ChangeOrigin, 'events' | 'targets'> {
  readonly name: string;
  readonly at: number;
  readonly rule: string;
  readonly bucket: string;
  readonly bucketOwner: string;
  readonly key: string;
  readonly versionId?: string;
  readonly size?: number;
  readonly etag?: string;
}

/** The kind of document that holds the events for a target. Their names sort in the order of the changes. */
export const eventKind = (target: string): string => 'event ' + target;

const rulesOf = (bucket: BucketInfo) => (bucket.configuration.notification as NotificationConfiguration | undefined)?.rules ?? [];

export function matchesEvent(pattern: string, name: string): boolean {
  const wanted = pattern.replace(/^s3:/u, '');
  return wanted === name || wanted.endsWith(':*') && name.startsWith(wanted.slice(0, -1));
}

/** The rules of a bucket that ask for an event. */
export function matchingRules(bucket: BucketInfo, { targets }: ChangeOrigin, name: string, key: string): NotificationRule[] {
  return rulesOf(bucket).filter((rule) => targets.includes(rule.target) && rule.events.some((pattern) => matchesEvent(pattern, name)) &&
    key.startsWith(rule.prefix ?? '') && key.endsWith(rule.suffix ?? ''));
}

/** What to pass to the store with a change, so that it records the events. Empty for a bucket without notifications. */
export function changeOrigin(
  bucket: BucketInfo, known: EventTargets | undefined, events: readonly string[], request: Omit<ChangeOrigin, 'events' | 'targets'> = {},
): { origin?: ChangeOrigin } {
  // Events for a destination that is gone would never leave the store.
  const targets = known ? [...new Set(rulesOf(bucket).map(({ target }) => target))].filter((target) => known.has(target, bucket.owner)) : [];
  return targets.length ? { origin: { ...request, events, targets } } : {};
}
