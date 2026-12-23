/** How much of a time is known, from the coarsest to the finest. */
const precisions = ['year', 'month', 'day', 'minute', 'second'] as const;
export type TimestampPrecision = (typeof precisions)[number];

export const dateParts = ['year', 'month', 'day', 'hour', 'minute', 'second'] as const;
export type DatePart = (typeof dateParts)[number];
/** Parts that EXTRACT knows besides. */
export type ExtractPart = DatePart | 'timezone_hour' | 'timezone_minute';

const patterns = [
  /^(\d{4})T$/u, /^(\d{4})-(\d\d)T$/u, /^(\d{4})-(\d\d)-(\d\d)T?$/u,
  /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d)(?:\.(\d+))?)?(Z|[+-]\d\d:\d\d)?$/u,
  // The basic format of ISO 8601.
  /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(?:(\d\d)(?:\.(\d+))?)?(Z|[+-]\d\d:?\d\d)$/u,
];

const pad = (value: number, length = 2) => String(value).padStart(length, '0');
const monthNames = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

/** Date.UTC would take the years 0 to 99 for 1900 to 1999. */
function utc(year: number, month: number, day: number, hour = 0, minute = 0, second = 0): number {
  const date = new Date(0);
  date.setUTCFullYear(year, month, day);
  date.setUTCHours(hour, minute, second);
  return date.getTime();
}
const minimumTime = utc(0, 0, 1);
const maximumTime = utc(9999, 11, 31, 23, 59, 59);

/** A point in time, with the offset it was written with and as much precision. */
export class Timestamp {
  private constructor(
    /** Whole seconds since the epoch. */
    readonly seconds: number,
    /** The digits after the point. */
    readonly fraction: string,
    /** Minutes east of UTC. */
    readonly offset: number,
    readonly precision: TimestampPrecision,
  ) {}

  /** Undefined if there is no such time between the years 0 and 9999. */
  static of(seconds: number, fraction = '', offset = 0, precision: TimestampPrecision = 'second'): Timestamp | undefined {
    const local = (seconds + offset * 60) * 1000;
    return Number.isInteger(seconds) && local >= minimumTime && local <= maximumTime ? new Timestamp(seconds, fraction, offset, precision) : undefined;
  }

  static parse(text: string): Timestamp | undefined {
    const index = patterns.findIndex((pattern) => pattern.test(text));
    const match = patterns[index]?.exec(text);
    if (!match || text.length > 64) return;
    const [year, month = 1, day = 1, hour = 0, minute = 0, second = 0] = match.slice(1, 7).map((part) => part === undefined ? undefined : Number(part));
    if (month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) return;
    const local = utc(year!, month - 1, day, hour, minute, second);
    if (new Date(local).getUTCDate() !== day) return;
    const zone = match[8];
    const offset = zone === undefined || zone === 'Z' ? 0 : (zone.startsWith('-') ? -1 : 1) * (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(-2)));
    if (Math.abs(offset) >= 1440) return;
    const precision = index < 3 ? precisions[index]! : match[6] === undefined ? 'minute' : 'second';
    return Timestamp.of(local / 1000 - offset * 60, match[7] ?? '', offset, precision);
  }

  static now(): Timestamp {
    const now = Date.now();
    return Timestamp.of(Math.floor(now / 1000), pad(now % 1000, 3))!;
  }

  /** From a number of units since the epoch, of which there are 10^digits in a second. */
  static fromUnits(units: bigint, digits: number): Timestamp | undefined {
    const perSecond = 10n ** BigInt(digits);
    const rest = (units % perSecond + perSecond) % perSecond;
    return Timestamp.of(Number((units - rest) / perSecond), digits ? rest.toString().padStart(digits, '0') : '');
  }

  /** The time on the clock where it was written, as if that were UTC. */
  private get local(): Date { return new Date((this.seconds + this.offset * 60) * 1000); }

  compare(other: Timestamp): number {
    if (this.seconds !== other.seconds) return this.seconds < other.seconds ? -1 : 1;
    const length = Math.max(this.fraction.length, other.fraction.length);
    const [a, b] = [this.fraction.padEnd(length, '0'), other.fraction.padEnd(length, '0')];
    return a < b ? -1 : a > b ? 1 : 0;
  }

  part(name: ExtractPart): number {
    switch (name) {
      case 'year': return this.local.getUTCFullYear();
      case 'month': return this.local.getUTCMonth() + 1;
      case 'day': return this.local.getUTCDate();
      case 'hour': return this.local.getUTCHours();
      case 'minute': return this.local.getUTCMinutes();
      case 'second': return this.local.getUTCSeconds();
      case 'timezone_hour': return Math.trunc(this.offset / 60);
      case 'timezone_minute': return this.offset % 60;
    }
  }

  plus(part: DatePart, quantity: number): Timestamp | undefined {
    const wanted = part === 'hour' ? 'minute' : part;
    const precision = precisions[Math.max(precisions.indexOf(wanted), precisions.indexOf(this.precision))]!;
    if (part !== 'year' && part !== 'month') {
      const unit = { day: 86_400, hour: 3600, minute: 60, second: 1 }[part];
      return Timestamp.of(this.seconds + quantity * unit, this.fraction, this.offset, precision);
    }
    const local = this.local;
    const months = local.getUTCFullYear() * 12 + local.getUTCMonth() + quantity * (part === 'year' ? 12 : 1);
    if (!Number.isSafeInteger(months)) return;
    const [year, month] = [Math.floor(months / 12), (months % 12 + 12) % 12];
    if (year < 0 || year > 9999) return;
    // The last day of a month may not exist in another.
    const day = Math.min(local.getUTCDate(), new Date(utc(year, month + 1, 0)).getUTCDate());
    const moved = utc(year, month, day, local.getUTCHours(), local.getUTCMinutes(), local.getUTCSeconds());
    return Timestamp.of(moved / 1000 - this.offset * 60, this.fraction, this.offset, precision);
  }

  /** How many whole units of time pass until another time. */
  until(other: Timestamp, part: DatePart): number {
    if (this.compare(other) > 0) return -other.until(this, part) || 0;
    if (part !== 'year' && part !== 'month') {
      const borrow = other.fraction.padEnd(this.fraction.length, '0') < this.fraction.padEnd(other.fraction.length, '0') ? 1 : 0;
      return Math.floor((other.seconds - this.seconds - borrow) / { day: 86_400, hour: 3600, minute: 60, second: 1 }[part]);
    }
    const [from, to] = [new Date(this.seconds * 1000), new Date(other.seconds * 1000)];
    let months = (to.getUTCFullYear() - from.getUTCFullYear()) * 12 + to.getUTCMonth() - from.getUTCMonth();
    const start = Timestamp.of(this.seconds, this.fraction)!;
    const reached = start.plus('month', months);
    if (reached && reached.compare(other) > 0) months -= 1;
    return part === 'year' ? Math.floor(months / 12) : months;
  }

  private zone(colon: boolean, minutes = true): string {
    const size = Math.abs(this.offset);
    return `${this.offset < 0 ? '-' : '+'}${pad(Math.floor(size / 60))}${minutes ? (colon ? ':' : '') + pad(size % 60) : ''}`;
  }

  /** Writes the time like the pattern. Undefined if the pattern has a letter without a meaning. */
  format(pattern: string): string | undefined {
    let valid = true;
    const text = pattern.replace(/'((?:[^']|'')*)'|([A-Za-z])\2*|'/gu, (run: string, quoted: string | undefined, letter: string | undefined) => {
      if (quoted !== undefined) return quoted.replaceAll("''", "'") || "'";
      const value = letter === undefined ? undefined : this.formatted(letter, run.length);
      if (value === undefined) valid = false;
      return value ?? '';
    });
    return valid ? text : undefined;
  }

  private formatted(letter: string, count: number): string | undefined {
    const number = (value: number) => count <= 2 ? pad(value, count) : undefined;
    const hour = this.part('hour');
    switch (letter) {
      case 'y': return count === 1 ? String(this.part('year')) : count === 2 ? pad(this.part('year') % 100) : count === 4 ? pad(this.part('year'), 4) : undefined;
      case 'M': {
        const month = this.part('month');
        const name = monthNames[month - 1]!;
        return count <= 2 ? pad(month, count) : count === 3 ? name.slice(0, 3) : count === 4 ? name : count === 5 ? name[0] : undefined;
      }
      case 'd': return number(this.part('day'));
      case 'a': return count === 1 ? hour < 12 ? 'AM' : 'PM' : undefined;
      case 'h': return number(hour % 12 || 12);
      case 'H': return number(hour);
      case 'm': return number(this.part('minute'));
      case 's': return number(this.part('second'));
      case 'S': return count <= 9 ? this.fraction.slice(0, count).padEnd(count, '0') : undefined;
      case 'n': return count === 1 ? String(Number(this.fraction.slice(0, 9).padEnd(9, '0'))) : undefined;
      case 'X': case 'x':
        if (count > 5) return;
        if (letter === 'X' && this.offset === 0) return 'Z';
        return count === 1 ? this.zone(false, this.offset % 60 !== 0) : this.zone(count === 3 || count === 5);
      default: return;
    }
  }

  toString(): string {
    const local = this.local;
    const [year, month, day] = [pad(local.getUTCFullYear(), 4), pad(local.getUTCMonth() + 1), pad(local.getUTCDate())];
    if (this.precision === 'year') return `${year}T`;
    if (this.precision === 'month') return `${year}-${month}T`;
    if (this.precision === 'day') return `${year}-${month}-${day}`;
    const seconds = this.precision === 'second' ? `:${pad(local.getUTCSeconds())}${this.fraction ? '.' + this.fraction : ''}` : '';
    return `${year}-${month}-${day}T${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}${seconds}${this.offset ? this.zone(true) : 'Z'}`;
  }
}
