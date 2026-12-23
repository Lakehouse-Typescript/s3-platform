import { S3Error } from '../protocol/errors.js';

/** Significant digits of a decimal number. */
const precision = 38;
/** Exponents beyond this belong to no real data. Without a limit, a short text such as 1e999999999 could fill the memory. */
const maximumExponent = 6144;
/** Longer numbers are not even read. */
const maximumLength = 1000;

const powers: bigint[] = [1n];
function power(exponent: number): bigint {
  if (exponent > 512) return 10n ** BigInt(exponent);
  for (let index = powers.length; index <= exponent; index += 1) powers.push(powers[index - 1]! * 10n);
  return powers[exponent]!;
}

const absolute = (value: bigint) => value < 0n ? -value : value;
const digitsOf = (value: bigint) => absolute(value).toString().length;

/** Divides and rounds to the nearest integer, and halves to the even one. */
function roundedQuotient(value: bigint, divisor: bigint): bigint {
  const quotient = value / divisor;
  const twice = absolute(value % divisor) * 2n;
  if (twice < divisor || twice === divisor && quotient % 2n === 0n) return quotient;
  return quotient + (value < 0n ? -1n : 1n);
}

/** An exact number: unscaled × 10^-scale. */
export class Decimal {
  private constructor(readonly unscaled: bigint, readonly scale: number) {}

  static of(unscaled: bigint, scale = 0): Decimal {
    const excess = digitsOf(unscaled) - precision;
    let [value, places] = excess > 0 ? [roundedQuotient(unscaled, power(excess)), scale - excess] : [unscaled, scale];
    if (value === 0n) places = Math.min(Math.max(places, 0), precision);
    if (Math.abs(places) > maximumExponent) throw new S3Error('DecimalOverflow', 'A number is too large or too small');
    return new Decimal(value, places);
  }

  private aligned(other: Decimal): [bigint, bigint, number] {
    const scale = Math.max(this.scale, other.scale);
    return [this.unscaled * power(scale - this.scale), other.unscaled * power(scale - other.scale), scale];
  }

  plus(other: Decimal): Decimal { const [a, b, scale] = this.aligned(other); return Decimal.of(a + b, scale); }
  minus(other: Decimal): Decimal { const [a, b, scale] = this.aligned(other); return Decimal.of(a - b, scale); }
  times(other: Decimal): Decimal { return Decimal.of(this.unscaled * other.unscaled, this.scale + other.scale); }
  remainder(other: Decimal): Decimal { const [a, b, scale] = this.aligned(other); return Decimal.of(a % b, scale); }

  dividedBy(other: Decimal): Decimal {
    const shift = Math.max(0, precision + 1 - digitsOf(this.unscaled) + digitsOf(other.unscaled));
    const divisor = absolute(other.unscaled);
    let quotient = roundedQuotient((other.unscaled < 0n ? -this.unscaled : this.unscaled) * power(shift), divisor);
    let scale = this.scale - other.scale + shift;
    // Only as many digits as the result needs.
    const wanted = Math.max(0, this.scale - other.scale);
    while (scale > wanted && quotient % 10n === 0n) { quotient /= 10n; scale -= 1; }
    return Decimal.of(quotient, scale);
  }

  compare(other: Decimal): number {
    const [a, b] = this.aligned(other);
    return a < b ? -1 : a > b ? 1 : 0;
  }

  /** Without what comes after the point. */
  truncated(): bigint { return this.scale > 0 ? this.unscaled / power(this.scale) : this.unscaled * power(-this.scale); }
  toNumber(): number { return Number(`${this.unscaled}e${-this.scale}`); }

  toString(): string {
    const digits = absolute(this.unscaled).toString();
    const sign = this.unscaled < 0n ? '-' : '';
    if (this.scale === 0) return sign + digits;
    if (this.scale > 0 && this.scale - digits.length < 6) {
      const padded = digits.padStart(this.scale + 1, '0');
      return `${sign}${padded.slice(0, -this.scale)}.${padded.slice(-this.scale)}`;
    }
    if (this.scale < 0 && digits.length - this.scale <= precision) return sign + digits + '0'.repeat(-this.scale);
    const exponent = digits.length - 1 - this.scale;
    return `${sign}${digits[0]!}${digits.length > 1 ? '.' + digits.slice(1) : ''}E${exponent < 0 ? '' : '+'}${exponent}`;
  }
}

const numberPattern = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d{1,9}))?$/u;
const minimumInteger = -(2n ** 63n);
const maximumInteger = 2n ** 63n - 1n;

/** Integers have 64 bits. */
export const isInteger64 = (value: bigint): boolean => value >= minimumInteger && value <= maximumInteger;

/** Reads a number as it is written: as an integer if it looks like one and fits, or else as a decimal. */
export function parseNumber(text: string): bigint | Decimal | undefined {
  if (text.length > maximumLength) return;
  const match = numberPattern.exec(text);
  if (!match) return;
  const [, sign, whole = '', fraction, exponent] = match;
  if (!whole && !fraction) return;
  const digits = BigInt(whole + (fraction ?? ''));
  const value = sign === '-' ? -digits : digits;
  if (fraction === undefined && exponent === undefined && isInteger64(value)) return value;
  return Decimal.of(value, (fraction?.length ?? 0) - Number(exponent ?? 0));
}
