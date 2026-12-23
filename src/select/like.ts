import { S3Error } from '../protocol/errors.js';

const any = Symbol('any');
type Part = readonly (string | typeof any)[];

const invalid = (message: string): never => { throw new S3Error('LikeInvalidInputs', message); };

/** Cuts a pattern at its percent signs. */
function split(pattern: string, escape: string | undefined): Part[] {
  const parts: (string | typeof any)[][] = [[]];
  const characters = [...pattern];
  for (let index = 0; index < characters.length; index += 1) {
    const character = characters[index]!;
    if (character === escape) {
      const next = characters[index += 1];
      if (next !== '%' && next !== '_' && next !== escape) return invalid('In a LIKE pattern, only %, _ and the escape character itself can be escaped.');
      parts.at(-1)!.push(next);
    } else if (character === '%') parts.push([]);
    else parts.at(-1)!.push(character === '_' ? any : character);
  }
  return parts;
}

const fits = (text: readonly string[], at: number, part: Part) => at >= 0 && at + part.length <= text.length && part.every((wanted, index) => wanted === any || wanted === text[at + index]);

/** Tests texts against a LIKE pattern. Parts between percent signs are taken where they come first, so there is nothing to go back to. */
export function likeMatcher(pattern: string, escape?: string): (text: string) => boolean {
  if (escape !== undefined && [...escape].length !== 1) return invalid('The escape character of LIKE has to be a single character.');
  const parts = split(pattern, escape);
  if (parts.every((part) => !part.includes(any))) {
    const texts = parts.map((part) => part.join(''));
    const [first, last] = [texts[0]!, texts.at(-1)!];
    if (texts.length === 1) return (text) => text === first;
    const between = texts.slice(1, -1);
    return (text) => {
      if (text.length < first.length + last.length || !text.startsWith(first) || !text.endsWith(last)) return false;
      let from = first.length;
      for (const part of between) {
        const at = text.indexOf(part, from);
        if (at < 0) return false;
        from = at + part.length;
      }
      return from <= text.length - last.length;
    };
  }
  const [first, last] = [parts[0]!, parts.at(-1)!];
  return (text) => {
    const characters = [...text];
    if (parts.length === 1) return characters.length === first.length && fits(characters, 0, first);
    const end = characters.length - last.length;
    if (end < first.length || !fits(characters, 0, first) || !fits(characters, end, last)) return false;
    let from = first.length;
    for (const part of parts.slice(1, -1)) {
      while (from + part.length <= end && !fits(characters, from, part)) from += 1;
      if (from + part.length > end) return false;
      from += part.length;
    }
    return true;
  };
}
