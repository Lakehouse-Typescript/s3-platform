import { S3Error } from './errors.js';

export interface XmlNode {
  /** The element name without its namespace prefix. */
  readonly name: string;
  readonly attributes: Readonly<Record<string, string>>;
  readonly children: readonly XmlNode[];
  readonly text: string;
}

interface MutableNode {
  qualified: string;
  name: string;
  attributes: Record<string, string>;
  children: MutableNode[];
  text: string;
}

const maxDepth = 32;
const namePattern = /[A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?/uy;
const attributePattern = /\s+([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/uy;
const tagEndPattern = /\s*(\/?)>/uy;
const entities: Readonly<Record<string, string>> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

function malformed(message = 'The XML you provided was not well-formed or did not validate against our published schema'): never {
  throw new S3Error('MalformedXML', message);
}

function decodeText(value: string): string {
  if (!value.includes('&')) return value;
  return value.replace(/&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|([a-z]+));/gu, (_match, hex: string, decimal: string, name: string) => {
    if (name !== undefined) return Object.hasOwn(entities, name) ? entities[name]! : malformed();
    const point = hex === undefined ? Number(decimal) : Number.parseInt(hex, 16);
    if (point === 0 || point > 0x10ffff || point >= 0xd800 && point <= 0xdfff) return malformed();
    return String.fromCodePoint(point);
  });
}

function assertEntities(value: string): void {
  if (/&(?!(?:#x[0-9a-fA-F]{1,6}|#\d{1,7}|lt|gt|amp|quot|apos);)/u.test(value)) malformed();
}

function localName(name: string): string {
  const colon = name.indexOf(':');
  return colon < 0 ? name : name.slice(colon + 1);
}

/**
 * Parses the XML subset that S3 clients send. Document types and custom
 * entities are refused, so entity expansion attacks have nothing to expand.
 */
export function parseXml(bytes: Uint8Array, rootNames: string | readonly string[]): XmlNode {
  let source: string;
  try { source = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { return malformed(); }
  let position = 0;
  let root: MutableNode | undefined;
  const stack: MutableNode[] = [];
  const text = (value: string, raw = false) => {
    const parent = stack[stack.length - 1];
    if (!parent) { if (value.trim() !== '') malformed(); return; }
    if (!raw) assertEntities(value);
    parent.text += raw ? value : decodeText(value);
  };
  while (position < source.length) {
    const open = source.indexOf('<', position);
    if (open < 0) { text(source.slice(position)); break; }
    if (open > position) text(source.slice(position, open));
    if (source.startsWith('<!--', open)) {
      const end = source.indexOf('-->', open + 4);
      if (end < 0) malformed();
      position = end + 3;
    } else if (source.startsWith('<![CDATA[', open)) {
      const end = source.indexOf(']]>', open + 9);
      if (end < 0 || !stack.length) malformed();
      text(source.slice(open + 9, end), true);
      position = end + 3;
    } else if (source.startsWith('<?', open)) {
      const end = source.indexOf('?>', open + 2);
      if (end < 0) malformed();
      position = end + 2;
    } else if (source.startsWith('</', open)) {
      namePattern.lastIndex = open + 2;
      const name = namePattern.exec(source);
      const node = stack.pop();
      if (!name || !node || node.qualified !== name[0]) return malformed();
      tagEndPattern.lastIndex = namePattern.lastIndex;
      const end = tagEndPattern.exec(source);
      if (!end || end[1]) return malformed();
      position = tagEndPattern.lastIndex;
    } else {
      namePattern.lastIndex = open + 1;
      const name = namePattern.exec(source);
      if (!name || root && !stack.length || stack.length >= maxDepth) return malformed();
      const node: MutableNode = { qualified: name[0], name: localName(name[0]), attributes: {}, children: [], text: '' };
      let cursor = namePattern.lastIndex;
      for (;;) {
        attributePattern.lastIndex = cursor;
        const attribute = attributePattern.exec(source);
        if (!attribute) break;
        const value = attribute[2] ?? attribute[3] ?? '';
        assertEntities(value);
        if (Object.hasOwn(node.attributes, attribute[1]!)) malformed();
        node.attributes[attribute[1]!] = decodeText(value);
        cursor = attributePattern.lastIndex;
      }
      tagEndPattern.lastIndex = cursor;
      const end = tagEndPattern.exec(source);
      if (!end) return malformed();
      const parent = stack[stack.length - 1];
      if (parent) parent.children.push(node); else root = node;
      if (!end[1]) stack.push(node);
      position = tagEndPattern.lastIndex;
    }
  }
  const allowed = typeof rootNames === 'string' ? [rootNames] : rootNames;
  if (!root || stack.length || !allowed.includes(root.name)) return malformed();
  return root;
}

export function childElements(element: XmlNode, name: string): XmlNode[] {
  return element.children.filter((child) => child.name === name);
}

export function childElement(element: XmlNode, name: string): XmlNode | undefined {
  const matches = childElements(element, name);
  if (matches.length > 1) malformed();
  return matches[0];
}

export function childText(element: XmlNode, name: string, required: true): string;
export function childText(element: XmlNode, name: string, required?: false): string | undefined;
export function childText(element: XmlNode, name: string, required = false): string | undefined {
  const child = childElement(element, name);
  if (!child) return required ? malformed() : undefined;
  if (child.children.length) malformed();
  return child.text;
}

export function childInteger(element: XmlNode, name: string): number | undefined {
  const value = childText(element, name)?.trim();
  if (value === undefined) return;
  if (!/^-?\d{1,15}$/u.test(value)) malformed();
  return Number(value);
}

export function childBoolean(element: XmlNode, name: string): boolean | undefined {
  const value = childText(element, name)?.trim().toLowerCase();
  if (value === undefined) return;
  if (value !== 'true' && value !== 'false') malformed();
  return value === 'true';
}
