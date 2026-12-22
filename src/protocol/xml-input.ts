import { DOMParser, type Element as XmlElement } from '@xmldom/xmldom';
import { S3Error } from './errors.js';

function malformed(): never {
  throw new S3Error('MalformedXML', 'The XML document is malformed');
}

export function parseXml(bytes: Uint8Array, rootName: string): XmlElement {
  const source = Buffer.from(bytes).toString('utf8');
  if (/<!DOCTYPE|<!ENTITY/iu.test(source)) return malformed();
  try {
    const document = new DOMParser({ onError: () => { throw new Error('Invalid XML'); } })
      .parseFromString(source, 'application/xml');
    const root = document.documentElement;
    if (!root || root.localName !== rootName) return malformed();
    return root;
  } catch {
    return malformed();
  }
}

export function childElements(element: XmlElement, name: string): XmlElement[] {
  const result: XmlElement[] = [];
  for (let node = element.firstChild; node; node = node.nextSibling) {
    if (node.nodeType === 1 && (node as XmlElement).localName === name) result.push(node as XmlElement);
  }
  return result;
}

export function childText(element: XmlElement, name: string, required = false): string | undefined {
  const matches = childElements(element, name);
  if (matches.length > 1 || required && matches.length === 0) return malformed();
  const child = matches[0];
  if (!child) return;
  for (let node = child.firstChild; node; node = node.nextSibling) {
    if (node.nodeType === 1) return malformed();
  }
  return child.textContent ?? '';
}
