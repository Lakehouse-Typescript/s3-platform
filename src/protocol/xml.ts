const special = /[&<>"'\r\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/u;

export function xmlText(value: string): string {
  if (!special.test(value)) return value;
  return value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/gu, '\uFFFD')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;')
    .replaceAll('\r', '&#13;');
}

export function xmlElement(name: string, value: string | number | boolean): string {
  return `<${name}>${typeof value === 'string' ? xmlText(value) : String(value)}</${name}>`;
}

/** An element that is left out when its value is undefined. */
export function xmlOptional(name: string, value: string | number | boolean | undefined): string {
  return value === undefined ? '' : xmlElement(name, value);
}

export function xmlWrap(name: string, contents: string): string {
  return `<${name}>${contents}</${name}>`;
}

export const s3Namespace = 'http://s3.amazonaws.com/doc/2006-03-01/';

export function xmlDocument(root: string, body: string, namespace = ''): string {
  const attribute = namespace ? ` xmlns="${namespace}"` : '';
  return `<?xml version="1.0" encoding="UTF-8"?>\n<${root}${attribute}>${body}</${root}>`;
}
