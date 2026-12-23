// Writes Parquet files by hand, also ones that no other program would write.
export const varint = (value) => { const bytes = []; for (let rest = BigInt(value); ; rest >>= 7n) { if (rest < 128n) return Buffer.from([...bytes, Number(rest)]); bytes.push(Number(rest & 127n) | 128); } };
const signed = (value) => varint(BigInt(value) >= 0n ? BigInt(value) * 2n : -BigInt(value) * 2n - 1n);
export const integer = (value) => ({ type: 6, bytes: signed(value) });
const text = (value) => ({ type: 8, bytes: Buffer.concat([varint(Buffer.byteLength(value)), Buffer.from(value)]) });
const list = (items) => ({ type: 9, bytes: Buffer.concat([Buffer.from([0xf0 | items[0].type]), varint(items.length), ...items.map(({ bytes }) => bytes)]) });
/** A Thrift structure, given by the numbers of its fields. */
export function structure(fields) {
  let last = 0;
  const parts = Object.entries(fields).flatMap(([id, { type, bytes }]) => { const head = Buffer.from([(id - last) * 16 + type]); last = Number(id); return [head, bytes]; });
  return { type: 12, bytes: Buffer.concat([...parts, Buffer.from([0])]) };
}

/** A page of the first version, of values with the encoding for repeated numbers unless it is given. */
export const page = (count, body, { size = body.length, encoding = 0 } = {}) => Buffer.concat([
  structure({ 1: integer(0), 2: integer(size), 3: integer(body.length), 5: structure({ 1: integer(count), 2: integer(encoding), 3: integer(3), 4: integer(3) }) }).bytes, body]);
/** Numbers that are all the same, as levels or with the encoding 3. */
export const runs = (...parts) => {
  const body = Buffer.concat(parts.map(([count, value]) => Buffer.concat([varint(count * 2), Buffer.from([value])])));
  const length = Buffer.alloc(4);
  length.writeUInt32LE(body.length);
  return Buffer.concat([length, body]);
};

/** Columns have a type, a repetition, their pages, and the number of values that the file claims. */
export function parquetFile(rows, columns) {
  const parts = [Buffer.from('PAR1')];
  let position = 4;
  const chunks = columns.map(({ type, pages, values, codec = 0 }) => {
    const chunk = structure({ 3: structure({ 1: integer(type), 2: list([integer(0)]), 3: list([text('x')]), 4: integer(codec), 5: integer(values), 6: integer(0), 7: integer(pages.length), 9: integer(position) }) });
    parts.push(pages);
    position += pages.length;
    return chunk;
  });
  const schema = [structure({ 4: text('root'), 5: integer(columns.length) }), ...columns.map(({ type, repetition = 0 }, index) => structure({ 1: integer(type), 3: integer(repetition), 4: text(`c${index}`) }))];
  const footer = structure({ 1: integer(1), 2: list(schema), 3: integer(rows), 4: list([structure({ 1: list(chunks), 2: integer(100), 3: integer(rows) })]) }).bytes;
  const length = Buffer.alloc(4);
  length.writeUInt32LE(footer.length);
  return Buffer.concat([...parts, footer, length, Buffer.from('PAR1')]);
}
