# Makes the files next to it with PyArrow and Python's own bz2, so that the readers are tested with what other programs write.
import bz2, datetime, decimal, json, pathlib, random
import pyarrow as pa
import pyarrow.parquet as pq

folder = pathlib.Path(__file__).parent
random.seed(1)
count = 300


def some(make, kind):
    return pa.array([None if random.random() < 0.15 else make(row) for row in range(count)], kind)


start = datetime.datetime(1960, 1, 1)
table = pa.table({
    'row': pa.array(range(count), pa.int32()),
    'small': some(lambda row: row % 7 - 3, pa.int8()),
    'long': some(lambda row: random.randint(-2**63, 2**63 - 1), pa.int64()),
    'unsigned': some(lambda row: random.randint(0, 2**64 - 1), pa.uint64()),
    'short': some(lambda row: random.random() * 100, pa.float32()),
    'double': some(lambda row: random.gauss(0, 1e6), pa.float64()),
    'flag': some(lambda row: random.random() < 0.3, pa.bool_()),
    'text': some(lambda row: random.choice(['', 'é😀', 'a long prefix %04d' % row]), pa.string()),
    'price': some(lambda row: decimal.Decimal(random.randint(-10**8, 10**8)).scaleb(-2), pa.decimal128(9, 2)),
    'wide': some(lambda row: decimal.Decimal(random.randint(-10**29, 10**29)).scaleb(-5), pa.decimal128(30, 5)),
    'day': some(lambda row: datetime.date(1960, 1, 1) + datetime.timedelta(days=random.randint(0, 30000)), pa.date32()),
    'time': some(lambda row: start + datetime.timedelta(microseconds=random.randint(0, 3 * 10**15)), pa.timestamp('us', tz='UTC')),
    'list': some(lambda row: [None if random.random() < 0.2 else random.randint(0, 9) for _ in range(row % 4)], pa.list_(pa.int64())),
    'lists': some(lambda row: [[str(item)] * item for item in range(row % 3)], pa.list_(pa.list_(pa.string()))),
    'nested': some(lambda row: {'x': None if row % 5 == 0 else row, 'y': {'z': [row] * (row % 3)}}, pa.struct([('x', pa.int64()), ('y', pa.struct([('z', pa.list_(pa.int64()))]))])),
    'map': some(lambda row: [('k%d' % item, item) for item in range(row % 3)], pa.map_(pa.string(), pa.int64())),
    'items': some(lambda row: [{'a': item, 'b': None if item % 2 else 'q'} for item in range(row % 4)], pa.list_(pa.struct([('a', pa.int64()), ('b', pa.string())]))),
})


def plain(name, value):
    if value is None: return None
    if isinstance(value, decimal.Decimal): return format(value, 'f')
    if isinstance(value, datetime.datetime): return value.strftime('%Y-%m-%dT%H:%M:%S.%f') + 'Z'
    if isinstance(value, datetime.date): return value.isoformat()
    if name in ('long', 'unsigned'): return str(value)
    return [{'key': key, 'value': item} for key, item in value] if name == 'map' else value


(folder / 'rows.json').write_text(json.dumps([{name: plain(name, value) for name, value in row.items()} for row in table.to_pylist()], ensure_ascii=False, separators=(',', ':')) + '\n')
encodings = {
    'row': 'DELTA_BINARY_PACKED', 'long': 'DELTA_BINARY_PACKED', 'text': 'DELTA_BYTE_ARRAY', 'short': 'BYTE_STREAM_SPLIT', 'double': 'BYTE_STREAM_SPLIT',
    'price': 'BYTE_STREAM_SPLIT', 'wide': 'DELTA_BYTE_ARRAY', 'flag': 'RLE',
}
pq.write_table(table, folder / 'snappy.parquet', compression='SNAPPY', data_page_version='1.0', row_group_size=170)
pq.write_table(table, folder / 'zstd.parquet', compression='ZSTD', data_page_version='2.0', data_page_size=400)
pq.write_table(table, folder / 'gzip.parquet', compression='GZIP', use_dictionary=False, column_encoding=encodings, data_page_version='1.0')
pq.write_table(table, folder / 'brotli.parquet', compression='BROTLI', use_dictionary=False, column_encoding={**encodings, 'text': 'DELTA_LENGTH_BYTE_ARRAY', 'long': 'BYTE_STREAM_SPLIT'}, data_page_version='2.0', use_compliant_nested_type=False)
# Times in 12 bytes, as Spark still writes them, and LZ4 without a frame.
pq.write_table(table, folder / 'int96.parquet', compression='LZ4', use_deprecated_int96_timestamps=True, row_group_size=100)
pq.write_table(pa.table({'half': pa.array([1.5], pa.float16()), 'clock': pa.array([1], pa.time32('ms')), 'a': [1]}), folder / 'unsupported.parquet')
pq.write_table(table.slice(0, 0), folder / 'empty.parquet')

# Runs of every kind, several blocks, and three files in one.
text = b''.join(b'%d,%s\n' % (row, bytes([97 + row % 26]) * (row % 300)) for row in range(2500))
(folder / 'runs.csv.bz2').write_bytes(bz2.compress(text[:200_000], 1) + bz2.compress(b'') + bz2.compress(text[200_000:], 9))
