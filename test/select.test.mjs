import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { after, before, test } from 'node:test';
import { crc32, gzipSync, zstdCompressSync } from 'node:zlib';
import { Metrics } from '../dist/index.js';
import { errorCode, eventually, fails, startServer, users } from './support/server.mjs';
import { integer, page, parquetFile, runs, structure } from './support/parquet.mjs';
import { sign } from './support/signer.mjs';

let s3, Bucket;
before(async () => { s3 = await startServer(); Bucket = await s3.bucket(); });
after(async () => { await s3.stop(); assert.deepEqual(s3.errors, []); });

const fixture = (name) => readFile(new URL(`fixtures/select/${name}`, import.meta.url));
const [lines, document, header, parquet] = [{ JSON: { Type: 'LINES' } }, { JSON: { Type: 'DOCUMENT' } }, { CSV: { FileHeaderInfo: 'USE' } }, { Parquet: {} }];
const json = { output: { JSON: {} } };

/** Runs a query over an object, and collects what comes back. */
async function select(Expression, Key, { input = { CSV: {} }, output = { CSV: {} }, user, in: bucket = Bucket, ...more } = {}) {
  const { Payload } = await s3.run('SelectObjectContent', { Bucket: bucket, Key, Expression, ExpressionType: 'SQL', InputSerialization: input, OutputSerialization: output, ...more }, user);
  const [records, others] = [[], []];
  for await (const event of Payload) { if (event.Records) records.push(event.Records.Payload); else others.push(event); }
  return { text: Buffer.concat(records).toString(), others, stats: others.find(({ Stats }) => Stats)?.Stats.Details };
}
let files = 0;
/** Runs a query over some data. */
const query = async (expression, data, more) => { const key = `file-${++files}`; await s3.put(Bucket, key, data); return (await select(expression, key, more)).text; };
const value = (expression) => query(`SELECT ${expression} FROM S3Object`, 'x\n');
const people = 'Name,Age,City\nAna,30,Rome\nBo,4,"New, York"\n"Ce ""x""",,Paris\n';

/** Checks a list of expressions, all in one row. */
async function values(list) {
  const row = JSON.parse(await query(`SELECT ${list.map(([expression], index) => `${expression} AS c${index}`).join(', ')} FROM S3Object`, 'x\n', json));
  list.forEach(([expression, expected], index) => { assert.deepEqual(row[`c${index}`], expected, expression); });
}

test('calculates like SQL', async () => {
  await values([
    ['1 + 2 * 3', 7], ['(1 + 2) * 3', 9], ['7 / 2', 3], ['-7 % 3', -1], ['7 / 2.0', 3.5], ['0.1 + 0.2', 0.3], ['CAST(0.1 AS FLOAT) + 0.2', 0.1 + 0.2], ['-(-3)', 3], ['5.5 % 2', 1.5],
    ['CAST(7 AS FLOAT) / 2', 3.5], ['CAST(7 AS FLOAT) * 2', 14], ['CAST(7 AS FLOAT) - 2', 5], ['CAST(7 AS FLOAT) % 4', 3], ['1 + NULL', null], ['-NULL', null], ['1.5 - 2', -0.5], ['1.5 * 2', 3],
    ['1 = 1.0', true], ['1 <> 2', true], ['1 != 1', false], ["'a' = 1", false], ["'a' <> 1", true], ["'a' < 1", null], ['2 >= 2', true], ['2 > 2', false], ["'a' <= 'b'", true], ['TRUE > FALSE', true],
    ['CAST(1 AS FLOAT) = 1', true], ['1 = NULL', null], ['NOT NULL', null], ['NOT FALSE', true], ['NULL OR TRUE', true], ['NULL OR FALSE', null], ['NULL AND FALSE', false], ['NULL AND TRUE', null],
    ['1 IN (3, 1)', true], ['1 IN (3, NULL)', null], ['1 NOT IN (3, 4)', true], ['3 BETWEEN 1 AND 3', true], ['3 NOT BETWEEN 1 AND 3', false],
    ['NULL IS NULL', true], ['MISSING IS NULL', true], ['NULL IS MISSING', false], ['MISSING IS MISSING', true], ['1 IS NOT NULL', true], ["'a' || 'b'", 'ab'], ["'a' || NULL", null],
    ["CASE WHEN 1 = 2 THEN 'a' WHEN 1 = 1 THEN 'b' END", 'b'], ["CASE 3 WHEN 1 THEN 'x' WHEN 3 THEN 'y' ELSE 'z' END", 'y'], ["CASE 3 WHEN 1 THEN 'x' ELSE 'z' END", 'z'], ['CASE WHEN FALSE THEN 1 END', null],
    ['COALESCE(1)', 1], ['COALESCE(MISSING)', null], ["COALESCE(NULL, 'string')", 'string'], ['NULLIF([1], [1])', null], ['NULLIF([1], [2])', [1]], ["[1, 'a', [2.5], MISSING]", [1, 'a', [2.5], null]], ['[]', []], ['2 IN [1, 2]', true],
    ['COALESCE(NULL, MISSING, 1)', 1], ['COALESCE(NULL, NULL)', null], ['NULLIF(1, 2)', 1], ['NULLIF(1, 1.0)', null], ["NULLIF(1, '1')", 1], ['NULLIF(NULL, 1)', null],
  ]);
  assert.equal(await value('12345678901234567890 * 10, 1.10 + 2.205, 1.0 / 3'), '123456789012345678900,3.305,0.33333333333333333333333333333333333333\n');
  for (const [expression, code] of [
    ['1 / 0', 'EvaluatorInvalidArguments'], ['1.0 % 0', 'EvaluatorInvalidArguments'], ['9223372036854775807 + 1', 'IntegerOverflow'], ["'a' + 1", 'InvalidDataType'], ['TRUE AND 1', 'InvalidDataType'],
    ['1 IN _1', 'InvalidDataType'], ["1 || 'a'", 'IncorrectSqlFunctionArgumentType'], ['_1 + 1', 'CastFailed'],
  ]) await assert.rejects(value(expression), fails(400, code), expression);
});

test('compares texts with patterns', async () => {
  const matches = [
    ['abc', 'abc', true], ['abc', 'ab', false], ['abc', 'a%', true], ['abc', '%c', true], ['abc', '%b%', true], ['abc', '%x%', false], ['aba', 'ab%ba', false], ['abcabc', 'a%b%c', true], ['abc', 'a%c%b', false],
    ['abc', 'a_c', true], ['abc', '_', false], ['abc', 'a_c%', true], ['a😀c', 'a_c', true], ['abc', '%_c', true], ['abbbc', 'a%b_%c', true], ['abc', '%_%_%_%', true], ['abc', '%_x%', false], ['ab', 'a%_%_b', false], ['ab', 'a_%b_', false],
  ];
  await values(matches.map(([text, pattern, result]) => [`'${text}' LIKE '${pattern}'`, result]));
  await values([["'a_c' LIKE 'a\\_c' ESCAPE '\\'", true], ["'abc' LIKE 'a\\_c' ESCAPE '\\'", false], ["'50%' LIKE '%!%' ESCAPE '!'", true], ["'abc' NOT LIKE 'a%'", false], ["NULL LIKE 'a'", null], ["'a' LIKE NULL", null], ["'a' LIKE 'a' ESCAPE NULL", null]]);
  for (const expression of ["'a' LIKE 'a!b' ESCAPE '!'", "'a' LIKE 'a' ESCAPE '!!'", "'a' LIKE 1"]) await assert.rejects(value(expression), fails(400, 'LikeInvalidInputs'), expression);
  // A pattern that would keep a matcher that tries everything busy forever.
  assert.equal(await query(`SELECT COUNT(*) FROM S3Object s WHERE s._1 LIKE '${'%a_'.repeat(30)}%b'`, 'a'.repeat(50_000) + '\n'), '0\n');
});

test('has the functions of the documentation', async () => {
  await values([
    ["CHAR_LENGTH('')", 0], ["LOWER('AbCdEfG!@#$')", 'abcdefg!@#$'], ["TRIM('      \\tfoobar\\t         ')", '\\tfoobar\\t'], ["TRIM(BOTH FROM '  foobar  ')", 'foobar'], ['DATE_DIFF(day, `2010-01-01T23:00`, `2010-01-02T01:00`)', 0],
    ['EXTRACT(MONTH FROM `2010T`)', 1], ['EXTRACT(HOUR FROM `2017-01-02T03:04:05+07:08`)', 3], ['EXTRACT(MINUTE FROM `2017-01-02T03:04:05+07:08`)', 4], ["TO_STRING(`1969-07-20T20:18+08:00`, 'y-MM-dd''T''H:m:ssXXXXX')", '1969-07-20T20:18:00+08:00'],
    ["TO_TIMESTAMP('2007T')", '2007T'], ["CAST('2007-04-05T14:30Z' AS TIMESTAMP)", '2007-04-05T14:30Z'], ['CAST(0.456 AS FLOAT)', 0.456], ["CHARACTER_LENGTH('a😀c')", 3], ["LOWER('AbÄ')", 'abä'], ["UPPER('abc')", 'ABC'], ['LOWER(NULL)', null],
    ["SUBSTRING('123456789', 0)", '123456789'], ["SUBSTRING('123456789', -4)", '123456789'], ["SUBSTRING('123456789', 0, 999)", '123456789'], ["SUBSTRING('123456789', 1, 5)", '12345'],
    ["SUBSTRING('123456789' FROM 8 FOR 5)", '89'], ["SUBSTRING('123456789', -1, 4)", '12'], ["SUBSTRING('a😀c' FROM 2)", '😀c'], ["SUBSTRING('abc', 9, 1)", ''],
    ["TRIM('  foobar ')", 'foobar'], ["TRIM(LEADING FROM '  foobar ')", 'foobar '], ["TRIM(TRAILING FROM '  foobar ')", '  foobar'], ["TRIM(BOTH '12' FROM '1112211foobar22211122')", 'foobar'], ["TRIM('😀' FROM '😀a😀')", 'a'], ['TRIM(NULL)', null],
    ["CAST('12' AS INT)", 12], ["CAST(1.9 AS INTEGER)", 1], ['CAST(CAST(-1.9 AS FLOAT) AS INT)', -1], ['CAST(TRUE AS INT)', 1], ["CAST(' 1.50 ' AS DECIMAL)", 1.5], ['CAST(TRUE AS DECIMAL)', 1], ['CAST(CAST(1.5 AS FLOAT) AS NUMERIC)', 1.5],
    ["CAST('1e2' AS FLOAT)", 100], ["CAST('-Infinity' AS FLOAT) < 0", true], ["CAST('nan' AS FLOAT)", null], ['CAST(FALSE AS FLOAT)', 0], ["CAST('TRUE' AS BOOL)", true], ['CAST(0 AS BOOL)', false], ['CAST(FALSE AS BOOL)', false], ['CAST(1.50 AS STRING)', '1.50'], ['CAST(NULL AS INT)', null],
    ["CAST('2017-01-01T' AS TIMESTAMP)", '2017-01-01'], ['CAST(`2017T` AS TIMESTAMP)', '2017T'],
    ['DATE_ADD(year, 5, `2010-01-01T`)', '2015-01-01'], ['DATE_ADD(month, 13, `2010T`)', '2011-02T'], ['DATE_ADD(month, 1, `2020-01-31T`)', '2020-02-29'], ['DATE_ADD(day, -1, `2017-01-10T`)', '2017-01-09'],
    ['DATE_ADD(hour, 1, `2017T`)', '2017-01-01T01:00Z'], ['DATE_ADD(minute, 1, `2017-01-02T03:04:05.006Z`)', '2017-01-02T03:05:05.006Z'], ['DATE_ADD(second, 1, `2017-01-02T03:04:05.006Z`)', '2017-01-02T03:04:06.006Z'],
    ['DATE_DIFF(year, `2010-01-01T`, `2011-01-01T`)', 1], ['DATE_DIFF(year, `2010T`, `2010-05T`)', 0], ['DATE_DIFF(month, `2011T`, `2010T`)', -12], ['DATE_DIFF(day, `2010-01-01T23:00Z`, `2010-01-02T01:00Z`)', 0], ['DATE_DIFF(day, NULL, `2010T`)', null],
    ['EXTRACT(YEAR FROM `2010-01-01T`)', 2010], ['EXTRACT(TIMEZONE_HOUR FROM `2017-01-02T03:04:05+07:08`)', 7], ['EXTRACT(TIMEZONE_MINUTE FROM `2017-01-02T03:04:05+07:08`)', 8], ['EXTRACT(DAY FROM NULL)', null],
    ["TO_STRING(`1969-07-20T20:18Z`, 'MMMM d, y')", 'July 20, 1969'], ["TO_STRING(`1969-07-20T20:18Z`, 'MMM d, yyyy')", 'Jul 20, 1969'], ["TO_STRING(`1969-07-20T20:18Z`, 'M-d-yy')", '7-20-69'], ["TO_STRING(`1969-07-20T20:18Z`, 'MM-d-y')", '07-20-1969'],
    ["TO_STRING(`1969-07-20T20:18Z`, 'MMMM d, y h:m a')", 'July 20, 1969 8:18 PM'], ["TO_STRING(`1969-07-20T20:18Z`, 'y-MM-dd''T''H:m:ssX')", '1969-07-20T20:18:00Z'], ["TO_STRING(`1969-07-20T20:18:00+08:00`, 'y-MM-dd''T''H:m:ssXXXX')", '1969-07-20T20:18:00+0800'],
    ["TO_TIMESTAMP('2007-02-23T12:14:33.079-08:00')", '2007-02-23T12:14:33.079-08:00'], ['`2007-02-23T12:00Z` = `2007-02-23T04:00-08:00`', true], ['UTCNOW() > `2026-01-01T`', true],
  ]);
  for (const [expression, code] of [
    ["CAST('x' AS INT)", 'CastFailed'], ["CAST('1.5' AS INT)", 'CastFailed'], ["CAST('x' AS DECIMAL)", 'CastFailed'], ["CAST('x' AS FLOAT)", 'CastFailed'], ["CAST('x' AS BOOL)", 'CastFailed'], ["CAST('x' AS TIMESTAMP)", 'CastFailed'], ['CAST(1 AS TIMESTAMP)', 'CastFailed'],
    ['CAST(99999999999999999999 AS INT)', 'IntegerOverflow'], ["TO_TIMESTAMP('x')", 'CastFailed'], ["TO_STRING(`2007T`, 'Q')", 'EvaluatorInvalidTimestampFormatPattern'], ['TO_STRING(1, _1)', 'IncorrectSqlFunctionArgumentType'],
    ['LOWER(1)', 'IncorrectSqlFunctionArgumentType'], ["SUBSTRING('a', 'b')", 'IncorrectSqlFunctionArgumentType'], ["SUBSTRING('a', 1, -1)", 'EvaluatorInvalidArguments'], ['DATE_ADD(year, 9000, `2010T`)', 'EvaluatorInvalidArguments'],
  ]) await assert.rejects(value(expression), fails(400, code), expression);
});

test('refuses what is no query', async () => {
  for (const [expression, code] of [
    ['', 'MissingRequiredParameter'], ['DELETE FROM S3Object', 'UnsupportedSqlOperation'], ['SELECT FROM S3Object', 'ParseEmptySelect'], ['SELECT 1', 'ParseSelectMissingFrom'], ['SELECT * FROM other', 'InvalidDataSource'], ['SELECT *, 1 FROM S3Object', 'ParseAsteriskIsNotAloneInSelectList'],
    ['SELECT * FROM S3Object, S3Object', 'MultipleDataSourcesUnsupported'], ['SELECT * FROM S3Object GROUP BY 1', 'UnsupportedSqlStructure'], ['SELECT nope(1) FROM S3Object', 'UnsupportedFunction'], ["SELECT 'a FROM S3Object", 'LexerInvalidChar'], ['SELECT ^ FROM S3Object', 'LexerInvalidChar'],
    ['SELECT `x` FROM S3Object', 'LexerInvalidIONLiteral'], ['SELECT CAST(1 AS CAT) FROM S3Object', 'ParseExpectedTypeName'], ['SELECT COUNT(*), _1 FROM S3Object', 'UnsupportedSqlStructure'], ['SELECT SUM(COUNT(*)) FROM S3Object', undefined], ['SELECT _1 FROM S3Object WHERE COUNT(*) > 1', undefined],
    [`SELECT ${'('.repeat(5000)}1${')'.repeat(5000)} FROM S3Object`, undefined], [`SELECT '${'a'.repeat(300_000)}' FROM S3Object`, 'ExpressionTooLong'], ['SELECT * FROM S3Object[*].a', 'InvalidKeyPath'], ['SELECT _1.a FROM S3Object', 'InvalidKeyPath'], ['SELECT s[1] FROM S3Object s', undefined],
    ['SELECT a FROM S3Object', 'MissingHeaderName'], ['SELECT _0 FROM S3Object', 'InvalidColumnIndex'],
  ]) await assert.rejects(query(expression, 'a,b\n'), fails(400, code), expression.slice(0, 100));
  const refuse = (more, code) => assert.rejects(query('SELECT * FROM S3Object', 'a,b\n', more), fails(400, code), JSON.stringify(more));
  await refuse({ ExpressionType: 'GraphQL' }, 'InvalidExpressionType');
  await refuse({ input: {} }, 'ObjectSerializationConflict');
  await refuse({ input: { CSV: {}, JSON: { Type: 'LINES' } } }, 'ObjectSerializationConflict');
  await refuse({ output: {} }, 'ObjectSerializationConflict');
  await refuse({ input: { JSON: {} } }, 'MissingRequiredParameter');
  await refuse({ input: { JSON: { Type: 'LINE' } } }, 'InvalidJsonType');
  await refuse({ input: { CSV: { FileHeaderInfo: 'YES' } } }, 'InvalidFileHeaderInfo');
  await refuse({ input: { CSV: { FieldDelimiter: ',,' } } }, 'InvalidRequestParameter');
  await refuse({ input: { CSV: {}, CompressionType: 'ZIP' } }, 'InvalidCompressionFormat');
  await refuse({ input: { Parquet: {}, CompressionType: 'GZIP' } }, 'InvalidRequestParameter');
  await refuse({ output: { CSV: { QuoteFields: 'NEVER' } } }, 'InvalidQuoteFields');
  await refuse({ output: { JSON: { RecordDelimiter: 'x'.repeat(17) } } }, 'InvalidRequestParameter');
  for (const ScanRange of [{}, { Start: 3, End: 1 }, { Start: 100 }]) await refuse({ ScanRange }, 'InvalidScanRange');
  await refuse({ ScanRange: { Start: 0 }, input: { CSV: {}, CompressionType: 'GZIP' } }, 'UnsupportedScanRangeInput');
  await refuse({ ScanRange: { Start: 0 }, input: { CSV: { AllowQuotedRecordDelimiter: true } } }, 'UnsupportedScanRangeInput');
  await refuse({ ScanRange: { Start: 0 }, input: document }, 'UnsupportedScanRangeInput');
  const missing = await s3.raw('POST', `/${Bucket}/a?select`, { body: '<SelectObjectContentRequest/>' });
  await s3.put(Bucket, 'a', 'a\n');
  assert.deepEqual([missing.status, errorCode(missing.text)], [400, 'InvalidRequest']);
});

test('reads CSV files', async () => {
  const use = { input: header };
  assert.equal(await query('SELECT * FROM S3Object', people, use), people.slice(people.indexOf('\n') + 1));
  assert.equal(await query('SELECT s.name, S.AGE FROM s3object s WHERE s.age > 5', people, use), 'Ana,30\n');
  assert.equal(await query('SELECT s3object."Name" FROM S3Object WHERE city LIKE \'%, Y%\'', people, use), 'Bo\n');
  assert.equal(await query('SELECT _2, _9 FROM S3Object', people, { input: { CSV: { FileHeaderInfo: 'IGNORE' } }, ...json }), '{"_2":"30"}\n{"_2":"4"}\n{"_2":""}\n');
  assert.equal(await query("SELECT COUNT(*), COUNT(age), SUM(age), AVG(age), MIN(age), MAX(age), MIN(CAST(NULLIF(age, '') AS INT)) FROM S3Object", people, use), '3,3,34,17,4,30,4\n');
  assert.equal(await query('SELECT COUNT(*), SUM(_1), AVG(_1), MAX(_1) FROM S3Object WHERE FALSE', people, json), '{"_1":0,"_2":null,"_3":null,"_4":null}\n');
  assert.equal(await query('SELECT * FROM S3Object LIMIT 1', people, { ...use, ...json }), '{"Name":"Ana","Age":"30","City":"Rome"}\n');
  assert.equal(await query('SELECT * FROM S3Object LIMIT 0', people, use), '');
  assert.equal(await query('SELECT age FROM S3Object', '', use).catch(({ name }) => name), 'MissingHeaderName');
  assert.equal(await query('SELECT * FROM S3Object', 'a,b\n', use), '');
  assert.equal(await query('SELECT COUNT(*) FROM S3Object', ''), '0\n');
  assert.equal(await query('SELECT _1 FROM S3Object WHERE _1 = TRUE OR _1 = `2020-01-01T` OR _1 IN (5, 6)', 'true\nx\n2020-01-01\n5\n7\n'), 'true\n2020-01-01\n5\n');
  // Text in double quotation marks is a string where nothing can be called so.
  assert.equal(await query('SELECT _1 FROM S3Object WHERE _1 = "b"', 'a\nb\n'), 'b\n');
  assert.equal(await query('SELECT _2 FROM S3Object', '\uFEFF#no\na,1\r\n\r\nb,2'), '1\n\n2\n');
  assert.equal(await query('SELECT _2 FROM S3Object', '#no|\'a;\'\'|\';1|b;2|', { input: { CSV: { FieldDelimiter: ';', RecordDelimiter: '|', QuoteCharacter: "'" } } }).catch(({ name }) => name), 'CSVUnescapedQuote');
  const quoted = { CSV: { FieldDelimiter: ';', RecordDelimiter: '|', QuoteCharacter: "'", AllowQuotedRecordDelimiter: true, Comments: '!' } };
  assert.equal(await query('SELECT * FROM S3Object', "!no|'a;''|';1|#b;2|", { input: quoted, output: { CSV: { QuoteFields: 'ALWAYS', FieldDelimiter: '\t', RecordDelimiter: '\r\n' } } }), '"a;\'|"\t"1"\r\n"#b"\t"2"\r\n');
  assert.equal(await query('SELECT _1, _2 FROM S3Object', '"a\\"b\\c\\\\",2\n', { input: { CSV: { QuoteEscapeCharacter: '\\' } }, output: { CSV: { QuoteEscapeCharacter: '\\', QuoteCharacter: "'", QuoteFields: 'ALWAYS' } } }), "'a\"b\\\\c\\\\','2'\n");
  await assert.rejects(query('SELECT s."name" FROM S3Object s', people, use), fails(400, 'MissingHeaderName'));
  assert.equal(await query('SELECT s."CAST" FROM S3Object s', 'CAST\n1\n', use), '1\n');
  await assert.rejects(query('SELECT s.CAST FROM S3Object s', 'CAST\n1\n', use), fails(400, 'ParseUnexpectedKeyword'));
  await assert.rejects(query('SELECT id FROM S3Object', 'id,ID\n1,2\n', use), fails(400, 'AmbiguousFieldName'));
  assert.equal(await query('SELECT "ID" FROM S3Object', 'id,ID\n1,2\n', use), '2\n');
  await assert.rejects(query('SELECT * FROM S3Object', Buffer.from([97, 255, 10])), fails(400, 'InvalidTextEncoding'));
  await assert.rejects(query('SELECT * FROM S3Object', 'a'.repeat(1_100_000)), fails(400, 'OverMaxRecordSize'));
  await assert.rejects(query(`SELECT ${Array(30).fill('_1').join(',')} FROM S3Object`, 'a'.repeat(100_000)), fails(400, 'OverMaxRecordSize'));
});

test('reads JSON', async () => {
  const rules = JSON.stringify({ Rules: [{ id: '1' }, { expr: 'y > x' }, { id: '2', expr: 'z = DEBUG' }] }, null, 2) + JSON.stringify({ created: 'June 27', modified: 'July 6' });
  const all = { input: document, ...json };
  assert.equal(await query('SELECT id FROM S3Object[*].Rules[*].id', rules, all), '{"id":"1"}\n{}\n{"id":"2"}\n{}\n');
  assert.equal(await query('SELECT id FROM S3Object[*].Rules[*].id WHERE id IS NOT MISSING', rules, all), '{"id":"1"}\n{"id":"2"}\n');
  assert.equal(await query("SELECT * FROM S3Object[*].Rules[*] r WHERE r.id = '1'", rules, all), '{"id":"1"}\n');
  assert.equal(await query('SELECT d.created, d.Rules[1].expr, d.rules[0] AS one FROM S3Object[*] d', rules, all), '{"expr":"y > x","one":{"id":"1"}}\n{"created":"June 27"}\n');
  assert.equal(await query('SELECT * FROM S3Object[*][*]', '[{"a":1},{"a":2}]', all), '{"a":1}\n{"a":2}\n');
  assert.equal(await query('SELECT * FROM S3Object[*].*', '{"x":{"a":1},"y":3}', all), '{"a":1}\n{"_1":3}\n');
  assert.equal(await query('SELECT * FROM S3Object', '[1,2] "a}\\"b" 3{"a":"]"}true', all), '{"_1":[1,2]}\n{"_1":"a}\\"b"}\n{"_1":3}\n{"a":"]"}\n{"_1":true}\n');
  const row = '{"a":1.50,"b":12345678901234567890,"c":[1,{"d":null}],"e":1e3,"f":"x\\"é"}\n\n{"a":2}\n';
  const each = { input: lines, ...json };
  assert.equal(await query('SELECT * FROM S3Object', row, each), row.replace('\n\n', '\n'));
  assert.equal(await query('SELECT s.a + 1, s.b, s.c[1].d, s.e, _1.f FROM S3Object s', row, each), '{"_1":2.50,"b":12345678901234567890,"d":null,"e":1000,"f":"x\\"é"}\n{"_1":3}\n');
  assert.equal(await query('SELECT s.c, s.a FROM S3Object s', row, { input: lines }), '"[1,{""d"":null}]",1.50\n,2\n');
  assert.equal(await query('SELECT * FROM S3Object', row, { input: lines }), '1.50,12345678901234567890,"[1,{""d"":null}]",1000,"x""é"\n2\n');
  assert.equal(await query('SELECT a FROM S3Object WHERE 2 IN b AND b = c', '{"a":1,"b":[1,2],"c":[1,2]}\n{"a":2,"b":[1],"c":[1]}\n', each), '{"a":1}\n');
  assert.equal(await query('SELECT _1 FROM S3Object', '{"_1":5}\n{"a":5}', each), '{"_1":5}\n{"_1":{"a":5}}\n');
  assert.equal(await query("SELECT COUNT(*) FROM S3Object s WHERE s.a = '1'", '{"a":1}\n{"a":"1"}', each), '{"_1":1}\n');
  await assert.rejects(query('SELECT s.a FROM S3Object s', '{"a":1,"A":2}', each), fails(400, 'AmbiguousFieldName'));
  await assert.rejects(query("SELECT MAX(a) FROM S3Object", '{"a":1}{"a":"x"}', all), fails(400, 'InvalidDataType'));
  for (const input of [lines, document]) await assert.rejects(query('SELECT * FROM S3Object', '{"a":}', { input }), fails(400, 'JSONParsingError'));
  await assert.rejects(query('SELECT * FROM S3Object', `{"a":"${'x'.repeat(1_100_000)}"}`, { input: lines }), fails(400, 'OverMaxRecordSize'));
  await assert.rejects(query('SELECT COUNT(*) FROM S3Object', `"${'x'.repeat(17 * 1024 ** 2)}"`, { input: document }), fails(400, 'OverMaxRecordSize'));
  await assert.rejects(query('SELECT * FROM S3Object', '['.repeat(400_000) + ']'.repeat(400_000), { input: document }), fails(400, 'OverMaxRecordSize'));
});

test('takes values that lie across the pieces in which a file is read', async () => {
  const text = Array.from({ length: 60_000 }, (_, index) => JSON.stringify({ i: index, 't"\\': 'é'.repeat(index % 40) + '\\"' }));
  const sum = 60_000 * 59_999 / 2;
  for (const [input, separator] of [[document, ''], [lines, '\n']]) assert.equal(await query('SELECT SUM(i), COUNT(*) FROM S3Object', text.join(separator), { input }), `${sum},60000\n`);
  const csv = text.map((line, index) => `${index},"${line.replaceAll('"', '""')}\n"`).join('\n');
  const input = { CSV: { AllowQuotedRecordDelimiter: true } };
  assert.equal(await query("SELECT SUM(_1), COUNT(*) FROM S3Object WHERE _2 LIKE '{%}\n'", csv, { input }), `${sum},60000\n`);
});

test('unpacks GZIP and BZIP2', async () => {
  const plain = people.repeat(1000);
  const packed = (CompressionType) => ({ input: { CSV: {}, CompressionType } });
  assert.equal(await query('SELECT COUNT(*) FROM S3Object', gzipSync(plain), packed('GZIP')), '4000\n');
  assert.equal(await query('SELECT COUNT(*) FROM S3Object', Buffer.concat([gzipSync('a\n'), gzipSync('b\n')]), packed('GZIP')), '2\n');
  const bytes = await fixture('runs.csv.bz2');
  assert.equal(await query('SELECT * FROM S3Object', bytes, packed('BZIP2')), Array.from({ length: 2500 }, (_, row) => `${row},${String.fromCharCode(97 + row % 26).repeat(row % 300)}\n`).join(''));
  const damaged = Buffer.from(bytes);
  damaged[5000] ^= 1;
  const refuse = (data, type, code) => assert.rejects(query('SELECT COUNT(*) FROM S3Object', data, packed(type)), fails(400, code));
  await refuse(damaged, 'BZIP2', 'InvalidCompressionFormat');
  await refuse(bytes.subarray(0, 5000), 'BZIP2', 'InvalidCompressionFormat');
  await refuse(plain, 'BZIP2', 'InvalidCompressionFormat');
  await refuse(plain, 'GZIP', 'InvalidCompressionFormat');
  await refuse(gzipSync(plain).subarray(0, 100), 'GZIP', 'TruncatedInput');
});

test('reads Parquet files of other programs', async () => {
  const rows = JSON.parse(await fixture('rows.json'));
  // JavaScript would round the largest numbers.
  const parse = (text) => JSON.parse(text, (name, item, { source }) => ['long', 'unsigned'].includes(name) && item !== null ? source : item);
  for (const name of ['snappy', 'zstd', 'gzip', 'brotli', 'int96']) {
    await s3.put(Bucket, name, await fixture(`${name}.parquet`));
    const { text } = await select('SELECT * FROM S3Object', name, { input: parquet, ...json });
    const result = text.trimEnd().split('\n').map(parse);
    assert.equal(result.length, rows.length);
    result.forEach((row, index) => {
      const expected = { ...rows[index] };
      if (row.short !== null) row.short = Math.fround(row.short);
      for (const column of ['price', 'wide']) if (expected[column] !== null) expected[column] = Number(expected[column]);
      // Times in 12 bytes have nanoseconds.
      if (name === 'int96' && expected.time !== null) expected.time = expected.time.replace('Z', '000Z');
      assert.deepEqual(row, expected, `${name} ${index}`);
    });
  }
  assert.equal((await select('SELECT COUNT(*) FROM S3Object s WHERE s."time" < `1970-01-01T00:00:00Z`', 'int96', { input: parquet })).text,
    `${rows.filter(({ time }) => time !== null && time < '1970').length}\n`);
  const run = async (expression, key = 'snappy', more = {}) => (await select(expression, key, { input: parquet, ...more })).text;
  assert.equal(await run('SELECT COUNT(*), SUM(row), MAX(s."day") > `2000T` FROM S3Object s'), '300,44850,true\n');
  assert.equal(await run('SELECT s.nested.y.z[1], _1 FROM S3Object s WHERE s.nested.x = 299'), rows[299].nested ? `${rows[299].nested.y.z[1] ?? ''},299\n` : '');
  assert.equal(await run('SELECT COUNT(*) FROM S3Object[*].items[*] i WHERE i.a = 1'), `${rows.filter(({ items }) => items?.length > 1).length}\n`);
  assert.equal(await run('SELECT ROW FROM S3Object LIMIT 2'), '0\n1\n');
  const { stats } = await select('SELECT row FROM S3Object', 'snappy', { input: parquet });
  assert.ok(stats.BytesScanned < 10_000, `reads only the column that it needs, not ${stats.BytesScanned} bytes`);
  const { length } = await fixture('snappy.parquet');
  const middle = Math.floor(length / 4);
  const parts = await Promise.all([{ Start: 0, End: middle }, { Start: middle + 1, End: length }].map((ScanRange) => run('SELECT COUNT(*) FROM S3Object', 'snappy', { ScanRange })));
  assert.deepEqual(parts, ['170\n', '130\n']);
  assert.equal(await query('SELECT * FROM S3Object', await fixture('empty.parquet'), { input: parquet }), '');
  const unsupported = await fixture('unsupported.parquet');
  assert.equal(await query('SELECT a FROM S3Object', unsupported, { input: parquet }), '1\n');
  for (const column of ['half', 'clock']) await assert.rejects(query(`SELECT "${column}" FROM S3Object`, unsupported, { input: parquet }), fails(400, 'UnsupportedParquetType'));
  await assert.rejects(run('SELECT nope FROM S3Object'), fails(400, 'EvaluatorBindingDoesNotExist'));
});

test('reads what Spark writes, which PyArrow cannot', async () => {
  // LZ4 of Hadoop with a block in chunks and an empty block at the end of a page, and times in 12 bytes.
  await s3.put(Bucket, 'spark', await fixture('spark.parquet'));
  const { text } = await select('SELECT * FROM S3Object', 'spark', { input: parquet, ...json });
  const rows = text.trimEnd().split('\n').map((line) => JSON.parse(line));
  assert.equal(rows.length, 4600);
  rows.forEach((row, id) => assert.deepEqual(row, {
    row: id,
    text: id % 11 === 5 ? null : `${String(id).padStart(5, '0')} ${'ab'.repeat(id % 200)}`,
    time: id % 40 === 3 ? new Date((id * 86399 - 1e9) * 1000).toISOString().replace('Z', '000000Z') : null,
  }, `row ${id}`));
});

test('reads LZ4 in a block, and in blocks after their sizes as Hadoop writes them', async () => {
  // Eight times the number 7: four bytes, and then a copy of them that overlaps itself.
  const block = Buffer.from([0x4f, 7, 0, 0, 0, 4, 0, 9]);
  const sizes = (...numbers) => Buffer.concat(numbers.map((number) => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(number); return bytes; }));
  const sum = (codec, body, size = 32) => query('SELECT SUM(c0) FROM S3Object', parquetFile(8, [{ type: 1, pages: page(8, body, { size }), values: 8, codec }]), { input: parquet });
  assert.equal(await sum(7, block), '56\n');
  assert.equal(await sum(5, Buffer.concat([sizes(32, block.length), block])), '56\n');
  const half = Buffer.from([0x48, 7, 0, 0, 0, 4, 0]);
  assert.equal(await sum(5, Buffer.concat([sizes(16, half.length), half, sizes(16, half.length), half])), '56\n');
  // Hadoop writes a large block in chunks, after one size of the whole, and then an empty block that ends the stream.
  assert.equal(await sum(5, Buffer.concat([sizes(32, half.length), half, sizes(half.length), half])), '56\n');
  assert.equal(await sum(5, Buffer.concat([sizes(32, half.length), half, sizes(half.length), half, sizes(0)])), '56\n');
  // Arrow also writes a plain block for this codec.
  assert.equal(await sum(5, block), '56\n');
  // Literals only, with a length that goes on in the next byte.
  assert.equal(await sum(7, Buffer.concat([Buffer.from([0xf0, 17]), ...Array(8).fill(Buffer.from([7, 0, 0, 0]))])), '56\n');
  for (const [codec, body, size] of [
    [7, Buffer.from([0x4f, 7, 0, 0, 0, 0, 0, 9])], [7, Buffer.from([0x4f, 7, 0, 0, 0, 5, 0, 9])], [7, block, 31], [7, block, 33], [7, block.subarray(0, 6)], [7, Buffer.from([0xf0])],
    [5, Buffer.concat([sizes(32, 9), block])], [5, Buffer.concat([sizes(31, block.length), block])], [5, Buffer.concat([sizes(0, 0, 32, block.length), block])],
    [5, Buffer.concat([sizes(32, block.length), block, sizes(0, 0)])], [5, Buffer.concat([sizes(32, block.length), block, sizes(0), Buffer.from([0])])], [5, Buffer.concat([sizes(32, block.length), block, Buffer.from([0, 0])])],
    // A chunk cannot copy from the one before it.
    [5, Buffer.concat([sizes(32, half.length), half, sizes(3), Buffer.from([0x0c, 4, 0])])], [5, Buffer.concat([sizes(32, half.length), half, sizes(0)])],
  ]) await assert.rejects(sum(codec, body, size), fails(400, 'ParquetParsingError'), `${codec} ${body.toString('hex')} ${size}`);
  await assert.rejects(sum(3, block), fails(400, 'ParquetUnsupportedCompressionCodec'));
});

test('refuses damaged Parquet files', async () => {
  const bytes = await fixture('snappy.parquet');
  const refuse = (data) => assert.rejects(query('SELECT * FROM S3Object', data, { input: parquet }), fails(400, 'ParquetParsingError'));
  for (const data of [people, 'PAR1', bytes.subarray(0, -1), Buffer.concat([Buffer.from('PAR1'), Buffer.from([255, 255, 0, 0]), Buffer.from('PAR1')]), Buffer.concat([bytes.subarray(0, -4), Buffer.from('PARE')])]) await refuse(data);
  let seed = 7;
  const random = (limit) => (seed = seed * 48271 % 2147483647) % limit;
  const known = /^(?:ParquetParsingError|InvalidTextEncoding|UnsupportedParquetType|ParquetUnsupportedCompressionCodec|OverMaxParquetBlockSize|OverMaxRecordSize)$/u;
  // The other files have LZ4 and times in 12 bytes.
  for (const file of [bytes, await fixture('int96.parquet'), await fixture('spark.parquet')]) {
    for (let round = 0; round < 60; round += 1) {
      const damaged = Buffer.from(file);
      for (let change = 0; change < 3; change += 1) damaged[random(damaged.length - 8)] = random(256);
      await query('SELECT * FROM S3Object', damaged, { input: parquet }).catch(({ name }) => { assert.match(name, known); });
    }
  }
});

test('small Parquet files cannot claim much memory or time', async () => {
  const run = (expression, file) => query(expression, file, { input: parquet });
  const one = Buffer.from([1, 0, 0, 0]);
  assert.equal(await run('SELECT c0 FROM S3Object', parquetFile(1, [{ type: 1, pages: page(1, one), values: 1 }])), '1\n');

  // A page with nothing but nulls has no data that could be compressed.
  const nulls = runs([3, 0]).subarray(4);
  const empty = Buffer.concat([structure({ 1: integer(3), 2: integer(nulls.length), 3: integer(nulls.length), 8: structure({ 1: integer(3), 2: integer(3), 3: integer(3), 4: integer(0), 5: integer(nulls.length), 6: integer(0) }) }).bytes, nulls]);
  for (const codec of [0, 1, 2, 6]) assert.equal(await run('SELECT COUNT(*), COUNT(s.c0) FROM S3Object s', parquetFile(3, [{ type: 1, repetition: 1, codec, pages: empty, values: 3 }])), '3,0\n');

  // A query that takes long fails after its answer has begun, so there is not always a status.
  // More rows than there are values, and more values than pages could hold.
  for (const values of [0, 1, 2 ** 50]) await assert.rejects(run('SELECT COUNT(*) FROM S3Object', parquetFile(2 ** 50, [{ type: 1, pages: page(1, one), values }])), { name: 'ParquetParsingError' });

  // One list with very many elements.
  const items = (count, first) => page(count, Buffer.concat([runs(...first ? [[1, 0], [count - 1, 1]] : [[count, 1]]), runs([count, 1]), runs([count, 1])]), { encoding: 3 });
  const listOf = (count, times) => parquetFile(1, [{ type: 0, repetition: 2, pages: Buffer.concat(Array.from({ length: times }, (_, index) => items(count, !index))), values: count * times }]);
  assert.equal(await run('SELECT COUNT(*) FROM S3Object[*].c0[*]', listOf(1000, 3)), '3000\n');
  await assert.rejects(run('SELECT COUNT(s.c0) FROM S3Object s', listOf(2 ** 20, 40)), { name: 'OverMaxRecordSize' });

  // Levels with a length below zero would make room for more data than was announced.
  const size = 100 * 1024 ** 2;
  const body = zstdCompressSync(Buffer.alloc(size));
  const second = (levels, full) => Buffer.concat([structure({ 1: integer(3), 2: integer(full), 3: integer(body.length), 8: structure({ 1: integer(1), 2: integer(0), 3: integer(1), 4: integer(0), 5: integer(levels), 6: integer(0) }) }).bytes, body]);
  await assert.rejects(run('SELECT * FROM S3Object', parquetFile(1, [{ type: 6, codec: 6, pages: second(-size, 0), values: 1 }])), { name: 'ParquetParsingError' });
  await assert.rejects(run('SELECT * FROM S3Object', parquetFile(1, Array.from({ length: 6 }, () => ({ type: 6, codec: 6, pages: second(0, size), values: 1 })))), { name: 'OverMaxRecordSize' });
});

test('splits files into ranges without losing or repeating a record', async () => {
  const text = `id,text\r\n${Array.from({ length: 500 }, (_, index) => `${index},${'é'.repeat(index % 13)}\r\n`).join('')}`;
  const bytes = Buffer.from(text);
  const ends = [0, 1, 7, 8, 9, 10, 40, 2000, 2001, 2002, 2003, 3000, bytes.length + 50];
  for (const [input, key] of [[{ CSV: { FileHeaderInfo: 'USE' } }, 'crlf-use'], [{ CSV: { FileHeaderInfo: 'IGNORE', RecordDelimiter: '\r\n' } }, 'crlf']]) {
    await s3.put(Bucket, key, bytes);
    let result = '';
    for (const [index, end] of ends.entries()) result += (await select('SELECT * FROM S3Object', key, { input, ScanRange: { Start: index ? ends[index - 1] + 1 : 0, End: end }, output: { CSV: { RecordDelimiter: '\r\n' } } })).text;
    assert.equal(result, text.slice(text.indexOf('\n') + 1));
  }
  const last = async (End, input = header) => (await select('SELECT id FROM S3Object', 'crlf-use', { input, ScanRange: { End } })).text;
  assert.equal(await last(30), '498\n499\n');
  assert.equal(await last(1), '');
  assert.equal((await last(99_999)).split('\n').length, 501);
  assert.equal(await query('SELECT * FROM S3Object', '{"a":1}\n{"a":2}\n{"a":3}', { input: lines, ScanRange: { Start: 8, End: 8 }, ...json }), '{"a":2}\n');
});

test('streams events that clients can check', async () => {
  await s3.put(Bucket, 'big', '0123456789,abcdefghij\n'.repeat(100_000));
  const { text, stats, others } = await select('SELECT _1 FROM S3Object', 'big', { RequestProgress: { Enabled: true } });
  assert.deepEqual([text.length, stats], [1_100_000, { BytesScanned: 2_200_000, BytesProcessed: 2_200_000, BytesReturned: 1_100_000 }]);
  assert.deepEqual(others.map((event) => Object.keys(event)[0]).slice(-3), ['Progress', 'Stats', 'End']);
  const packed = gzipSync('a\n'.repeat(1000));
  await s3.put(Bucket, 'packed', packed);
  assert.deepEqual((await select('SELECT COUNT(*) FROM S3Object', 'packed', { input: { CSV: {}, CompressionType: 'GZIP' } })).stats, { BytesScanned: packed.length, BytesProcessed: 2000, BytesReturned: 5 });

  const body = '<SelectObjectContentRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Expression>SELECT 100 / (_1 - 80000) FROM S3Object</Expression><ExpressionType>SQL</ExpressionType>' +
    '<InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>';
  await s3.put(Bucket, 'numbers', Array.from({ length: 90_000 }, (_, index) => `${index}\n`).join(''));
  const { status, bytes } = await s3.raw('POST', `/${Bucket}/numbers?select&select-type=2`, { body });
  assert.equal(status, 200);
  const messages = [];
  for (let position = 0; position < bytes.length;) {
    const [length, headerLength] = [bytes.readUInt32BE(position), bytes.readUInt32BE(position + 4)];
    const message = bytes.subarray(position, position += length);
    assert.deepEqual([crc32(message.subarray(0, 8)), crc32(message.subarray(0, -4))], [message.readUInt32BE(8), message.readUInt32BE(length - 4)]);
    messages.push(message.toString('latin1', 12, 12 + headerLength));
  }
  assert.match(messages[0], /:event-type.*Records.*:content-type.*application\/octet-stream/su);
  assert.match(messages.at(-1), /:message-type.*error.*:error-code.*EvaluatorInvalidArguments.*:error-message.*divided by zero/su);
  const { records } = s3;
  await eventually(() => {
    const record = records.findLast(({ key, operation }) => key === 'numbers' && operation === 'SelectObjectContent');
    assert.deepEqual([record.status, record.errorCode, record.bytesSent], [200, 'EvaluatorInvalidArguments', bytes.length]);
  });
  const metrics = new Metrics();
  metrics.record({ ...records.findLast(({ operation }) => operation === 'SelectObjectContent'), metricsFilters: ['all'] });
  assert.match(await metrics.render(), /filter="all",type="Select"/u);
});

test('asks for the right to read, and for the key', async () => {
  await s3.put(Bucket, 'private', people);
  const run = (user, more) => select('SELECT COUNT(*) FROM S3Object', 'private', { user, ...more });
  assert.equal((await run('reader')).text, '4\n');
  await assert.rejects(run('nobody'), fails(403, 'AccessDenied'));
  await s3.run('PutBucketPolicy', { Bucket, Policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: `arn:aws:s3:::${Bucket}/*` }] }) }).catch(() => {});
  const anonymous = await s3.raw('POST', `/${Bucket}/private?select&select-type=2`, { user: null, body: '<SelectObjectContentRequest/>' });
  assert.deepEqual([anonymous.status, errorCode(anonymous.text)], [403, 'AccessDenied']);
  await assert.rejects(select('SELECT * FROM S3Object', 'nothing'), fails(404, 'NoSuchKey'));
  const key = randomBytes(32);
  const customer = { SSECustomerAlgorithm: 'AES256', SSECustomerKey: key.toString('base64'), SSECustomerKeyMD5: createHash('md5').update(key).digest('base64') };
  const secret = await startServer({ allowInsecureCustomerKeys: true });
  try {
    const bucket = await secret.bucket();
    const { status } = await secret.raw('PUT', `/${bucket}/secret`, { body: people, headers: Object.fromEntries([['algorithm', 'AES256'], ['key', customer.SSECustomerKey], ['key-md5', customer.SSECustomerKeyMD5]].map(([name, item]) => ['x-amz-server-side-encryption-customer-' + name, item])) });
    assert.equal(status, 200);
    const input = { Bucket: bucket, Key: 'secret', Expression: 'SELECT COUNT(*) FROM S3Object', ExpressionType: 'SQL', InputSerialization: { CSV: {} }, OutputSerialization: { CSV: {} } };
    await assert.rejects(secret.run('SelectObjectContent', input), fails(400, 'InvalidRequest'));
    const body = `<SelectObjectContentRequest><Expression>${input.Expression}</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>`;
    const headers = Object.fromEntries([['algorithm', 'AES256'], ['key', customer.SSECustomerKey], ['key-md5', customer.SSECustomerKeyMD5]].map(([name, item]) => ['x-amz-server-side-encryption-customer-' + name, item]));
    const { text } = await secret.raw('POST', `/${bucket}/secret?select&select-type=2`, { body, headers });
    assert.match(text, /octet-stream4\n/u);
  } finally { await secret.stop(); }
  await s3.put(Bucket, 'cold', people, { StorageClass: 'GLACIER' });
  await assert.rejects(select('SELECT * FROM S3Object', 'cold'), fails(403, 'InvalidObjectState'));
});

test('stops when the client leaves, and serves many queries in turn', async () => {
  await s3.put(Bucket, 'endless', 'some text that is long enough,and more of it\n'.repeat(150_000));
  const body = '<SelectObjectContentRequest><Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>';
  const path = `/${Bucket}/endless?select&select-type=2`;
  const leave = async () => {
    const { headers } = sign({ method: 'POST', path, headers: { host: `127.0.0.1:${s3.port}` }, body, credentials: users.owner });
    const request = httpRequest({ port: s3.port, host: '127.0.0.1', method: 'POST', path, headers: { ...headers, 'content-length': body.length } });
    request.on('error', () => {});
    request.end(body);
    const [response] = await once(request, 'response');
    response.on('error', () => {});
    await once(response, 'data');
    request.destroy();
  };
  await Promise.all(Array.from({ length: 12 }, leave));
  const counts = await Promise.all(Array.from({ length: 30 }, () => select('SELECT COUNT(*) FROM S3Object', 'endless')));
  assert.ok(counts.every(({ text }) => text === '150000\n'));
  const many = await Promise.all(Array.from({ length: 150 }, () => s3.raw('POST', path, { body: body.replace('*', 'COUNT(*)') })));
  const refused = many.filter(({ status }) => status !== 200);
  assert.ok(refused.length > 0 && refused.length < 50 && refused.every(({ status, text }) => status === 503 && errorCode(text) === 'Busy'), refused[0]?.text);
});
