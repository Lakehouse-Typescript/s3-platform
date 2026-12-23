// Writes the WAT source of the CRCs: table driven kernels (slicing by 16), and the carry-less multiplication modulo the
// CRC polynomial that combines checksums of adjacent parts. Older engines do not inline functions, and a call for each
// byte would take most of the time, so the lookups are written out here.
//
// Memory layout
//   0      .. 32767   16 tables of 256 i64 entries for CRC-64/NVME
//   32768  .. 49151   16 tables of 256 i32 entries for CRC-32
//   49152  .. 65535   16 tables of 256 i32 entries for CRC-32C
//   65536  ..         input window
const get = (name) => `(local.get $${name})`;
const xor = (type, terms) => terms.length === 1 ? terms[0]
  : `(${type}.xor ${xor(type, terms.slice(0, Math.ceil(terms.length / 2)))} ${xor(type, terms.slice(Math.ceil(terms.length / 2)))})`;

/** Selects a byte of a value, already multiplied by the size of an entry: 8 for i64 and 4 for i32. */
function entry(type, value, byte) {
  const scale = type === 'i64' ? 3 : 2;
  const shift = byte * 8 - scale;
  const moved = shift < 0 ? `(${type}.shl ${value} (${type}.const ${scale}))` : `(${type}.shr_u ${value} (${type}.const ${shift}))`;
  return `(i32.and ${type === 'i64' ? `(i32.wrap_i64 ${moved})` : moved} (i32.const ${255 << scale}))`;
}

/** The 16 lookups for 16 bytes. The first byte needs the last table, because the most bytes follow it. */
function lookups(type, words, base) {
  const [wordBytes, tableBytes] = type === 'i64' ? [8, 2048] : [4, 1024];
  return xor(type, words.flatMap((word, index) => Array.from({ length: wordBytes }, (_, byte) => {
    const table = (15 - index * wordBytes - byte) * tableBytes;
    const address = entry(type, get(word), byte);
    return base === undefined ? `(${type}.load offset=${table} ${address})` : `(${type}.load offset=${table} (i32.add ${base} ${address}))`;
  })));
}

/** Fills the 16 tables of a polynomial. */
function tables(type, base, polynomial) {
  const scale = type === 'i64' ? 3 : 2;
  const [toIndex, fromIndex] = type === 'i64' ? [(value) => `(i32.wrap_i64 ${value})`, (value) => `(i64.extend_i32_u ${value})`] : [(value) => value, (value) => value];
  const at = (index) => `(i32.add (i32.const ${base}) (i32.shl ${index} (i32.const ${scale})))`;
  return `(local.set $i (i32.const 0))
    (loop $entry
      (local.set $v ${fromIndex(get('i'))})
      (local.set $k (i32.const 0))
      (loop $bit
        (local.set $v (${type}.xor (${type}.shr_u ${get('v')} (${type}.const 1))
          (${type}.and (${type}.const ${polynomial}) (${type}.sub (${type}.const 0) (${type}.and ${get('v')} (${type}.const 1))))))
        (br_if $bit (i32.lt_u (local.tee $k (i32.add ${get('k')} (i32.const 1))) (i32.const 8))))
      (${type}.store ${at(get('i'))} ${get('v')})
      (br_if $entry (i32.lt_u (local.tee $i (i32.add ${get('i')} (i32.const 1))) (i32.const 256))))
    (loop $next
      (local.set $v (${type}.load ${at(`(i32.sub ${get('i')} (i32.const 256))`)}))
      (${type}.store ${at(get('i'))} (${type}.xor (${type}.shr_u ${get('v')} (${type}.const 8))
        (${type}.load ${at(toIndex(`(${type}.and ${get('v')} (${type}.const 255))`))})))
      (br_if $next (i32.lt_u (local.tee $i (i32.add ${get('i')} (i32.const 1))) (i32.const 4096))))`;
}

/** Runs a step for each 16 bytes, and then one for each byte that is left. */
const overInput = (wide, single) => `(local.set $end (i32.add ${get('p')} ${get('length')}))
    (block $done (loop $wide
      (br_if $done (i32.gt_u (i32.add ${get('p')} (i32.const 16)) ${get('end')}))
      ${wide}
      (local.set $p (i32.add ${get('p')} (i32.const 16)))
      (br $wide)))
    (block $finished (loop $byte
      (br_if $finished (i32.ge_u ${get('p')} ${get('end')}))
      ${single}
      (local.set $p (i32.add ${get('p')} (i32.const 1)))
      (br $byte)))
    ${get('crc')}`;

/** The source of the module. */
export function crcSource() {
  const words = ['a', 'b', 'c', 'd'];
  return `(module
  (memory (export "memory") 5)

  (func $tables64 (local $i i32) (local $k i32) (local $v i64)
    ${tables('i64', 0, '0x9a6c9329ac4bc9b5')})
  (func $tables32 (local $i i32) (local $k i32) (local $v i32)
    ${tables('i32', 32768, '0xedb88320')}
    ${tables('i32', 49152, '0x82f63b78')})
  (func $init (call $tables64) (call $tables32))
  (start $init)

  (func (export "crc64") (param $crc i64) (param $p i32) (param $length i32) (result i64)
    (local $end i32) (local $a i64) (local $b i64)
    ${overInput(`(local.set $a (i64.xor ${get('crc')} (i64.load ${get('p')})))
      (local.set $b (i64.load offset=8 ${get('p')}))
      (local.set $crc ${lookups('i64', ['a', 'b'])})`,
    `(local.set $crc (i64.xor (i64.shr_u ${get('crc')} (i64.const 8))
        (i64.load (i32.shl (i32.wrap_i64 (i64.and (i64.xor ${get('crc')} (i64.load8_u ${get('p')})) (i64.const 255))) (i32.const 3)))))`)})

  ;; $base selects the polynomial: 32768 for CRC-32, 49152 for CRC-32C.
  (func (export "crc32") (param $base i32) (param $crc i32) (param $p i32) (param $length i32) (result i32)
    (local $end i32) ${words.map((word) => `(local $${word} i32)`).join(' ')}
    ${overInput(`(local.set $a (i32.xor ${get('crc')} (i32.load ${get('p')})))
      ${words.slice(1).map((word, index) => `(local.set $${word} (i32.load offset=${4 * index + 4} ${get('p')}))`).join('\n      ')}
      (local.set $crc ${lookups('i32', words, get('base'))})`,
    `(local.set $crc (i32.xor (i32.shr_u ${get('crc')} (i32.const 8))
        (i32.load (i32.add ${get('base')} (i32.shl (i32.and (i32.xor ${get('crc')} (i32.load8_u ${get('p')})) (i32.const 255)) (i32.const 2))))))`)})

  ;; a * b mod P over GF(2) for reflected polynomials of up to 64 bits.
  ;; $one is the reflected representation of x^0, the highest bit in use.
  (func (export "multiply") (param $a i64) (param $b i64) (param $poly i64) (param $one i64) (result i64)
    (local $product i64)
    (block $done (loop $bit
      (br_if $done (i64.eqz ${get('a')}))
      (if (i64.ne (i64.and ${get('a')} ${get('one')}) (i64.const 0))
        (then (local.set $product (i64.xor ${get('product')} ${get('b')}))))
      (local.set $a (i64.and (i64.shl ${get('a')} (i64.const 1)) (i64.or ${get('one')} (i64.sub ${get('one')} (i64.const 1)))))
      (local.set $b (i64.xor (i64.shr_u ${get('b')} (i64.const 1))
        (i64.and ${get('poly')} (i64.sub (i64.const 0) (i64.and ${get('b')} (i64.const 1))))))
      (br $bit)))
    ${get('product')})
)
`;
}
