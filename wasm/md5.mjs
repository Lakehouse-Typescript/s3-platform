// Writes the WAT source of MD5. All 64 steps are unrolled, once for a single digest, and once for four digests of
// different data at the same time, which takes little longer than one.
const constants = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) | 0);
const shifts = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
const wordOf = (i) => i < 16 ? i : i < 32 ? (5 * i + 1) % 16 : i < 48 ? (3 * i + 5) % 16 : (7 * i) % 16;
const names = ['a', 'b', 'c', 'd'];
const get = (name) => `(local.get $${name})`;

function scalarStep(i) {
  const [A, B, C, D] = [0, 1, 2, 3].map((k) => get(names[(k + 64 - i) % 4]));
  const target = names[(64 - i) % 4];
  const base = `(i32.add ${A} (i32.add (i32.load offset=${wordOf(i) * 4} (local.get $p)) (i32.const ${constants[i]})))`;
  let sum;
  if (i < 16) sum = `(i32.add ${base} (i32.xor ${D} (i32.and ${B} (i32.xor ${C} ${D}))))`;
  else if (i < 32) sum = `(i32.add (i32.add ${base} (i32.and ${C} (i32.xor ${D} (i32.const -1)))) (i32.and ${B} ${D}))`;
  else if (i < 48) sum = `(i32.add ${base} (i32.xor ${B} (i32.xor ${C} ${D})))`;
  else sum = `(i32.add ${base} (i32.xor ${C} (i32.or ${B} (i32.xor ${D} (i32.const -1)))))`;
  return `(local.set $${target} (i32.add ${B} (i32.rotl ${sum} (i32.const ${shifts[Math.floor(i / 16)][i % 4]}))))`;
}

function vectorStep(i) {
  const [A, B, C, D] = [0, 1, 2, 3].map((k) => get(names[(k + 64 - i) % 4]));
  const target = names[(64 - i) % 4];
  let f;
  if (i < 16) f = `(v128.bitselect ${C} ${D} ${B})`;
  else if (i < 32) f = `(v128.bitselect ${B} ${C} ${D})`;
  else if (i < 48) f = `(v128.xor ${B} (v128.xor ${C} ${D}))`;
  else f = `(v128.xor ${C} (v128.or ${B} (v128.not ${D})))`;
  const s = shifts[Math.floor(i / 16)][i % 4];
  return `(local.set $t (i32x4.add (i32x4.add ${A} (i32x4.add ${get('m' + wordOf(i))} (i32x4.splat (i32.const ${constants[i]})))) ${f}))
(local.set $${target} (i32x4.add ${B} (v128.or (i32x4.shl (local.get $t) (i32.const ${s})) (i32x4.shr_u (local.get $t) (i32.const ${32 - s})))))`;
}

const all = (step) => Array.from({ length: 64 }, (_, i) => step(i)).join('\n');

function loadWords() {
  let text = '';
  for (let q = 0; q < 4; q++) {
    for (let lane = 0; lane < 4; lane++) text += `(local.set $x${lane} (v128.load offset=${q * 16} align=1 (local.get $p${lane})))\n`;
    text += `(local.set $y0 (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23 (local.get $x0) (local.get $x1)))
(local.set $y1 (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23 (local.get $x2) (local.get $x3)))
(local.set $y2 (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31 (local.get $x0) (local.get $x1)))
(local.set $y3 (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31 (local.get $x2) (local.get $x3)))
(local.set $m${q * 4} (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23 (local.get $y0) (local.get $y1)))
(local.set $m${q * 4 + 1} (i8x16.shuffle 8 9 10 11 12 13 14 15 24 25 26 27 28 29 30 31 (local.get $y0) (local.get $y1)))
(local.set $m${q * 4 + 2} (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23 (local.get $y2) (local.get $y3)))
(local.set $m${q * 4 + 3} (i8x16.shuffle 8 9 10 11 12 13 14 15 24 25 26 27 28 29 30 31 (local.get $y2) (local.get $y3)))\n`;
  }
  return text;
}

/** The source of a module with md5(state, start, end) and md5x4(states, start0, start1, start2, start3, end0). */
export function md5Source() {
  const lanes = [0, 1, 2, 3];
  return `(module (memory (export "memory") 18)
(func (export "md5") (param $s i32) (param $p i32) (param $end i32) (local $a i32) (local $b i32) (local $c i32) (local $d i32)
${names.map((x, i) => `(local.set $${x} (i32.load offset=${i * 4} (local.get $s)))`).join('\n')}
(block $done (loop $next (br_if $done (i32.ge_u (local.get $p) (local.get $end)))
${all(scalarStep)}
${names.map((x, i) => `(local.set $${x} (i32.add (local.get $${x}) (i32.load offset=${i * 4} (local.get $s)))) (i32.store offset=${i * 4} (local.get $s) (local.get $${x}))`).join('\n')}
(local.set $p (i32.add (local.get $p) (i32.const 64))) (br $next))))
(func (export "md5x4") (param $s i32) (param $p0 i32) (param $p1 i32) (param $p2 i32) (param $p3 i32) (param $end i32)
(local $a v128) (local $b v128) (local $c v128) (local $d v128) (local $t v128)
${lanes.map((i) => `(local $x${i} v128) (local $y${i} v128)`).join(' ')} ${Array.from({ length: 16 }, (_, i) => `(local $m${i} v128)`).join(' ')}
${names.map((x, i) => `(local.set $${x} (v128.load offset=${i * 16} (local.get $s)))`).join('\n')}
(block $done (loop $next (br_if $done (i32.ge_u (local.get $p0) (local.get $end)))
${loadWords()}
${all(vectorStep)}
${names.map((x, i) => `(local.set $${x} (i32x4.add (local.get $${x}) (v128.load offset=${i * 16} (local.get $s)))) (v128.store offset=${i * 16} (local.get $s) (local.get $${x}))`).join('\n')}
${lanes.map((lane) => `(local.set $p${lane} (i32.add (local.get $p${lane}) (i32.const 64)))`).join(' ')} (br $next)))))`;
}
