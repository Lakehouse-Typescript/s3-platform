// Writes the WAT source of the inner loops of XXH64 and XXH3. Everything else is in src/protocol/xxhash.ts.
//
// Memory layout
//   0   .. 191   the secret of XXH3
//   192 .. 255   the accumulators: four i64 for XXH64, eight for XXH3
//   256 ..       input
const accumulators = 192;
const secretTail = 128;
const [prime1, prime2, prime32] = ['0x9e3779b185ebca87', '0xc2b2ae3d27d4eb4f', '0x9e3779b1'];
const get = (name) => `(local.get $${name})`;
const lanes = (count, write) => Array.from({ length: count }, (_, lane) => write(lane)).join('\n      ');
const locals = (count) => lanes(count, (lane) => `(local $a${lane} i64)`);
const load = (count) => lanes(count, (lane) => `(local.set $a${lane} (i64.load offset=${accumulators + lane * 8} (i32.const 0)))`);
const store = (count) => lanes(count, (lane) => `(i64.store offset=${accumulators + lane * 8} (i32.const 0) ${get('a' + lane)})`);

/** Mixes 64 bytes of input at $p with the secret at $s. */
const stripe = lanes(8, (lane) => `(local.set $d (i64.load offset=${lane * 8} ${get('p')}))
      (local.set $k (i64.xor ${get('d')} (i64.load offset=${lane * 8} ${get('s')})))
      (local.set $a${lane ^ 1} (i64.add ${get('a' + (lane ^ 1))} ${get('d')}))
      (local.set $a${lane} (i64.add ${get('a' + lane)} (i64.mul (i64.and ${get('k')} (i64.const 0xffffffff)) (i64.shr_u ${get('k')} (i64.const 32)))))`);

const scramble = lanes(8, (lane) => `(local.set $a${lane} (i64.mul (i64.const ${prime32}) (i64.xor
        (i64.xor ${get('a' + lane)} (i64.shr_u ${get('a' + lane)} (i64.const 47))) (i64.load offset=${secretTail + lane * 8} (i32.const 0)))))`);

/** The source of the module. */
export function xxhashSource() {
  return `(module
  (memory (export "memory") 5)

  ;; Continues XXH64 with whole stripes of 32 bytes.
  (func (export "xxh64") (param $p i32) (param $end i32)
    ${locals(4)}
    ${load(4)}
    (block $done (loop $next
      (br_if $done (i32.ge_u ${get('p')} ${get('end')}))
      ${lanes(4, (lane) => `(local.set $a${lane} (i64.mul (i64.const ${prime1}) (i64.rotl (i64.add ${get('a' + lane)}
        (i64.mul (i64.const ${prime2}) (i64.load offset=${lane * 8} ${get('p')}))) (i64.const 31))))`)}
      (local.set $p (i32.add ${get('p')} (i32.const 32)))
      (br $next)))
    ${store(4)})

  ;; Continues XXH3 with whole stripes of 64 bytes. $s is where in the secret the first one begins.
  (func (export "xxh3Stripes") (param $p i32) (param $end i32) (param $s i32)
    (local $d i64) (local $k i64) ${locals(8)}
    ${load(8)}
    (block $done (loop $next
      (br_if $done (i32.ge_u ${get('p')} ${get('end')}))
      ${stripe}
      (local.set $p (i32.add ${get('p')} (i32.const 64)))
      (local.set $s (i32.add ${get('s')} (i32.const 8)))
      (br $next)))
    ${store(8)})

  ;; Continues XXH3 with whole blocks of 16 stripes.
  (func (export "xxh3Blocks") (param $p i32) (param $end i32)
    (local $s i32) (local $d i64) (local $k i64) ${locals(8)}
    ${load(8)}
    (block $done (loop $block
      (br_if $done (i32.ge_u ${get('p')} ${get('end')}))
      (local.set $s (i32.const 0))
      (loop $next
        ${stripe}
        (local.set $p (i32.add ${get('p')} (i32.const 64)))
        (br_if $next (i32.lt_u (local.tee $s (i32.add ${get('s')} (i32.const 8))) (i32.const 128))))
      ${scramble}
      (br $block)))
    ${store(8)})
)
`;
}
