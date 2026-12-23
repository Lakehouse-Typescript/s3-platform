;; Table driven CRC kernels (slicing by 16) and carry-less multiplication
;; modulo the CRC polynomial, which combines checksums of adjacent parts.
;;
;; Memory layout
;;   0      .. 32767   16 tables of 256 i64 entries for CRC-64/NVME
;;   32768  .. 49151   16 tables of 256 i32 entries for CRC-32
;;   49152  .. 65535   16 tables of 256 i32 entries for CRC-32C
;;   65536  ..         input window
(module
  (memory (export "memory") 5)

  (func $tables64 (param $poly i64)
    (local $i i32) (local $k i32) (local $v i64)
    (loop $entry
      (local.set $v (i64.extend_i32_u (local.get $i)))
      (local.set $k (i32.const 0))
      (loop $bit
        (local.set $v (i64.xor
          (i64.shr_u (local.get $v) (i64.const 1))
          (i64.and (local.get $poly) (i64.sub (i64.const 0) (i64.and (local.get $v) (i64.const 1))))))
        (br_if $bit (i32.lt_u (local.tee $k (i32.add (local.get $k) (i32.const 1))) (i32.const 8))))
      (i64.store (i32.shl (local.get $i) (i32.const 3)) (local.get $v))
      (br_if $entry (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 256))))
    (loop $next
      (local.set $v (i64.load (i32.shl (i32.sub (local.get $i) (i32.const 256)) (i32.const 3))))
      (i64.store (i32.shl (local.get $i) (i32.const 3))
        (i64.xor (i64.shr_u (local.get $v) (i64.const 8))
          (i64.load (i32.shl (i32.wrap_i64 (i64.and (local.get $v) (i64.const 255))) (i32.const 3)))))
      (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 4096)))))

  (func $tables32 (param $base i32) (param $poly i32)
    (local $i i32) (local $k i32) (local $v i32)
    (loop $entry
      (local.set $v (local.get $i))
      (local.set $k (i32.const 0))
      (loop $bit
        (local.set $v (i32.xor
          (i32.shr_u (local.get $v) (i32.const 1))
          (i32.and (local.get $poly) (i32.sub (i32.const 0) (i32.and (local.get $v) (i32.const 1))))))
        (br_if $bit (i32.lt_u (local.tee $k (i32.add (local.get $k) (i32.const 1))) (i32.const 8))))
      (i32.store (i32.add (local.get $base) (i32.shl (local.get $i) (i32.const 2))) (local.get $v))
      (br_if $entry (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 256))))
    (loop $next
      (local.set $v (i32.load (i32.add (local.get $base) (i32.shl (i32.sub (local.get $i) (i32.const 256)) (i32.const 2)))))
      (i32.store (i32.add (local.get $base) (i32.shl (local.get $i) (i32.const 2)))
        (i32.xor (i32.shr_u (local.get $v) (i32.const 8))
          (i32.load (i32.add (local.get $base) (i32.shl (i32.and (local.get $v) (i32.const 255)) (i32.const 2))))))
      (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 4096)))))

  (func $init
    (call $tables64 (i64.const 0x9a6c9329ac4bc9b5))
    (call $tables32 (i32.const 32768) (i32.const 0xedb88320))
    (call $tables32 (i32.const 49152) (i32.const 0x82f63b78)))
  (start $init)

  ;; Looks up byte $n of $v in the i64 table that starts at $table.
  (func $t64 (param $v i64) (param $shift i64) (param $table i32) (result i64)
    (i64.load (i32.add (local.get $table)
      (i32.shl (i32.wrap_i64 (i64.and (i64.shr_u (local.get $v) (local.get $shift)) (i64.const 255))) (i32.const 3)))))

  (func (export "crc64") (param $crc i64) (param $p i32) (param $length i32) (result i64)
    (local $end i32) (local $a i64) (local $b i64)
    (local.set $end (i32.add (local.get $p) (local.get $length)))
    (block $done
      (loop $wide
        (br_if $done (i32.gt_u (i32.add (local.get $p) (i32.const 16)) (local.get $end)))
        (local.set $a (i64.xor (local.get $crc) (i64.load (local.get $p))))
        (local.set $b (i64.load offset=8 (local.get $p)))
        (local.set $crc
          (i64.xor
            (i64.xor
              (i64.xor
                (i64.xor (call $t64 (local.get $a) (i64.const 0) (i32.const 30720)) (call $t64 (local.get $a) (i64.const 8) (i32.const 28672)))
                (i64.xor (call $t64 (local.get $a) (i64.const 16) (i32.const 26624)) (call $t64 (local.get $a) (i64.const 24) (i32.const 24576))))
              (i64.xor
                (i64.xor (call $t64 (local.get $a) (i64.const 32) (i32.const 22528)) (call $t64 (local.get $a) (i64.const 40) (i32.const 20480)))
                (i64.xor (call $t64 (local.get $a) (i64.const 48) (i32.const 18432)) (call $t64 (local.get $a) (i64.const 56) (i32.const 16384)))))
            (i64.xor
              (i64.xor
                (i64.xor (call $t64 (local.get $b) (i64.const 0) (i32.const 14336)) (call $t64 (local.get $b) (i64.const 8) (i32.const 12288)))
                (i64.xor (call $t64 (local.get $b) (i64.const 16) (i32.const 10240)) (call $t64 (local.get $b) (i64.const 24) (i32.const 8192))))
              (i64.xor
                (i64.xor (call $t64 (local.get $b) (i64.const 32) (i32.const 6144)) (call $t64 (local.get $b) (i64.const 40) (i32.const 4096)))
                (i64.xor (call $t64 (local.get $b) (i64.const 48) (i32.const 2048)) (call $t64 (local.get $b) (i64.const 56) (i32.const 0)))))))
        (local.set $p (i32.add (local.get $p) (i32.const 16)))
        (br $wide)))
    (block $finished
      (loop $byte
        (br_if $finished (i32.ge_u (local.get $p) (local.get $end)))
        (local.set $crc (i64.xor (i64.shr_u (local.get $crc) (i64.const 8))
          (call $t64 (i64.xor (local.get $crc) (i64.load8_u (local.get $p))) (i64.const 0) (i32.const 0))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $byte)))
    (local.get $crc))

  (func $t32 (param $v i32) (param $shift i32) (param $table i32) (result i32)
    (i32.load (i32.add (local.get $table)
      (i32.shl (i32.and (i32.shr_u (local.get $v) (local.get $shift)) (i32.const 255)) (i32.const 2)))))

  ;; $base selects the polynomial: 32768 for CRC-32, 49152 for CRC-32C.
  (func (export "crc32") (param $base i32) (param $crc i32) (param $p i32) (param $length i32) (result i32)
    (local $end i32) (local $a i32) (local $b i32) (local $c i32) (local $d i32)
    (local.set $end (i32.add (local.get $p) (local.get $length)))
    (block $done
      (loop $wide
        (br_if $done (i32.gt_u (i32.add (local.get $p) (i32.const 16)) (local.get $end)))
        (local.set $a (i32.xor (local.get $crc) (i32.load (local.get $p))))
        (local.set $b (i32.load offset=4 (local.get $p)))
        (local.set $c (i32.load offset=8 (local.get $p)))
        (local.set $d (i32.load offset=12 (local.get $p)))
        (local.set $crc
          (i32.xor
            (i32.xor
              (i32.xor
                (i32.xor (call $t32 (local.get $a) (i32.const 0) (i32.add (local.get $base) (i32.const 15360))) (call $t32 (local.get $a) (i32.const 8) (i32.add (local.get $base) (i32.const 14336))))
                (i32.xor (call $t32 (local.get $a) (i32.const 16) (i32.add (local.get $base) (i32.const 13312))) (call $t32 (local.get $a) (i32.const 24) (i32.add (local.get $base) (i32.const 12288)))))
              (i32.xor
                (i32.xor (call $t32 (local.get $b) (i32.const 0) (i32.add (local.get $base) (i32.const 11264))) (call $t32 (local.get $b) (i32.const 8) (i32.add (local.get $base) (i32.const 10240))))
                (i32.xor (call $t32 (local.get $b) (i32.const 16) (i32.add (local.get $base) (i32.const 9216))) (call $t32 (local.get $b) (i32.const 24) (i32.add (local.get $base) (i32.const 8192))))))
            (i32.xor
              (i32.xor
                (i32.xor (call $t32 (local.get $c) (i32.const 0) (i32.add (local.get $base) (i32.const 7168))) (call $t32 (local.get $c) (i32.const 8) (i32.add (local.get $base) (i32.const 6144))))
                (i32.xor (call $t32 (local.get $c) (i32.const 16) (i32.add (local.get $base) (i32.const 5120))) (call $t32 (local.get $c) (i32.const 24) (i32.add (local.get $base) (i32.const 4096)))))
              (i32.xor
                (i32.xor (call $t32 (local.get $d) (i32.const 0) (i32.add (local.get $base) (i32.const 3072))) (call $t32 (local.get $d) (i32.const 8) (i32.add (local.get $base) (i32.const 2048))))
                (i32.xor (call $t32 (local.get $d) (i32.const 16) (i32.add (local.get $base) (i32.const 1024))) (call $t32 (local.get $d) (i32.const 24) (local.get $base)))))))
        (local.set $p (i32.add (local.get $p) (i32.const 16)))
        (br $wide)))
    (block $finished
      (loop $byte
        (br_if $finished (i32.ge_u (local.get $p) (local.get $end)))
        (local.set $crc (i32.xor (i32.shr_u (local.get $crc) (i32.const 8))
          (call $t32 (i32.xor (local.get $crc) (i32.load8_u (local.get $p))) (i32.const 0) (local.get $base))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $byte)))
    (local.get $crc))

  ;; a * b mod P over GF(2) for reflected polynomials of up to 64 bits.
  ;; $one is the reflected representation of x^0, the highest bit in use.
  (func (export "multiply") (param $a i64) (param $b i64) (param $poly i64) (param $one i64) (result i64)
    (local $product i64)
    (block $done
      (loop $bit
        (br_if $done (i64.eqz (local.get $a)))
        (if (i64.ne (i64.and (local.get $a) (local.get $one)) (i64.const 0))
          (then (local.set $product (i64.xor (local.get $product) (local.get $b)))))
        (local.set $a (i64.and (i64.shl (local.get $a) (i64.const 1))
          (i64.or (local.get $one) (i64.sub (local.get $one) (i64.const 1)))))
        (local.set $b (i64.xor (i64.shr_u (local.get $b) (i64.const 1))
          (i64.and (local.get $poly) (i64.sub (i64.const 0) (i64.and (local.get $b) (i64.const 1))))))
        (br $bit)))
    (local.get $product))
)
