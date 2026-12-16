.arch armv8-a
.fpu crypto-neon-fp-armv8
vld1.8 {{d16-d19}}, [r1]!
vld1.8 {{d20-d23}}, [r1]
vrev32.8 q8, q8
vrev32.8 q9, q9
vrev32.8 q10, q10
vrev32.8 q11, q11
vld1.32 {{d0-d1}}, [r0]
ldr r12, [r0, #16]
vmov.32 d2[0], r12
movw r12, #0x7999
movt r12, #0x5a82
vdup.32 q3, r12
movw r12, #0xeba1
movt r12, #0x6ed9
vdup.32 q14, r12
movw r12, #0xbcdc
movt r12, #0x8f1b
vdup.32 q15, r12
vadd.i32 q12, q8, q3
vadd.i32 q13, q9, q3
sha1h.32 q2, q0
sha1c.32 q0, q1, q12
vadd.i32 q12, q10, q3
sha1su0.32 q8, q9, q10
sha1h.32 q1, q0
sha1c.32 q0, q2, q13
vadd.i32 q13, q11, q3
sha1su1.32 q8, q11
sha1su0.32 q9, q10, q11
sha1h.32 q2, q0
sha1c.32 q0, q1, q12
vadd.i32 q12, q8, q3
sha1su1.32 q9, q8
sha1su0.32 q10, q11, q8
sha1h.32 q1, q0
sha1c.32 q0, q2, q13
vadd.i32 q13, q9, q14
sha1su1.32 q10, q9
sha1su0.32 q11, q8, q9
sha1h.32 q2, q0
sha1c.32 q0, q1, q12
vadd.i32 q12, q10, q14
sha1su1.32 q11, q10
sha1su0.32 q8, q9, q10
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vadd.i32 q13, q11, q14
sha1su1.32 q8, q11
sha1su0.32 q9, q10, q11
sha1h.32 q2, q0
sha1p.32 q0, q1, q12
vadd.i32 q12, q8, q14
sha1su1.32 q9, q8
sha1su0.32 q10, q11, q8
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vadd.i32 q13, q9, q14
sha1su1.32 q10, q9
sha1su0.32 q11, q8, q9
sha1h.32 q2, q0
sha1p.32 q0, q1, q12
vadd.i32 q12, q10, q15
sha1su1.32 q11, q10
sha1su0.32 q8, q9, q10
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vadd.i32 q13, q11, q15
sha1su1.32 q8, q11
sha1su0.32 q9, q10, q11
sha1h.32 q2, q0
sha1m.32 q0, q1, q12
vadd.i32 q12, q8, q15
sha1su1.32 q9, q8
sha1su0.32 q10, q11, q8
sha1h.32 q1, q0
sha1m.32 q0, q2, q13
vadd.i32 q13, q9, q15
sha1su1.32 q10, q9
sha1su0.32 q11, q8, q9
sha1h.32 q2, q0
sha1m.32 q0, q1, q12
vadd.i32 q12, q10, q15
sha1su1.32 q11, q10
sha1su0.32 q8, q9, q10
sha1h.32 q1, q0
sha1m.32 q0, q2, q13
movw r12, #0xc1d6
movt r12, #0xca62
vdup.32 q3, r12
vadd.i32 q13, q11, q3
sha1su1.32 q8, q11
sha1su0.32 q9, q10, q11
sha1h.32 q2, q0
sha1m.32 q0, q1, q12
vadd.i32 q12, q8, q3
sha1su1.32 q9, q8
sha1su0.32 q10, q11, q8
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vadd.i32 q13, q9, q3
sha1su1.32 q10, q9
sha1su0.32 q11, q8, q9
sha1h.32 q2, q0
sha1p.32 q0, q1, q12
vadd.i32 q12, q10, q3
sha1su1.32 q11, q10
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vadd.i32 q13, q11, q3
sha1h.32 q2, q0
sha1p.32 q0, q1, q12
sha1h.32 q1, q0
sha1p.32 q0, q2, q13
vld1.32 {{d24-d25}}, [r0]
vadd.i32 q0, q0, q12
vst1.32 {{d0-d1}}, [r0]!
ldr r12, [r0]
vmov.32 r3, d2[0]
add r12, r12, r3
str r12, [r0]
vst1.32 {{d16-d19}}, [r2]!
vst1.32 {{d20-d23}}, [r2]
bx lr
.arch armv7-a
