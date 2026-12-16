.arch armv8-a
.fpu crypto-neon-fp-armv8
vld1.32 {{d0-d3}}, [r0]
1:
mov r12, r3
vld1.8 {{d16-d19}}, [r1]!
vld1.8 {{d20-d23}}, [r1]!
vrev32.8 q8, q8
vrev32.8 q9, q9
vrev32.8 q10, q10
vrev32.8 q11, q11
vmov q14, q0
vmov q15, q1
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q8
sha256su0.32 q8, q9
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q8, q10, q11
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q9
sha256su0.32 q9, q10
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q9, q11, q8
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q10
sha256su0.32 q10, q11
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q10, q8, q9
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q11
sha256su0.32 q11, q8
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q11, q9, q10
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q8
sha256su0.32 q8, q9
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q8, q10, q11
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q9
sha256su0.32 q9, q10
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q9, q11, q8
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q10
sha256su0.32 q10, q11
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q10, q8, q9
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q11
sha256su0.32 q11, q8
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q11, q9, q10
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q8
sha256su0.32 q8, q9
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q8, q10, q11
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q9
sha256su0.32 q9, q10
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q9, q11, q8
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q10
sha256su0.32 q10, q11
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
sha256su1.32 q10, q8, q9
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q11
sha256su0.32 q11, q8
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
sha256su1.32 q11, q9, q10
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q8
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q9
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
vld1.32 {{d24-d25}}, [r12]!
vadd.i32 q12, q12, q10
vmov q2, q0
sha256h.32 q0, q1, q12
sha256h2.32 q1, q2, q12
vld1.32 {{d26-d27}}, [r12]!
vadd.i32 q13, q13, q11
vmov q2, q0
sha256h.32 q0, q1, q13
sha256h2.32 q1, q2, q13
vadd.i32 q0, q0, q14
vadd.i32 q1, q1, q15
subs r2, r2, #1
bne 1b
vst1.32 {{d0-d3}}, [r0]
bx lr
.arch armv7-a
