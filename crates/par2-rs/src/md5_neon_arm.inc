.fpu neon
push {{r4-r11, lr}}
vpush {{d8-d15}}
sub sp, sp, #640
ldm r1, {{r4-r11}}
vldm r0, {{d0-d15}}
2:
add r1, sp, #512
vstm r1, {{d0-d15}}
vld4.32 {{d16[0], d18[0], d20[0], d22[0]}}, [r4]!
vld4.32 {{d16[1], d18[1], d20[1], d22[1]}}, [r5]!
vld4.32 {{d17[0], d19[0], d21[0], d23[0]}}, [r6]!
vld4.32 {{d17[1], d19[1], d21[1], d23[1]}}, [r7]!
vld4.32 {{d24[0], d26[0], d28[0], d30[0]}}, [r8]!
vld4.32 {{d24[1], d26[1], d28[1], d30[1]}}, [r9]!
vld4.32 {{d25[0], d27[0], d29[0], d31[0]}}, [r10]!
vld4.32 {{d25[1], d27[1], d29[1], d31[1]}}, [r11]!
add r1, sp, #0
vst1.32 {{d16-d17}}, [r1]!
vst1.32 {{d24-d25}}, [r1]!
vst1.32 {{d18-d19}}, [r1]!
vst1.32 {{d26-d27}}, [r1]!
vst1.32 {{d20-d21}}, [r1]!
vst1.32 {{d28-d29}}, [r1]!
vst1.32 {{d22-d23}}, [r1]!
vst1.32 {{d30-d31}}, [r1]!
vld4.32 {{d16[0], d18[0], d20[0], d22[0]}}, [r4]!
vld4.32 {{d16[1], d18[1], d20[1], d22[1]}}, [r5]!
vld4.32 {{d17[0], d19[0], d21[0], d23[0]}}, [r6]!
vld4.32 {{d17[1], d19[1], d21[1], d23[1]}}, [r7]!
vld4.32 {{d24[0], d26[0], d28[0], d30[0]}}, [r8]!
vld4.32 {{d24[1], d26[1], d28[1], d30[1]}}, [r9]!
vld4.32 {{d25[0], d27[0], d29[0], d31[0]}}, [r10]!
vld4.32 {{d25[1], d27[1], d29[1], d31[1]}}, [r11]!
add r1, sp, #128
vst1.32 {{d16-d17}}, [r1]!
vst1.32 {{d24-d25}}, [r1]!
vst1.32 {{d18-d19}}, [r1]!
vst1.32 {{d26-d27}}, [r1]!
vst1.32 {{d20-d21}}, [r1]!
vst1.32 {{d28-d29}}, [r1]!
vst1.32 {{d22-d23}}, [r1]!
vst1.32 {{d30-d31}}, [r1]!
vld4.32 {{d16[0], d18[0], d20[0], d22[0]}}, [r4]!
vld4.32 {{d16[1], d18[1], d20[1], d22[1]}}, [r5]!
vld4.32 {{d17[0], d19[0], d21[0], d23[0]}}, [r6]!
vld4.32 {{d17[1], d19[1], d21[1], d23[1]}}, [r7]!
vld4.32 {{d24[0], d26[0], d28[0], d30[0]}}, [r8]!
vld4.32 {{d24[1], d26[1], d28[1], d30[1]}}, [r9]!
vld4.32 {{d25[0], d27[0], d29[0], d31[0]}}, [r10]!
vld4.32 {{d25[1], d27[1], d29[1], d31[1]}}, [r11]!
add r1, sp, #256
vst1.32 {{d16-d17}}, [r1]!
vst1.32 {{d24-d25}}, [r1]!
vst1.32 {{d18-d19}}, [r1]!
vst1.32 {{d26-d27}}, [r1]!
vst1.32 {{d20-d21}}, [r1]!
vst1.32 {{d28-d29}}, [r1]!
vst1.32 {{d22-d23}}, [r1]!
vst1.32 {{d30-d31}}, [r1]!
vld4.32 {{d16[0], d18[0], d20[0], d22[0]}}, [r4]!
vld4.32 {{d16[1], d18[1], d20[1], d22[1]}}, [r5]!
vld4.32 {{d17[0], d19[0], d21[0], d23[0]}}, [r6]!
vld4.32 {{d17[1], d19[1], d21[1], d23[1]}}, [r7]!
vld4.32 {{d24[0], d26[0], d28[0], d30[0]}}, [r8]!
vld4.32 {{d24[1], d26[1], d28[1], d30[1]}}, [r9]!
vld4.32 {{d25[0], d27[0], d29[0], d31[0]}}, [r10]!
vld4.32 {{d25[1], d27[1], d29[1], d31[1]}}, [r11]!
add r1, sp, #384
vst1.32 {{d16-d17}}, [r1]!
vst1.32 {{d24-d25}}, [r1]!
vst1.32 {{d18-d19}}, [r1]!
vst1.32 {{d26-d27}}, [r1]!
vst1.32 {{d20-d21}}, [r1]!
vst1.32 {{d28-d29}}, [r1]!
vst1.32 {{d22-d23}}, [r1]!
vst1.32 {{d30-d31}}, [r1]!
mov lr, r3
add r1, sp, #0
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q2
vbsl q8, q4, q6
vmov q9, q3
vbsl q9, q5, q7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #7
vsri.32 q10, q0, #25
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #7
vsri.32 q11, q1, #25
vadd.i32 q1, q3, q11
add r1, sp, #32
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q0
vbsl q8, q2, q4
vmov q9, q1
vbsl q9, q3, q5
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #12
vsri.32 q10, q6, #20
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #12
vsri.32 q11, q7, #20
vadd.i32 q7, q1, q11
add r1, sp, #64
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q6
vbsl q8, q0, q2
vmov q9, q7
vbsl q9, q1, q3
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #17
vsri.32 q10, q4, #15
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #17
vsri.32 q11, q5, #15
vadd.i32 q5, q7, q11
add r1, sp, #96
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q4
vbsl q8, q6, q0
vmov q9, q5
vbsl q9, q7, q1
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #22
vsri.32 q10, q2, #10
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #22
vsri.32 q11, q3, #10
vadd.i32 q3, q5, q11
add r1, sp, #128
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q2
vbsl q8, q4, q6
vmov q9, q3
vbsl q9, q5, q7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #7
vsri.32 q10, q0, #25
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #7
vsri.32 q11, q1, #25
vadd.i32 q1, q3, q11
add r1, sp, #160
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q0
vbsl q8, q2, q4
vmov q9, q1
vbsl q9, q3, q5
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #12
vsri.32 q10, q6, #20
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #12
vsri.32 q11, q7, #20
vadd.i32 q7, q1, q11
add r1, sp, #192
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q6
vbsl q8, q0, q2
vmov q9, q7
vbsl q9, q1, q3
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #17
vsri.32 q10, q4, #15
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #17
vsri.32 q11, q5, #15
vadd.i32 q5, q7, q11
add r1, sp, #224
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q4
vbsl q8, q6, q0
vmov q9, q5
vbsl q9, q7, q1
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #22
vsri.32 q10, q2, #10
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #22
vsri.32 q11, q3, #10
vadd.i32 q3, q5, q11
add r1, sp, #256
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q2
vbsl q8, q4, q6
vmov q9, q3
vbsl q9, q5, q7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #7
vsri.32 q10, q0, #25
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #7
vsri.32 q11, q1, #25
vadd.i32 q1, q3, q11
add r1, sp, #288
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q0
vbsl q8, q2, q4
vmov q9, q1
vbsl q9, q3, q5
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #12
vsri.32 q10, q6, #20
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #12
vsri.32 q11, q7, #20
vadd.i32 q7, q1, q11
add r1, sp, #320
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q6
vbsl q8, q0, q2
vmov q9, q7
vbsl q9, q1, q3
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #17
vsri.32 q10, q4, #15
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #17
vsri.32 q11, q5, #15
vadd.i32 q5, q7, q11
add r1, sp, #352
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q4
vbsl q8, q6, q0
vmov q9, q5
vbsl q9, q7, q1
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #22
vsri.32 q10, q2, #10
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #22
vsri.32 q11, q3, #10
vadd.i32 q3, q5, q11
add r1, sp, #384
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q2
vbsl q8, q4, q6
vmov q9, q3
vbsl q9, q5, q7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #7
vsri.32 q10, q0, #25
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #7
vsri.32 q11, q1, #25
vadd.i32 q1, q3, q11
add r1, sp, #416
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q0
vbsl q8, q2, q4
vmov q9, q1
vbsl q9, q3, q5
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #12
vsri.32 q10, q6, #20
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #12
vsri.32 q11, q7, #20
vadd.i32 q7, q1, q11
add r1, sp, #448
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q6
vbsl q8, q0, q2
vmov q9, q7
vbsl q9, q1, q3
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #17
vsri.32 q10, q4, #15
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #17
vsri.32 q11, q5, #15
vadd.i32 q5, q7, q11
add r1, sp, #480
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q4
vbsl q8, q6, q0
vmov q9, q5
vbsl q9, q7, q1
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #22
vsri.32 q10, q2, #10
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #22
vsri.32 q11, q3, #10
vadd.i32 q3, q5, q11
add r1, sp, #32
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q6
vbsl q8, q2, q4
vmov q9, q7
vbsl q9, q3, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #5
vsri.32 q10, q0, #27
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #5
vsri.32 q11, q1, #27
vadd.i32 q1, q3, q11
add r1, sp, #192
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q4
vbsl q8, q0, q2
vmov q9, q5
vbsl q9, q1, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #9
vsri.32 q10, q6, #23
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #9
vsri.32 q11, q7, #23
vadd.i32 q7, q1, q11
add r1, sp, #352
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q2
vbsl q8, q6, q0
vmov q9, q3
vbsl q9, q7, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #14
vsri.32 q10, q4, #18
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #14
vsri.32 q11, q5, #18
vadd.i32 q5, q7, q11
add r1, sp, #0
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q0
vbsl q8, q4, q6
vmov q9, q1
vbsl q9, q5, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #20
vsri.32 q11, q3, #12
vadd.i32 q3, q5, q11
add r1, sp, #160
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q6
vbsl q8, q2, q4
vmov q9, q7
vbsl q9, q3, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #5
vsri.32 q10, q0, #27
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #5
vsri.32 q11, q1, #27
vadd.i32 q1, q3, q11
add r1, sp, #320
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q4
vbsl q8, q0, q2
vmov q9, q5
vbsl q9, q1, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #9
vsri.32 q10, q6, #23
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #9
vsri.32 q11, q7, #23
vadd.i32 q7, q1, q11
add r1, sp, #480
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q2
vbsl q8, q6, q0
vmov q9, q3
vbsl q9, q7, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #14
vsri.32 q10, q4, #18
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #14
vsri.32 q11, q5, #18
vadd.i32 q5, q7, q11
add r1, sp, #128
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q0
vbsl q8, q4, q6
vmov q9, q1
vbsl q9, q5, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #20
vsri.32 q11, q3, #12
vadd.i32 q3, q5, q11
add r1, sp, #288
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q6
vbsl q8, q2, q4
vmov q9, q7
vbsl q9, q3, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #5
vsri.32 q10, q0, #27
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #5
vsri.32 q11, q1, #27
vadd.i32 q1, q3, q11
add r1, sp, #448
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q4
vbsl q8, q0, q2
vmov q9, q5
vbsl q9, q1, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #9
vsri.32 q10, q6, #23
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #9
vsri.32 q11, q7, #23
vadd.i32 q7, q1, q11
add r1, sp, #96
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q2
vbsl q8, q6, q0
vmov q9, q3
vbsl q9, q7, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #14
vsri.32 q10, q4, #18
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #14
vsri.32 q11, q5, #18
vadd.i32 q5, q7, q11
add r1, sp, #256
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q0
vbsl q8, q4, q6
vmov q9, q1
vbsl q9, q5, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #20
vsri.32 q11, q3, #12
vadd.i32 q3, q5, q11
add r1, sp, #416
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vmov q8, q6
vbsl q8, q2, q4
vmov q9, q7
vbsl q9, q3, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #5
vsri.32 q10, q0, #27
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #5
vsri.32 q11, q1, #27
vadd.i32 q1, q3, q11
add r1, sp, #64
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vmov q8, q4
vbsl q8, q0, q2
vmov q9, q5
vbsl q9, q1, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #9
vsri.32 q10, q6, #23
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #9
vsri.32 q11, q7, #23
vadd.i32 q7, q1, q11
add r1, sp, #224
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vmov q8, q2
vbsl q8, q6, q0
vmov q9, q3
vbsl q9, q7, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #14
vsri.32 q10, q4, #18
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #14
vsri.32 q11, q5, #18
vadd.i32 q5, q7, q11
add r1, sp, #384
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vmov q8, q0
vbsl q8, q4, q6
vmov q9, q1
vbsl q9, q5, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #20
vsri.32 q11, q3, #12
vadd.i32 q3, q5, q11
add r1, sp, #160
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
veor q8, q4, q6
veor q8, q8, q2
veor q9, q5, q7
veor q9, q9, q3
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #4
vsri.32 q10, q0, #28
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #4
vsri.32 q11, q1, #28
vadd.i32 q1, q3, q11
add r1, sp, #256
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
veor q8, q2, q4
veor q8, q8, q0
veor q9, q3, q5
veor q9, q9, q1
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #11
vsri.32 q10, q6, #21
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #11
vsri.32 q11, q7, #21
vadd.i32 q7, q1, q11
add r1, sp, #352
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
veor q8, q0, q2
veor q8, q8, q6
veor q9, q1, q3
veor q9, q9, q7
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vrev32.16 q4, q4
vadd.i32 q4, q6, q4
vrev32.16 q5, q5
vadd.i32 q5, q7, q5
add r1, sp, #448
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
veor q8, q6, q0
veor q8, q8, q4
veor q9, q7, q1
veor q9, q9, q5
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #23
vsri.32 q10, q2, #9
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #23
vsri.32 q11, q3, #9
vadd.i32 q3, q5, q11
add r1, sp, #32
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
veor q8, q4, q6
veor q8, q8, q2
veor q9, q5, q7
veor q9, q9, q3
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #4
vsri.32 q10, q0, #28
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #4
vsri.32 q11, q1, #28
vadd.i32 q1, q3, q11
add r1, sp, #128
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
veor q8, q2, q4
veor q8, q8, q0
veor q9, q3, q5
veor q9, q9, q1
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #11
vsri.32 q10, q6, #21
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #11
vsri.32 q11, q7, #21
vadd.i32 q7, q1, q11
add r1, sp, #224
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
veor q8, q0, q2
veor q8, q8, q6
veor q9, q1, q3
veor q9, q9, q7
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vrev32.16 q4, q4
vadd.i32 q4, q6, q4
vrev32.16 q5, q5
vadd.i32 q5, q7, q5
add r1, sp, #320
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
veor q8, q6, q0
veor q8, q8, q4
veor q9, q7, q1
veor q9, q9, q5
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #23
vsri.32 q10, q2, #9
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #23
vsri.32 q11, q3, #9
vadd.i32 q3, q5, q11
add r1, sp, #416
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
veor q8, q4, q6
veor q8, q8, q2
veor q9, q5, q7
veor q9, q9, q3
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #4
vsri.32 q10, q0, #28
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #4
vsri.32 q11, q1, #28
vadd.i32 q1, q3, q11
add r1, sp, #0
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
veor q8, q2, q4
veor q8, q8, q0
veor q9, q3, q5
veor q9, q9, q1
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #11
vsri.32 q10, q6, #21
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #11
vsri.32 q11, q7, #21
vadd.i32 q7, q1, q11
add r1, sp, #96
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
veor q8, q0, q2
veor q8, q8, q6
veor q9, q1, q3
veor q9, q9, q7
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vrev32.16 q4, q4
vadd.i32 q4, q6, q4
vrev32.16 q5, q5
vadd.i32 q5, q7, q5
add r1, sp, #192
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
veor q8, q6, q0
veor q8, q8, q4
veor q9, q7, q1
veor q9, q9, q5
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #23
vsri.32 q10, q2, #9
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #23
vsri.32 q11, q3, #9
vadd.i32 q3, q5, q11
add r1, sp, #288
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
veor q8, q4, q6
veor q8, q8, q2
veor q9, q5, q7
veor q9, q9, q3
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #4
vsri.32 q10, q0, #28
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #4
vsri.32 q11, q1, #28
vadd.i32 q1, q3, q11
add r1, sp, #384
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
veor q8, q2, q4
veor q8, q8, q0
veor q9, q3, q5
veor q9, q9, q1
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #11
vsri.32 q10, q6, #21
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #11
vsri.32 q11, q7, #21
vadd.i32 q7, q1, q11
add r1, sp, #480
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
veor q8, q0, q2
veor q8, q8, q6
veor q9, q1, q3
veor q9, q9, q7
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vrev32.16 q4, q4
vadd.i32 q4, q6, q4
vrev32.16 q5, q5
vadd.i32 q5, q7, q5
add r1, sp, #64
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
veor q8, q6, q0
veor q8, q8, q4
veor q9, q7, q1
veor q9, q9, q5
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #23
vsri.32 q10, q2, #9
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #23
vsri.32 q11, q3, #9
vadd.i32 q3, q5, q11
add r1, sp, #0
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vorn q8, q2, q6
veor q8, q8, q4
vorn q9, q3, q7
veor q9, q9, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #6
vsri.32 q10, q0, #26
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #6
vsri.32 q11, q1, #26
vadd.i32 q1, q3, q11
add r1, sp, #224
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vorn q8, q0, q4
veor q8, q8, q2
vorn q9, q1, q5
veor q9, q9, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #10
vsri.32 q10, q6, #22
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #10
vsri.32 q11, q7, #22
vadd.i32 q7, q1, q11
add r1, sp, #448
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vorn q8, q6, q2
veor q8, q8, q0
vorn q9, q7, q3
veor q9, q9, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #15
vsri.32 q10, q4, #17
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #15
vsri.32 q11, q5, #17
vadd.i32 q5, q7, q11
add r1, sp, #160
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vorn q8, q4, q0
veor q8, q8, q6
vorn q9, q5, q1
veor q9, q9, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #21
vsri.32 q10, q2, #11
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #21
vsri.32 q11, q3, #11
vadd.i32 q3, q5, q11
add r1, sp, #384
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vorn q8, q2, q6
veor q8, q8, q4
vorn q9, q3, q7
veor q9, q9, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #6
vsri.32 q10, q0, #26
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #6
vsri.32 q11, q1, #26
vadd.i32 q1, q3, q11
add r1, sp, #96
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vorn q8, q0, q4
veor q8, q8, q2
vorn q9, q1, q5
veor q9, q9, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #10
vsri.32 q10, q6, #22
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #10
vsri.32 q11, q7, #22
vadd.i32 q7, q1, q11
add r1, sp, #320
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vorn q8, q6, q2
veor q8, q8, q0
vorn q9, q7, q3
veor q9, q9, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #15
vsri.32 q10, q4, #17
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #15
vsri.32 q11, q5, #17
vadd.i32 q5, q7, q11
add r1, sp, #32
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vorn q8, q4, q0
veor q8, q8, q6
vorn q9, q5, q1
veor q9, q9, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #21
vsri.32 q10, q2, #11
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #21
vsri.32 q11, q3, #11
vadd.i32 q3, q5, q11
add r1, sp, #256
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vorn q8, q2, q6
veor q8, q8, q4
vorn q9, q3, q7
veor q9, q9, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #6
vsri.32 q10, q0, #26
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #6
vsri.32 q11, q1, #26
vadd.i32 q1, q3, q11
add r1, sp, #480
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vorn q8, q0, q4
veor q8, q8, q2
vorn q9, q1, q5
veor q9, q9, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #10
vsri.32 q10, q6, #22
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #10
vsri.32 q11, q7, #22
vadd.i32 q7, q1, q11
add r1, sp, #192
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vorn q8, q6, q2
veor q8, q8, q0
vorn q9, q7, q3
veor q9, q9, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #15
vsri.32 q10, q4, #17
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #15
vsri.32 q11, q5, #17
vadd.i32 q5, q7, q11
add r1, sp, #416
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vorn q8, q4, q0
veor q8, q8, q6
vorn q9, q5, q1
veor q9, q9, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #21
vsri.32 q10, q2, #11
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #21
vsri.32 q11, q3, #11
vadd.i32 q3, q5, q11
add r1, sp, #128
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q0, q0, q12
vadd.i32 q1, q1, q13
vorn q8, q2, q6
veor q8, q8, q4
vorn q9, q3, q7
veor q9, q9, q5
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vshl.i32 q10, q0, #6
vsri.32 q10, q0, #26
vadd.i32 q0, q2, q10
vshl.i32 q11, q1, #6
vsri.32 q11, q1, #26
vadd.i32 q1, q3, q11
add r1, sp, #352
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q6, q6, q12
vadd.i32 q7, q7, q13
vorn q8, q0, q4
veor q8, q8, q2
vorn q9, q1, q5
veor q9, q9, q3
vadd.i32 q6, q6, q8
vadd.i32 q7, q7, q9
vshl.i32 q10, q6, #10
vsri.32 q10, q6, #22
vadd.i32 q6, q0, q10
vshl.i32 q11, q7, #10
vsri.32 q11, q7, #22
vadd.i32 q7, q1, q11
add r1, sp, #64
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vorn q8, q6, q2
veor q8, q8, q0
vorn q9, q7, q3
veor q9, q9, q1
vadd.i32 q4, q4, q8
vadd.i32 q5, q5, q9
vshl.i32 q10, q4, #15
vsri.32 q10, q4, #17
vadd.i32 q4, q6, q10
vshl.i32 q11, q5, #15
vsri.32 q11, q5, #17
vadd.i32 q5, q7, q11
add r1, sp, #288
vld1.32 {{d24-d27}}, [r1]
vld1.32 {{d28[], d29[]}}, [lr]!
vadd.i32 q12, q12, q14
vadd.i32 q13, q13, q14
vadd.i32 q2, q2, q12
vadd.i32 q3, q3, q13
vorn q8, q4, q0
veor q8, q8, q6
vorn q9, q5, q1
veor q9, q9, q7
vadd.i32 q2, q2, q8
vadd.i32 q3, q3, q9
vshl.i32 q10, q2, #21
vsri.32 q10, q2, #11
vadd.i32 q2, q4, q10
vshl.i32 q11, q3, #21
vsri.32 q11, q3, #11
vadd.i32 q3, q5, q11
add r1, sp, #512
vldm r1, {{d16-d31}}
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q9
vadd.i32 q2, q2, q10
vadd.i32 q3, q3, q11
vadd.i32 q4, q4, q12
vadd.i32 q5, q5, q13
vadd.i32 q6, q6, q14
vadd.i32 q7, q7, q15
subs r2, r2, #1
bne 2b
vstm r0, {{d0-d15}}
add sp, sp, #640
vpop {{d8-d15}}
pop {{r4-r11, pc}}
