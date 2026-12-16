.fpu neon
push {{r4-r11, lr}}
vpush {{d8-d15}}
sub sp, sp, #576
mov r4, r2
mov r8, r3
adds r5, r2, #1
adc r9, r3, #0
adds r6, r2, #2
adc r10, r3, #0
adds r7, r2, #3
adc r11, r3, #0
ldrb r12, [sp, #676]
cmp r12, #0
bne 2f
mov r5, r2
mov r9, r3
mov r6, r2
mov r10, r3
mov r7, r2
mov r11, r3
2:
add r12, sp, #512
stm r12, {{r4-r11}}
lsl lr, r1, #6
mov r4, r0
add r5, r4, lr
add r6, r5, lr
add r7, r6, lr
mov r8, r1
ldr r9, [sp, #680]
ldr r10, [sp, #684]
ldr r11, [sp, #688]
movw r12, #0xe667
movt r12, #0x6a09
vdup.32 q0, r12
movw r12, #0xae85
movt r12, #0xbb67
vdup.32 q1, r12
movw r12, #0xf372
movt r12, #0x3c6e
vdup.32 q2, r12
movw r12, #0xf53a
movt r12, #0xa54f
vdup.32 q3, r12
movw r12, #0x527f
movt r12, #0x510e
vdup.32 q4, r12
movw r12, #0x688c
movt r12, #0x9b05
vdup.32 q5, r12
movw r12, #0xd9ab
movt r12, #0x1f83
vdup.32 q6, r12
movw r12, #0xcd19
movt r12, #0x5be0
vdup.32 q7, r12
1:
vld1.32 {{d16-d17}}, [r4]!
vld1.32 {{d18-d19}}, [r5]!
vld1.32 {{d20-d21}}, [r6]!
vld1.32 {{d22-d23}}, [r7]!
vtrn.32 q8, q9
vtrn.32 q10, q11
vswp d17, d20
vswp d19, d22
add r12, sp, #0
vstm r12, {{d16-d23}}
vld1.32 {{d16-d17}}, [r4]!
vld1.32 {{d18-d19}}, [r5]!
vld1.32 {{d20-d21}}, [r6]!
vld1.32 {{d22-d23}}, [r7]!
vtrn.32 q8, q9
vtrn.32 q10, q11
vswp d17, d20
vswp d19, d22
add r12, sp, #64
vstm r12, {{d16-d23}}
vld1.32 {{d16-d17}}, [r4]!
vld1.32 {{d18-d19}}, [r5]!
vld1.32 {{d20-d21}}, [r6]!
vld1.32 {{d22-d23}}, [r7]!
vtrn.32 q8, q9
vtrn.32 q10, q11
vswp d17, d20
vswp d19, d22
add r12, sp, #128
vstm r12, {{d16-d23}}
vld1.32 {{d16-d17}}, [r4]!
vld1.32 {{d18-d19}}, [r5]!
vld1.32 {{d20-d21}}, [r6]!
vld1.32 {{d22-d23}}, [r7]!
vtrn.32 q8, q9
vtrn.32 q10, q11
vswp d17, d20
vswp d19, d22
add r12, sp, #192
vstm r12, {{d16-d23}}
movw r12, #0xe667
movt r12, #0x6a09
vdup.32 q8, r12
movw r12, #0xae85
movt r12, #0xbb67
vdup.32 q9, r12
movw r12, #0xf372
movt r12, #0x3c6e
vdup.32 q10, r12
movw r12, #0xf53a
movt r12, #0xa54f
vdup.32 q11, r12
add r12, sp, #512
vld1.32 {{d24-d27}}, [r12]
vmov.i32 q14, #64
orr r12, r9, r10
cmp r8, #1
bne 3f
orr r12, r12, r11
3:
vdup.32 q15, r12
vstr d4, [sp, #288]
vstr d5, [sp, #296]
vadd.i32 q0, q0, q4
vadd.i32 q1, q1, q5
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q0, q0, q2
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q13, q13, q1
vrev32.16 q12, q12
vrev32.16 q13, q13
vadd.i32 q8, q8, q12
vadd.i32 q9, q9, q13
veor q2, q4, q8
vshl.i32 q4, q2, #20
vsri.32 q4, q2, #12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q4
vadd.i32 q1, q1, q5
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q0, q0, q2
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q13, q1
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
vadd.i32 q8, q8, q12
vadd.i32 q9, q9, q13
veor q2, q4, q8
vshl.i32 q4, q2, #25
vsri.32 q4, q2, #7
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d8, [sp, #320]
vstr d9, [sp, #328]
vldr d8, [sp, #288]
vldr d9, [sp, #296]
vadd.i32 q4, q4, q6
vadd.i32 q3, q3, q7
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q4, q4, q2
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q15, q15, q3
vrev32.16 q14, q14
vrev32.16 q15, q15
vadd.i32 q10, q10, q14
vadd.i32 q11, q11, q15
veor q2, q6, q10
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
veor q2, q7, q11
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q6
vadd.i32 q3, q3, q7
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q4, q4, q2
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q15, q3
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q10, q10, q14
vadd.i32 q11, q11, q15
veor q2, q6, q10
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
veor q2, q7, q11
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q6
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q0, q0, q2
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q1, q1, q2
veor q15, q15, q0
veor q12, q12, q1
vrev32.16 q15, q15
vrev32.16 q12, q12
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q12
veor q2, q5, q10
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q6, q11
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q6
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q0, q0, q2
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q1, q1, q2
veor q2, q15, q0
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q12
veor q2, q5, q10
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q6, q11
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
vstr d12, [sp, #352]
vstr d13, [sp, #360]
vldr d12, [sp, #320]
vldr d13, [sp, #328]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q4, q4, q2
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q3, q3, q2
veor q13, q13, q4
veor q14, q14, q3
vrev32.16 q13, q13
vrev32.16 q14, q14
vadd.i32 q8, q8, q13
vadd.i32 q9, q9, q14
veor q2, q7, q8
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q6, q9
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q4, q4, q2
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q3, q3, q2
veor q2, q13, q4
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q8, q8, q13
vadd.i32 q9, q9, q14
veor q2, q7, q8
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q6, q9
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q0, q0, q2
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q13, q13, q1
vrev32.16 q12, q12
vrev32.16 q13, q13
vadd.i32 q8, q8, q12
vadd.i32 q9, q9, q13
veor q2, q6, q8
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q0, q0, q2
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q13, q1
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
vadd.i32 q8, q8, q12
vadd.i32 q9, q9, q13
veor q2, q6, q8
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d16, [sp, #384]
vstr d17, [sp, #392]
vldr d16, [sp, #352]
vldr d17, [sp, #360]
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q4, q4, q2
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q15, q15, q3
vrev32.16 q14, q14
vrev32.16 q15, q15
vadd.i32 q10, q10, q14
vadd.i32 q11, q11, q15
veor q2, q8, q10
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q7, q11
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q4, q4, q2
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q15, q3
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q10, q10, q14
vadd.i32 q11, q11, q15
veor q2, q8, q10
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q7, q11
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q0, q0, q2
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q1, q1, q2
veor q15, q15, q0
veor q12, q12, q1
vrev32.16 q15, q15
vrev32.16 q12, q12
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q12
veor q2, q5, q10
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q8, q11
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q0, q0, q2
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q1, q1, q2
veor q2, q15, q0
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q12
veor q2, q5, q10
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q8, q11
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vstr d20, [sp, #416]
vstr d21, [sp, #424]
vldr d20, [sp, #384]
vldr d21, [sp, #392]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q4, q4, q2
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q3, q3, q2
veor q13, q13, q4
veor q14, q14, q3
vrev32.16 q13, q13
vrev32.16 q14, q14
vadd.i32 q10, q10, q13
vadd.i32 q9, q9, q14
veor q2, q7, q10
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q6, q9
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q4, q4, q2
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q3, q3, q2
veor q2, q13, q4
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q10, q10, q13
vadd.i32 q9, q9, q14
veor q2, q7, q10
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q6, q9
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q0, q0, q2
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q13, q13, q1
vrev32.16 q12, q12
vrev32.16 q13, q13
vadd.i32 q10, q10, q12
vadd.i32 q9, q9, q13
veor q2, q6, q10
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q0, q0, q2
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q13, q1
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
vadd.i32 q10, q10, q12
vadd.i32 q9, q9, q13
veor q2, q6, q10
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d18, [sp, #400]
vstr d19, [sp, #408]
vldr d18, [sp, #416]
vldr d19, [sp, #424]
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q4, q4, q2
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q15, q15, q3
vrev32.16 q14, q14
vrev32.16 q15, q15
vadd.i32 q9, q9, q14
vadd.i32 q11, q11, q15
veor q2, q8, q9
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q7, q11
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q4, q4, q2
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q15, q3
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q9, q9, q14
vadd.i32 q11, q11, q15
veor q2, q8, q9
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q7, q11
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q0, q0, q2
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q1, q1, q2
veor q15, q15, q0
veor q12, q12, q1
vrev32.16 q15, q15
vrev32.16 q12, q12
vadd.i32 q9, q9, q15
vadd.i32 q11, q11, q12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q8, q11
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q0, q0, q2
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q1, q1, q2
veor q2, q15, q0
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q9, q9, q15
vadd.i32 q11, q11, q12
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q8, q11
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vstr d22, [sp, #432]
vstr d23, [sp, #440]
vldr d22, [sp, #400]
vldr d23, [sp, #408]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q4, q4, q2
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q3, q3, q2
veor q13, q13, q4
veor q14, q14, q3
vrev32.16 q13, q13
vrev32.16 q14, q14
vadd.i32 q10, q10, q13
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q6, q11
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q4, q4, q2
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q3, q3, q2
veor q2, q13, q4
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q10, q10, q13
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q6, q11
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q0, q0, q2
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q13, q13, q1
vrev32.16 q12, q12
vrev32.16 q13, q13
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q13
veor q2, q6, q10
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
veor q2, q5, q11
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q0, q0, q2
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q13, q1
vshl.i32 q13, q2, #24
vsri.32 q13, q2, #8
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q13
veor q2, q6, q10
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
veor q2, q5, q11
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d26, [sp, #464]
vstr d27, [sp, #472]
vldr d26, [sp, #432]
vldr d27, [sp, #440]
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q4, q4, q2
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q15, q15, q3
vrev32.16 q14, q14
vrev32.16 q15, q15
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q15
veor q2, q8, q9
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q7, q13
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q4, q4, q2
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q15, q3
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q15
veor q2, q8, q9
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q7, q13
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q0, q0, q2
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q1, q1, q2
veor q15, q15, q0
veor q12, q12, q1
vrev32.16 q15, q15
vrev32.16 q12, q12
vadd.i32 q9, q9, q15
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q8, q13
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q0, q0, q2
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q1, q1, q2
veor q2, q15, q0
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q9, q9, q15
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q8, q13
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vstr d30, [sp, #496]
vstr d31, [sp, #504]
vldr d30, [sp, #464]
vldr d31, [sp, #472]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q4, q4, q2
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q3, q3, q2
veor q15, q15, q4
veor q14, q14, q3
vrev32.16 q15, q15
vrev32.16 q14, q14
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q6, q11
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q6
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q4, q4, q2
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q3, q3, q2
veor q2, q15, q4
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q6, q11
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q0, q0, q2
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q15, q15, q1
vrev32.16 q12, q12
vrev32.16 q15, q15
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q15
veor q2, q6, q10
vshl.i32 q6, q2, #20
vsri.32 q6, q2, #12
veor q2, q5, q11
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q6
vadd.i32 q1, q1, q5
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q0, q0, q2
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q15, q1
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q15
veor q2, q6, q10
vshl.i32 q6, q2, #25
vsri.32 q6, q2, #7
veor q2, q5, q11
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d12, [sp, #320]
vstr d13, [sp, #328]
vldr d12, [sp, #496]
vldr d13, [sp, #504]
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q4, q4, q2
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q6, q6, q3
vrev32.16 q14, q14
vrev32.16 q6, q6
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q6
veor q2, q8, q9
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q7, q13
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q8
vadd.i32 q3, q3, q7
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q4, q4, q2
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q6, q3
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q6
veor q2, q8, q9
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q7, q13
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q0, q0, q2
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q1, q1, q2
veor q6, q6, q0
veor q12, q12, q1
vrev32.16 q6, q6
vrev32.16 q12, q12
vadd.i32 q9, q9, q6
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q8, q13
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q8
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q0, q0, q2
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q1, q1, q2
veor q2, q6, q0
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q9, q9, q6
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q8, q13
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vstr d16, [sp, #352]
vstr d17, [sp, #360]
vldr d16, [sp, #320]
vldr d17, [sp, #328]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q4, q4, q2
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q3, q3, q2
veor q15, q15, q4
veor q14, q14, q3
vrev32.16 q15, q15
vrev32.16 q14, q14
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q8, q11
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q4, q4, q2
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q3, q3, q2
veor q2, q15, q4
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q10, q10, q15
vadd.i32 q11, q11, q14
veor q2, q7, q10
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q8, q11
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q5
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q0, q0, q2
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q15, q15, q1
vrev32.16 q12, q12
vrev32.16 q15, q15
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q15
veor q2, q8, q10
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q5, q11
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q5
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q0, q0, q2
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q15, q1
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q10, q10, q12
vadd.i32 q11, q11, q15
veor q2, q8, q10
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q5, q11
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d20, [sp, #384]
vstr d21, [sp, #392]
vldr d20, [sp, #352]
vldr d21, [sp, #360]
vadd.i32 q4, q4, q10
vadd.i32 q3, q3, q7
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q4, q4, q2
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q6, q6, q3
vrev32.16 q14, q14
vrev32.16 q6, q6
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q6
veor q2, q10, q9
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
veor q2, q7, q13
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q10
vadd.i32 q3, q3, q7
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q4, q4, q2
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q6, q3
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
vadd.i32 q9, q9, q14
vadd.i32 q13, q13, q6
veor q2, q10, q9
vshl.i32 q10, q2, #25
vsri.32 q10, q2, #7
veor q2, q7, q13
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q10
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q0, q0, q2
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q1, q1, q2
veor q6, q6, q0
veor q12, q12, q1
vrev32.16 q6, q6
vrev32.16 q12, q12
vadd.i32 q9, q9, q6
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q10, q13
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q10
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q0, q0, q2
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q1, q1, q2
veor q2, q6, q0
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q9, q9, q6
vadd.i32 q13, q13, q12
veor q2, q5, q9
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q10, q13
vshl.i32 q10, q2, #25
vsri.32 q10, q2, #7
vstr d18, [sp, #416]
vstr d19, [sp, #424]
vldr d18, [sp, #384]
vldr d19, [sp, #392]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q4, q4, q2
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q3, q3, q2
veor q15, q15, q4
veor q14, q14, q3
vrev32.16 q15, q15
vrev32.16 q14, q14
vadd.i32 q9, q9, q15
vadd.i32 q11, q11, q14
veor q2, q7, q9
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q8, q11
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q4, q4, q2
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q3, q3, q2
veor q2, q15, q4
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q9, q9, q15
vadd.i32 q11, q11, q14
veor q2, q7, q9
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q8, q11
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q5
vldr d4, [sp, #176]
vldr d5, [sp, #184]
vadd.i32 q0, q0, q2
vldr d4, [sp, #80]
vldr d5, [sp, #88]
vadd.i32 q1, q1, q2
veor q12, q12, q0
veor q15, q15, q1
vrev32.16 q12, q12
vrev32.16 q15, q15
vadd.i32 q9, q9, q12
vadd.i32 q11, q11, q15
veor q2, q8, q9
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
veor q2, q5, q11
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
vadd.i32 q0, q0, q8
vadd.i32 q1, q1, q5
vldr d4, [sp, #240]
vldr d5, [sp, #248]
vadd.i32 q0, q0, q2
vldr d4, [sp, #0]
vldr d5, [sp, #8]
vadd.i32 q1, q1, q2
veor q2, q12, q0
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
veor q2, q15, q1
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
vadd.i32 q9, q9, q12
vadd.i32 q11, q11, q15
veor q2, q8, q9
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q2, q5, q11
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
vstr d22, [sp, #400]
vstr d23, [sp, #408]
vldr d22, [sp, #416]
vldr d23, [sp, #424]
vadd.i32 q4, q4, q10
vadd.i32 q3, q3, q7
vldr d4, [sp, #16]
vldr d5, [sp, #24]
vadd.i32 q4, q4, q2
vldr d4, [sp, #128]
vldr d5, [sp, #136]
vadd.i32 q3, q3, q2
veor q14, q14, q4
veor q6, q6, q3
vrev32.16 q14, q14
vrev32.16 q6, q6
vadd.i32 q11, q11, q14
vadd.i32 q13, q13, q6
veor q2, q10, q11
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
veor q2, q7, q13
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
vadd.i32 q4, q4, q10
vadd.i32 q3, q3, q7
vldr d4, [sp, #144]
vldr d5, [sp, #152]
vadd.i32 q4, q4, q2
vldr d4, [sp, #96]
vldr d5, [sp, #104]
vadd.i32 q3, q3, q2
veor q2, q14, q4
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
veor q2, q6, q3
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
vadd.i32 q11, q11, q14
vadd.i32 q13, q13, q6
veor q2, q10, q11
vshl.i32 q10, q2, #25
vsri.32 q10, q2, #7
veor q2, q7, q13
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q10
vldr d4, [sp, #224]
vldr d5, [sp, #232]
vadd.i32 q0, q0, q2
vldr d4, [sp, #32]
vldr d5, [sp, #40]
vadd.i32 q1, q1, q2
veor q6, q6, q0
veor q12, q12, q1
vrev32.16 q6, q6
vrev32.16 q12, q12
vadd.i32 q11, q11, q6
vadd.i32 q13, q13, q12
veor q2, q5, q11
vshl.i32 q5, q2, #20
vsri.32 q5, q2, #12
veor q2, q10, q13
vshl.i32 q10, q2, #20
vsri.32 q10, q2, #12
vadd.i32 q0, q0, q5
vadd.i32 q1, q1, q10
vldr d4, [sp, #160]
vldr d5, [sp, #168]
vadd.i32 q0, q0, q2
vldr d4, [sp, #192]
vldr d5, [sp, #200]
vadd.i32 q1, q1, q2
veor q2, q6, q0
vshl.i32 q6, q2, #24
vsri.32 q6, q2, #8
veor q2, q12, q1
vshl.i32 q12, q2, #24
vsri.32 q12, q2, #8
vadd.i32 q11, q11, q6
vadd.i32 q13, q13, q12
veor q2, q5, q11
vshl.i32 q5, q2, #25
vsri.32 q5, q2, #7
veor q2, q10, q13
vshl.i32 q10, q2, #25
vsri.32 q10, q2, #7
vstr d24, [sp, #448]
vstr d25, [sp, #456]
vldr d24, [sp, #400]
vldr d25, [sp, #408]
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #48]
vldr d5, [sp, #56]
vadd.i32 q4, q4, q2
vldr d4, [sp, #112]
vldr d5, [sp, #120]
vadd.i32 q3, q3, q2
veor q15, q15, q4
veor q14, q14, q3
vrev32.16 q15, q15
vrev32.16 q14, q14
vadd.i32 q9, q9, q15
vadd.i32 q12, q12, q14
veor q2, q7, q9
vshl.i32 q7, q2, #20
vsri.32 q7, q2, #12
veor q2, q8, q12
vshl.i32 q8, q2, #20
vsri.32 q8, q2, #12
vadd.i32 q4, q4, q7
vadd.i32 q3, q3, q8
vldr d4, [sp, #64]
vldr d5, [sp, #72]
vadd.i32 q4, q4, q2
vldr d4, [sp, #208]
vldr d5, [sp, #216]
vadd.i32 q3, q3, q2
veor q2, q15, q4
vshl.i32 q15, q2, #24
vsri.32 q15, q2, #8
veor q2, q14, q3
vshl.i32 q14, q2, #24
vsri.32 q14, q2, #8
vadd.i32 q9, q9, q15
vadd.i32 q12, q12, q14
veor q2, q7, q9
vshl.i32 q7, q2, #25
vsri.32 q7, q2, #7
veor q2, q8, q12
vshl.i32 q8, q2, #25
vsri.32 q8, q2, #7
veor q0, q0, q9
veor q1, q1, q12
veor q4, q4, q11
veor q3, q3, q13
vldr d4, [sp, #448]
vldr d5, [sp, #456]
veor q8, q8, q2
veor q5, q5, q15
veor q10, q10, q14
veor q7, q7, q6
vmov q2, q4
vmov q4, q8
vmov q6, q10
mov r10, #0
subs r8, r8, #1
bne 1b
ldr r12, [sp, #692]
vst4.32 {{d0[0], d2[0], d4[0], d6[0]}}, [r12]!
vst4.32 {{d8[0], d10[0], d12[0], d14[0]}}, [r12]!
vst4.32 {{d0[1], d2[1], d4[1], d6[1]}}, [r12]!
vst4.32 {{d8[1], d10[1], d12[1], d14[1]}}, [r12]!
vst4.32 {{d1[0], d3[0], d5[0], d7[0]}}, [r12]!
vst4.32 {{d9[0], d11[0], d13[0], d15[0]}}, [r12]!
vst4.32 {{d1[1], d3[1], d5[1], d7[1]}}, [r12]!
vst4.32 {{d9[1], d11[1], d13[1], d15[1]}}, [r12]!
add sp, sp, #576
vpop {{d8-d15}}
pop {{r4-r11, pc}}
