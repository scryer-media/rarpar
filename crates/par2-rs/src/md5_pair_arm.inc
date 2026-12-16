push {{r4-r11, lr}}
push {{r0, r1}}
ldr r12, [sp, #44]
ldr r1, [sp, #48]
add lr, r2, r12, lsl #6
ldm r0, {{r4-r7}}
ldr r0, [sp, #4]
ldm r0, {{r8-r11}}
2:
ldr r0, [r2]
ldr r12, [r3]
add r4, r4, r0
ldr r0, [r1, #0]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
and r12, r12, r9
and r0, r0, r5
eor r12, r12, r11
eor r0, r0, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #4]
ldr r12, [r3, #4]
add r4, r5, r4, ror #25
add r8, r9, r8, ror #25
add r7, r7, r0
ldr r0, [r1, #4]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
and r12, r12, r8
and r0, r0, r4
eor r12, r12, r10
eor r0, r0, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #8]
ldr r12, [r3, #8]
add r7, r4, r7, ror #20
add r11, r8, r11, ror #20
add r6, r6, r0
ldr r0, [r1, #8]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
and r12, r12, r11
and r0, r0, r7
eor r12, r12, r9
eor r0, r0, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #12]
ldr r12, [r3, #12]
add r6, r7, r6, ror #15
add r10, r11, r10, ror #15
add r5, r5, r0
ldr r0, [r1, #12]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
and r12, r12, r10
and r0, r0, r6
eor r12, r12, r8
eor r0, r0, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #16]
ldr r12, [r3, #16]
add r5, r6, r5, ror #10
add r9, r10, r9, ror #10
add r4, r4, r0
ldr r0, [r1, #16]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
and r12, r12, r9
and r0, r0, r5
eor r12, r12, r11
eor r0, r0, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #20]
ldr r12, [r3, #20]
add r4, r5, r4, ror #25
add r8, r9, r8, ror #25
add r7, r7, r0
ldr r0, [r1, #20]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
and r12, r12, r8
and r0, r0, r4
eor r12, r12, r10
eor r0, r0, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #24]
ldr r12, [r3, #24]
add r7, r4, r7, ror #20
add r11, r8, r11, ror #20
add r6, r6, r0
ldr r0, [r1, #24]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
and r12, r12, r11
and r0, r0, r7
eor r12, r12, r9
eor r0, r0, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #28]
ldr r12, [r3, #28]
add r6, r7, r6, ror #15
add r10, r11, r10, ror #15
add r5, r5, r0
ldr r0, [r1, #28]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
and r12, r12, r10
and r0, r0, r6
eor r12, r12, r8
eor r0, r0, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #32]
ldr r12, [r3, #32]
add r5, r6, r5, ror #10
add r9, r10, r9, ror #10
add r4, r4, r0
ldr r0, [r1, #32]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
and r12, r12, r9
and r0, r0, r5
eor r12, r12, r11
eor r0, r0, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #36]
ldr r12, [r3, #36]
add r4, r5, r4, ror #25
add r8, r9, r8, ror #25
add r7, r7, r0
ldr r0, [r1, #36]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
and r12, r12, r8
and r0, r0, r4
eor r12, r12, r10
eor r0, r0, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #40]
ldr r12, [r3, #40]
add r7, r4, r7, ror #20
add r11, r8, r11, ror #20
add r6, r6, r0
ldr r0, [r1, #40]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
and r12, r12, r11
and r0, r0, r7
eor r12, r12, r9
eor r0, r0, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #44]
ldr r12, [r3, #44]
add r6, r7, r6, ror #15
add r10, r11, r10, ror #15
add r5, r5, r0
ldr r0, [r1, #44]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
and r12, r12, r10
and r0, r0, r6
eor r12, r12, r8
eor r0, r0, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #48]
ldr r12, [r3, #48]
add r5, r6, r5, ror #10
add r9, r10, r9, ror #10
add r4, r4, r0
ldr r0, [r1, #48]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
and r12, r12, r9
and r0, r0, r5
eor r12, r12, r11
eor r0, r0, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #52]
ldr r12, [r3, #52]
add r4, r5, r4, ror #25
add r8, r9, r8, ror #25
add r7, r7, r0
ldr r0, [r1, #52]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
and r12, r12, r8
and r0, r0, r4
eor r12, r12, r10
eor r0, r0, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #56]
ldr r12, [r3, #56]
add r7, r4, r7, ror #20
add r11, r8, r11, ror #20
add r6, r6, r0
ldr r0, [r1, #56]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
and r12, r12, r11
and r0, r0, r7
eor r12, r12, r9
eor r0, r0, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #60]
ldr r12, [r3, #60]
add r6, r7, r6, ror #15
add r10, r11, r10, ror #15
add r5, r5, r0
ldr r0, [r1, #60]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
and r12, r12, r10
and r0, r0, r6
eor r12, r12, r8
eor r0, r0, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #4]
ldr r12, [r3, #4]
add r5, r6, r5, ror #10
add r9, r10, r9, ror #10
add r4, r4, r0
ldr r0, [r1, #64]
add r8, r8, r12
bic r12, r10, r11
add r4, r4, r0
add r8, r8, r0
bic r0, r6, r7
add r8, r8, r12
add r4, r4, r0
and r12, r9, r11
and r0, r5, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #24]
ldr r12, [r3, #24]
add r4, r5, r4, ror #27
add r8, r9, r8, ror #27
add r7, r7, r0
ldr r0, [r1, #68]
add r11, r11, r12
bic r12, r9, r10
add r7, r7, r0
add r11, r11, r0
bic r0, r5, r6
add r11, r11, r12
add r7, r7, r0
and r12, r8, r10
and r0, r4, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #44]
ldr r12, [r3, #44]
add r7, r4, r7, ror #23
add r11, r8, r11, ror #23
add r6, r6, r0
ldr r0, [r1, #72]
add r10, r10, r12
bic r12, r8, r9
add r6, r6, r0
add r10, r10, r0
bic r0, r4, r5
add r10, r10, r12
add r6, r6, r0
and r12, r11, r9
and r0, r7, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #0]
ldr r12, [r3, #0]
add r6, r7, r6, ror #18
add r10, r11, r10, ror #18
add r5, r5, r0
ldr r0, [r1, #76]
add r9, r9, r12
bic r12, r11, r8
add r5, r5, r0
add r9, r9, r0
bic r0, r7, r4
add r9, r9, r12
add r5, r5, r0
and r12, r10, r8
and r0, r6, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #20]
ldr r12, [r3, #20]
add r5, r6, r5, ror #12
add r9, r10, r9, ror #12
add r4, r4, r0
ldr r0, [r1, #80]
add r8, r8, r12
bic r12, r10, r11
add r4, r4, r0
add r8, r8, r0
bic r0, r6, r7
add r8, r8, r12
add r4, r4, r0
and r12, r9, r11
and r0, r5, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #40]
ldr r12, [r3, #40]
add r4, r5, r4, ror #27
add r8, r9, r8, ror #27
add r7, r7, r0
ldr r0, [r1, #84]
add r11, r11, r12
bic r12, r9, r10
add r7, r7, r0
add r11, r11, r0
bic r0, r5, r6
add r11, r11, r12
add r7, r7, r0
and r12, r8, r10
and r0, r4, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #60]
ldr r12, [r3, #60]
add r7, r4, r7, ror #23
add r11, r8, r11, ror #23
add r6, r6, r0
ldr r0, [r1, #88]
add r10, r10, r12
bic r12, r8, r9
add r6, r6, r0
add r10, r10, r0
bic r0, r4, r5
add r10, r10, r12
add r6, r6, r0
and r12, r11, r9
and r0, r7, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #16]
ldr r12, [r3, #16]
add r6, r7, r6, ror #18
add r10, r11, r10, ror #18
add r5, r5, r0
ldr r0, [r1, #92]
add r9, r9, r12
bic r12, r11, r8
add r5, r5, r0
add r9, r9, r0
bic r0, r7, r4
add r9, r9, r12
add r5, r5, r0
and r12, r10, r8
and r0, r6, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #36]
ldr r12, [r3, #36]
add r5, r6, r5, ror #12
add r9, r10, r9, ror #12
add r4, r4, r0
ldr r0, [r1, #96]
add r8, r8, r12
bic r12, r10, r11
add r4, r4, r0
add r8, r8, r0
bic r0, r6, r7
add r8, r8, r12
add r4, r4, r0
and r12, r9, r11
and r0, r5, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #56]
ldr r12, [r3, #56]
add r4, r5, r4, ror #27
add r8, r9, r8, ror #27
add r7, r7, r0
ldr r0, [r1, #100]
add r11, r11, r12
bic r12, r9, r10
add r7, r7, r0
add r11, r11, r0
bic r0, r5, r6
add r11, r11, r12
add r7, r7, r0
and r12, r8, r10
and r0, r4, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #12]
ldr r12, [r3, #12]
add r7, r4, r7, ror #23
add r11, r8, r11, ror #23
add r6, r6, r0
ldr r0, [r1, #104]
add r10, r10, r12
bic r12, r8, r9
add r6, r6, r0
add r10, r10, r0
bic r0, r4, r5
add r10, r10, r12
add r6, r6, r0
and r12, r11, r9
and r0, r7, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #32]
ldr r12, [r3, #32]
add r6, r7, r6, ror #18
add r10, r11, r10, ror #18
add r5, r5, r0
ldr r0, [r1, #108]
add r9, r9, r12
bic r12, r11, r8
add r5, r5, r0
add r9, r9, r0
bic r0, r7, r4
add r9, r9, r12
add r5, r5, r0
and r12, r10, r8
and r0, r6, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #52]
ldr r12, [r3, #52]
add r5, r6, r5, ror #12
add r9, r10, r9, ror #12
add r4, r4, r0
ldr r0, [r1, #112]
add r8, r8, r12
bic r12, r10, r11
add r4, r4, r0
add r8, r8, r0
bic r0, r6, r7
add r8, r8, r12
add r4, r4, r0
and r12, r9, r11
and r0, r5, r7
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #8]
ldr r12, [r3, #8]
add r4, r5, r4, ror #27
add r8, r9, r8, ror #27
add r7, r7, r0
ldr r0, [r1, #116]
add r11, r11, r12
bic r12, r9, r10
add r7, r7, r0
add r11, r11, r0
bic r0, r5, r6
add r11, r11, r12
add r7, r7, r0
and r12, r8, r10
and r0, r4, r6
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #28]
ldr r12, [r3, #28]
add r7, r4, r7, ror #23
add r11, r8, r11, ror #23
add r6, r6, r0
ldr r0, [r1, #120]
add r10, r10, r12
bic r12, r8, r9
add r6, r6, r0
add r10, r10, r0
bic r0, r4, r5
add r10, r10, r12
add r6, r6, r0
and r12, r11, r9
and r0, r7, r5
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #48]
ldr r12, [r3, #48]
add r6, r7, r6, ror #18
add r10, r11, r10, ror #18
add r5, r5, r0
ldr r0, [r1, #124]
add r9, r9, r12
bic r12, r11, r8
add r5, r5, r0
add r9, r9, r0
bic r0, r7, r4
add r9, r9, r12
add r5, r5, r0
and r12, r10, r8
and r0, r6, r4
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #20]
ldr r12, [r3, #20]
add r5, r6, r5, ror #12
add r9, r10, r9, ror #12
add r4, r4, r0
ldr r0, [r1, #128]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
eor r12, r12, r9
eor r0, r0, r5
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #32]
ldr r12, [r3, #32]
add r4, r5, r4, ror #28
add r8, r9, r8, ror #28
add r7, r7, r0
ldr r0, [r1, #132]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
eor r12, r12, r8
eor r0, r0, r4
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #44]
ldr r12, [r3, #44]
add r7, r4, r7, ror #21
add r11, r8, r11, ror #21
add r6, r6, r0
ldr r0, [r1, #136]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
eor r12, r12, r11
eor r0, r0, r7
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #56]
ldr r12, [r3, #56]
add r6, r7, r6, ror #16
add r10, r11, r10, ror #16
add r5, r5, r0
ldr r0, [r1, #140]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
eor r12, r12, r10
eor r0, r0, r6
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #4]
ldr r12, [r3, #4]
add r5, r6, r5, ror #9
add r9, r10, r9, ror #9
add r4, r4, r0
ldr r0, [r1, #144]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
eor r12, r12, r9
eor r0, r0, r5
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #16]
ldr r12, [r3, #16]
add r4, r5, r4, ror #28
add r8, r9, r8, ror #28
add r7, r7, r0
ldr r0, [r1, #148]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
eor r12, r12, r8
eor r0, r0, r4
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #28]
ldr r12, [r3, #28]
add r7, r4, r7, ror #21
add r11, r8, r11, ror #21
add r6, r6, r0
ldr r0, [r1, #152]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
eor r12, r12, r11
eor r0, r0, r7
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #40]
ldr r12, [r3, #40]
add r6, r7, r6, ror #16
add r10, r11, r10, ror #16
add r5, r5, r0
ldr r0, [r1, #156]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
eor r12, r12, r10
eor r0, r0, r6
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #52]
ldr r12, [r3, #52]
add r5, r6, r5, ror #9
add r9, r10, r9, ror #9
add r4, r4, r0
ldr r0, [r1, #160]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
eor r12, r12, r9
eor r0, r0, r5
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #0]
ldr r12, [r3, #0]
add r4, r5, r4, ror #28
add r8, r9, r8, ror #28
add r7, r7, r0
ldr r0, [r1, #164]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
eor r12, r12, r8
eor r0, r0, r4
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #12]
ldr r12, [r3, #12]
add r7, r4, r7, ror #21
add r11, r8, r11, ror #21
add r6, r6, r0
ldr r0, [r1, #168]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
eor r12, r12, r11
eor r0, r0, r7
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #24]
ldr r12, [r3, #24]
add r6, r7, r6, ror #16
add r10, r11, r10, ror #16
add r5, r5, r0
ldr r0, [r1, #172]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
eor r12, r12, r10
eor r0, r0, r6
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #36]
ldr r12, [r3, #36]
add r5, r6, r5, ror #9
add r9, r10, r9, ror #9
add r4, r4, r0
ldr r0, [r1, #176]
add r8, r8, r12
eor r12, r10, r11
add r4, r4, r0
add r8, r8, r0
eor r0, r6, r7
eor r12, r12, r9
eor r0, r0, r5
add r8, r8, r12
add r4, r4, r0
ldr r0, [r2, #48]
ldr r12, [r3, #48]
add r4, r5, r4, ror #28
add r8, r9, r8, ror #28
add r7, r7, r0
ldr r0, [r1, #180]
add r11, r11, r12
eor r12, r9, r10
add r7, r7, r0
add r11, r11, r0
eor r0, r5, r6
eor r12, r12, r8
eor r0, r0, r4
add r11, r11, r12
add r7, r7, r0
ldr r0, [r2, #60]
ldr r12, [r3, #60]
add r7, r4, r7, ror #21
add r11, r8, r11, ror #21
add r6, r6, r0
ldr r0, [r1, #184]
add r10, r10, r12
eor r12, r8, r9
add r6, r6, r0
add r10, r10, r0
eor r0, r4, r5
eor r12, r12, r11
eor r0, r0, r7
add r10, r10, r12
add r6, r6, r0
ldr r0, [r2, #8]
ldr r12, [r3, #8]
add r6, r7, r6, ror #16
add r10, r11, r10, ror #16
add r5, r5, r0
ldr r0, [r1, #188]
add r9, r9, r12
eor r12, r11, r8
add r5, r5, r0
add r9, r9, r0
eor r0, r7, r4
eor r12, r12, r10
eor r0, r0, r6
add r9, r9, r12
add r5, r5, r0
ldr r0, [r2, #0]
ldr r12, [r3, #0]
add r5, r6, r5, ror #9
add r9, r10, r9, ror #9
add r4, r4, r0
ldr r0, [r1, #192]
add r8, r8, r12
bic r12, r11, r9
add r4, r4, r0
add r8, r8, r0
bic r0, r7, r5
eor r12, r12, r10
eor r0, r0, r6
sub r8, r8, r12
sub r4, r4, r0
ldr r0, [r2, #28]
ldr r12, [r3, #28]
add r4, r5, r4, ror #26
add r8, r9, r8, ror #26
add r7, r7, r0
ldr r0, [r1, #196]
add r11, r11, r12
bic r12, r10, r8
add r7, r7, r0
add r11, r11, r0
bic r0, r6, r4
eor r12, r12, r9
eor r0, r0, r5
sub r11, r11, r12
sub r7, r7, r0
ldr r0, [r2, #56]
ldr r12, [r3, #56]
add r7, r4, r7, ror #22
add r11, r8, r11, ror #22
add r6, r6, r0
ldr r0, [r1, #200]
add r10, r10, r12
bic r12, r9, r11
add r6, r6, r0
add r10, r10, r0
bic r0, r5, r7
eor r12, r12, r8
eor r0, r0, r4
sub r10, r10, r12
sub r6, r6, r0
ldr r0, [r2, #20]
ldr r12, [r3, #20]
add r6, r7, r6, ror #17
add r10, r11, r10, ror #17
add r5, r5, r0
ldr r0, [r1, #204]
add r9, r9, r12
bic r12, r8, r10
add r5, r5, r0
add r9, r9, r0
bic r0, r4, r6
eor r12, r12, r11
eor r0, r0, r7
sub r9, r9, r12
sub r5, r5, r0
ldr r0, [r2, #48]
ldr r12, [r3, #48]
add r5, r6, r5, ror #11
add r9, r10, r9, ror #11
add r4, r4, r0
ldr r0, [r1, #208]
add r8, r8, r12
bic r12, r11, r9
add r4, r4, r0
add r8, r8, r0
bic r0, r7, r5
eor r12, r12, r10
eor r0, r0, r6
sub r8, r8, r12
sub r4, r4, r0
ldr r0, [r2, #12]
ldr r12, [r3, #12]
add r4, r5, r4, ror #26
add r8, r9, r8, ror #26
add r7, r7, r0
ldr r0, [r1, #212]
add r11, r11, r12
bic r12, r10, r8
add r7, r7, r0
add r11, r11, r0
bic r0, r6, r4
eor r12, r12, r9
eor r0, r0, r5
sub r11, r11, r12
sub r7, r7, r0
ldr r0, [r2, #40]
ldr r12, [r3, #40]
add r7, r4, r7, ror #22
add r11, r8, r11, ror #22
add r6, r6, r0
ldr r0, [r1, #216]
add r10, r10, r12
bic r12, r9, r11
add r6, r6, r0
add r10, r10, r0
bic r0, r5, r7
eor r12, r12, r8
eor r0, r0, r4
sub r10, r10, r12
sub r6, r6, r0
ldr r0, [r2, #4]
ldr r12, [r3, #4]
add r6, r7, r6, ror #17
add r10, r11, r10, ror #17
add r5, r5, r0
ldr r0, [r1, #220]
add r9, r9, r12
bic r12, r8, r10
add r5, r5, r0
add r9, r9, r0
bic r0, r4, r6
eor r12, r12, r11
eor r0, r0, r7
sub r9, r9, r12
sub r5, r5, r0
ldr r0, [r2, #32]
ldr r12, [r3, #32]
add r5, r6, r5, ror #11
add r9, r10, r9, ror #11
add r4, r4, r0
ldr r0, [r1, #224]
add r8, r8, r12
bic r12, r11, r9
add r4, r4, r0
add r8, r8, r0
bic r0, r7, r5
eor r12, r12, r10
eor r0, r0, r6
sub r8, r8, r12
sub r4, r4, r0
ldr r0, [r2, #60]
ldr r12, [r3, #60]
add r4, r5, r4, ror #26
add r8, r9, r8, ror #26
add r7, r7, r0
ldr r0, [r1, #228]
add r11, r11, r12
bic r12, r10, r8
add r7, r7, r0
add r11, r11, r0
bic r0, r6, r4
eor r12, r12, r9
eor r0, r0, r5
sub r11, r11, r12
sub r7, r7, r0
ldr r0, [r2, #24]
ldr r12, [r3, #24]
add r7, r4, r7, ror #22
add r11, r8, r11, ror #22
add r6, r6, r0
ldr r0, [r1, #232]
add r10, r10, r12
bic r12, r9, r11
add r6, r6, r0
add r10, r10, r0
bic r0, r5, r7
eor r12, r12, r8
eor r0, r0, r4
sub r10, r10, r12
sub r6, r6, r0
ldr r0, [r2, #52]
ldr r12, [r3, #52]
add r6, r7, r6, ror #17
add r10, r11, r10, ror #17
add r5, r5, r0
ldr r0, [r1, #236]
add r9, r9, r12
bic r12, r8, r10
add r5, r5, r0
add r9, r9, r0
bic r0, r4, r6
eor r12, r12, r11
eor r0, r0, r7
sub r9, r9, r12
sub r5, r5, r0
ldr r0, [r2, #16]
ldr r12, [r3, #16]
add r5, r6, r5, ror #11
add r9, r10, r9, ror #11
add r4, r4, r0
ldr r0, [r1, #240]
add r8, r8, r12
bic r12, r11, r9
add r4, r4, r0
add r8, r8, r0
bic r0, r7, r5
eor r12, r12, r10
eor r0, r0, r6
sub r8, r8, r12
sub r4, r4, r0
ldr r0, [r2, #44]
ldr r12, [r3, #44]
add r4, r5, r4, ror #26
add r8, r9, r8, ror #26
add r7, r7, r0
ldr r0, [r1, #244]
add r11, r11, r12
bic r12, r10, r8
add r7, r7, r0
add r11, r11, r0
bic r0, r6, r4
eor r12, r12, r9
eor r0, r0, r5
sub r11, r11, r12
sub r7, r7, r0
ldr r0, [r2, #8]
ldr r12, [r3, #8]
add r7, r4, r7, ror #22
add r11, r8, r11, ror #22
add r6, r6, r0
ldr r0, [r1, #248]
add r10, r10, r12
bic r12, r9, r11
add r6, r6, r0
add r10, r10, r0
bic r0, r5, r7
eor r12, r12, r8
eor r0, r0, r4
sub r10, r10, r12
sub r6, r6, r0
ldr r0, [r2, #36]
ldr r12, [r3, #36]
add r6, r7, r6, ror #17
add r10, r11, r10, ror #17
add r5, r5, r0
ldr r0, [r1, #252]
add r9, r9, r12
bic r12, r8, r10
add r5, r5, r0
add r9, r9, r0
bic r0, r4, r6
eor r12, r12, r11
eor r0, r0, r7
sub r9, r9, r12
sub r5, r5, r0
add r5, r6, r5, ror #11
add r9, r10, r9, ror #11
ldr r0, [sp]
ldr r12, [r0, #0]
add r4, r4, r12
ldr r12, [r0, #4]
add r5, r5, r12
ldr r12, [r0, #8]
add r6, r6, r12
ldr r12, [r0, #12]
add r7, r7, r12
stm r0, {{r4-r7}}
ldr r0, [sp, #4]
ldr r12, [r0, #0]
add r8, r8, r12
ldr r12, [r0, #4]
add r9, r9, r12
ldr r12, [r0, #8]
add r10, r10, r12
ldr r12, [r0, #12]
add r11, r11, r12
stm r0, {{r8-r11}}
add r2, r2, #64
add r3, r3, #64
cmp r2, lr
bne 2b
add sp, sp, #8
pop {{r4-r11, pc}}
