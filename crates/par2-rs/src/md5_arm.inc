push {{r4-r11}}
add r2, r1, r2, lsl #6
ldm r0, {{r4-r7}}
2:
ldr r9, [r1]
ldr r8, [r3, #0]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #4]
and r10, r10, r5
add r4, r4, r8
eor r10, r10, r7
add r4, r4, r10
add r4, r5, r4, ror #25
ldr r8, [r3, #4]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #8]
and r10, r10, r4
add r7, r7, r8
eor r10, r10, r6
add r7, r7, r10
add r7, r4, r7, ror #20
ldr r8, [r3, #8]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #12]
and r10, r10, r7
add r6, r6, r8
eor r10, r10, r5
add r6, r6, r10
add r6, r7, r6, ror #15
ldr r8, [r3, #12]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #16]
and r10, r10, r6
add r5, r5, r8
eor r10, r10, r4
add r5, r5, r10
add r5, r6, r5, ror #10
ldr r8, [r3, #16]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #20]
and r10, r10, r5
add r4, r4, r8
eor r10, r10, r7
add r4, r4, r10
add r4, r5, r4, ror #25
ldr r8, [r3, #20]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #24]
and r10, r10, r4
add r7, r7, r8
eor r10, r10, r6
add r7, r7, r10
add r7, r4, r7, ror #20
ldr r8, [r3, #24]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #28]
and r10, r10, r7
add r6, r6, r8
eor r10, r10, r5
add r6, r6, r10
add r6, r7, r6, ror #15
ldr r8, [r3, #28]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #32]
and r10, r10, r6
add r5, r5, r8
eor r10, r10, r4
add r5, r5, r10
add r5, r6, r5, ror #10
ldr r8, [r3, #32]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #36]
and r10, r10, r5
add r4, r4, r8
eor r10, r10, r7
add r4, r4, r10
add r4, r5, r4, ror #25
ldr r8, [r3, #36]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #40]
and r10, r10, r4
add r7, r7, r8
eor r10, r10, r6
add r7, r7, r10
add r7, r4, r7, ror #20
ldr r8, [r3, #40]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #44]
and r10, r10, r7
add r6, r6, r8
eor r10, r10, r5
add r6, r6, r10
add r6, r7, r6, ror #15
ldr r8, [r3, #44]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #48]
and r10, r10, r6
add r5, r5, r8
eor r10, r10, r4
add r5, r5, r10
add r5, r6, r5, ror #10
ldr r8, [r3, #48]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #52]
and r10, r10, r5
add r4, r4, r8
eor r10, r10, r7
add r4, r4, r10
add r4, r5, r4, ror #25
ldr r8, [r3, #52]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #56]
and r10, r10, r4
add r7, r7, r8
eor r10, r10, r6
add r7, r7, r10
add r7, r4, r7, ror #20
ldr r8, [r3, #56]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #60]
and r10, r10, r7
add r6, r6, r8
eor r10, r10, r5
add r6, r6, r10
add r6, r7, r6, ror #15
ldr r8, [r3, #60]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #4]
and r10, r10, r6
add r5, r5, r8
eor r10, r10, r4
add r5, r5, r10
add r5, r6, r5, ror #10
ldr r8, [r3, #64]
add r4, r4, r9
bic r10, r6, r7
ldr r9, [r1, #24]
add r4, r4, r8
and r8, r5, r7
add r4, r4, r10
add r4, r4, r8
add r4, r5, r4, ror #27
ldr r8, [r3, #68]
add r7, r7, r9
bic r10, r5, r6
ldr r9, [r1, #44]
add r7, r7, r8
and r8, r4, r6
add r7, r7, r10
add r7, r7, r8
add r7, r4, r7, ror #23
ldr r8, [r3, #72]
add r6, r6, r9
bic r10, r4, r5
ldr r9, [r1, #0]
add r6, r6, r8
and r8, r7, r5
add r6, r6, r10
add r6, r6, r8
add r6, r7, r6, ror #18
ldr r8, [r3, #76]
add r5, r5, r9
bic r10, r7, r4
ldr r9, [r1, #20]
add r5, r5, r8
and r8, r6, r4
add r5, r5, r10
add r5, r5, r8
add r5, r6, r5, ror #12
ldr r8, [r3, #80]
add r4, r4, r9
bic r10, r6, r7
ldr r9, [r1, #40]
add r4, r4, r8
and r8, r5, r7
add r4, r4, r10
add r4, r4, r8
add r4, r5, r4, ror #27
ldr r8, [r3, #84]
add r7, r7, r9
bic r10, r5, r6
ldr r9, [r1, #60]
add r7, r7, r8
and r8, r4, r6
add r7, r7, r10
add r7, r7, r8
add r7, r4, r7, ror #23
ldr r8, [r3, #88]
add r6, r6, r9
bic r10, r4, r5
ldr r9, [r1, #16]
add r6, r6, r8
and r8, r7, r5
add r6, r6, r10
add r6, r6, r8
add r6, r7, r6, ror #18
ldr r8, [r3, #92]
add r5, r5, r9
bic r10, r7, r4
ldr r9, [r1, #36]
add r5, r5, r8
and r8, r6, r4
add r5, r5, r10
add r5, r5, r8
add r5, r6, r5, ror #12
ldr r8, [r3, #96]
add r4, r4, r9
bic r10, r6, r7
ldr r9, [r1, #56]
add r4, r4, r8
and r8, r5, r7
add r4, r4, r10
add r4, r4, r8
add r4, r5, r4, ror #27
ldr r8, [r3, #100]
add r7, r7, r9
bic r10, r5, r6
ldr r9, [r1, #12]
add r7, r7, r8
and r8, r4, r6
add r7, r7, r10
add r7, r7, r8
add r7, r4, r7, ror #23
ldr r8, [r3, #104]
add r6, r6, r9
bic r10, r4, r5
ldr r9, [r1, #32]
add r6, r6, r8
and r8, r7, r5
add r6, r6, r10
add r6, r6, r8
add r6, r7, r6, ror #18
ldr r8, [r3, #108]
add r5, r5, r9
bic r10, r7, r4
ldr r9, [r1, #52]
add r5, r5, r8
and r8, r6, r4
add r5, r5, r10
add r5, r5, r8
add r5, r6, r5, ror #12
ldr r8, [r3, #112]
add r4, r4, r9
bic r10, r6, r7
ldr r9, [r1, #8]
add r4, r4, r8
and r8, r5, r7
add r4, r4, r10
add r4, r4, r8
add r4, r5, r4, ror #27
ldr r8, [r3, #116]
add r7, r7, r9
bic r10, r5, r6
ldr r9, [r1, #28]
add r7, r7, r8
and r8, r4, r6
add r7, r7, r10
add r7, r7, r8
add r7, r4, r7, ror #23
ldr r8, [r3, #120]
add r6, r6, r9
bic r10, r4, r5
ldr r9, [r1, #48]
add r6, r6, r8
and r8, r7, r5
add r6, r6, r10
add r6, r6, r8
add r6, r7, r6, ror #18
ldr r8, [r3, #124]
add r5, r5, r9
bic r10, r7, r4
ldr r9, [r1, #20]
add r5, r5, r8
and r8, r6, r4
add r5, r5, r10
add r5, r5, r8
add r5, r6, r5, ror #12
ldr r8, [r3, #128]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #32]
eor r10, r10, r5
add r4, r4, r8
add r4, r4, r10
add r4, r5, r4, ror #28
ldr r8, [r3, #132]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #44]
eor r10, r10, r4
add r7, r7, r8
add r7, r7, r10
add r7, r4, r7, ror #21
ldr r8, [r3, #136]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #56]
eor r10, r10, r7
add r6, r6, r8
add r6, r6, r10
add r6, r7, r6, ror #16
ldr r8, [r3, #140]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #4]
eor r10, r10, r6
add r5, r5, r8
add r5, r5, r10
add r5, r6, r5, ror #9
ldr r8, [r3, #144]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #16]
eor r10, r10, r5
add r4, r4, r8
add r4, r4, r10
add r4, r5, r4, ror #28
ldr r8, [r3, #148]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #28]
eor r10, r10, r4
add r7, r7, r8
add r7, r7, r10
add r7, r4, r7, ror #21
ldr r8, [r3, #152]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #40]
eor r10, r10, r7
add r6, r6, r8
add r6, r6, r10
add r6, r7, r6, ror #16
ldr r8, [r3, #156]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #52]
eor r10, r10, r6
add r5, r5, r8
add r5, r5, r10
add r5, r6, r5, ror #9
ldr r8, [r3, #160]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #0]
eor r10, r10, r5
add r4, r4, r8
add r4, r4, r10
add r4, r5, r4, ror #28
ldr r8, [r3, #164]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #12]
eor r10, r10, r4
add r7, r7, r8
add r7, r7, r10
add r7, r4, r7, ror #21
ldr r8, [r3, #168]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #24]
eor r10, r10, r7
add r6, r6, r8
add r6, r6, r10
add r6, r7, r6, ror #16
ldr r8, [r3, #172]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #36]
eor r10, r10, r6
add r5, r5, r8
add r5, r5, r10
add r5, r6, r5, ror #9
ldr r8, [r3, #176]
add r4, r4, r9
eor r10, r6, r7
ldr r9, [r1, #48]
eor r10, r10, r5
add r4, r4, r8
add r4, r4, r10
add r4, r5, r4, ror #28
ldr r8, [r3, #180]
add r7, r7, r9
eor r10, r5, r6
ldr r9, [r1, #60]
eor r10, r10, r4
add r7, r7, r8
add r7, r7, r10
add r7, r4, r7, ror #21
ldr r8, [r3, #184]
add r6, r6, r9
eor r10, r4, r5
ldr r9, [r1, #8]
eor r10, r10, r7
add r6, r6, r8
add r6, r6, r10
add r6, r7, r6, ror #16
ldr r8, [r3, #188]
add r5, r5, r9
eor r10, r7, r4
ldr r9, [r1, #0]
eor r10, r10, r6
add r5, r5, r8
add r5, r5, r10
add r5, r6, r5, ror #9
ldr r8, [r3, #192]
add r4, r4, r9
bic r10, r7, r5
ldr r9, [r1, #28]
eor r10, r10, r6
add r4, r4, r8
sub r4, r4, r10
add r4, r5, r4, ror #26
ldr r8, [r3, #196]
add r7, r7, r9
bic r10, r6, r4
ldr r9, [r1, #56]
eor r10, r10, r5
add r7, r7, r8
sub r7, r7, r10
add r7, r4, r7, ror #22
ldr r8, [r3, #200]
add r6, r6, r9
bic r10, r5, r7
ldr r9, [r1, #20]
eor r10, r10, r4
add r6, r6, r8
sub r6, r6, r10
add r6, r7, r6, ror #17
ldr r8, [r3, #204]
add r5, r5, r9
bic r10, r4, r6
ldr r9, [r1, #48]
eor r10, r10, r7
add r5, r5, r8
sub r5, r5, r10
add r5, r6, r5, ror #11
ldr r8, [r3, #208]
add r4, r4, r9
bic r10, r7, r5
ldr r9, [r1, #12]
eor r10, r10, r6
add r4, r4, r8
sub r4, r4, r10
add r4, r5, r4, ror #26
ldr r8, [r3, #212]
add r7, r7, r9
bic r10, r6, r4
ldr r9, [r1, #40]
eor r10, r10, r5
add r7, r7, r8
sub r7, r7, r10
add r7, r4, r7, ror #22
ldr r8, [r3, #216]
add r6, r6, r9
bic r10, r5, r7
ldr r9, [r1, #4]
eor r10, r10, r4
add r6, r6, r8
sub r6, r6, r10
add r6, r7, r6, ror #17
ldr r8, [r3, #220]
add r5, r5, r9
bic r10, r4, r6
ldr r9, [r1, #32]
eor r10, r10, r7
add r5, r5, r8
sub r5, r5, r10
add r5, r6, r5, ror #11
ldr r8, [r3, #224]
add r4, r4, r9
bic r10, r7, r5
ldr r9, [r1, #60]
eor r10, r10, r6
add r4, r4, r8
sub r4, r4, r10
add r4, r5, r4, ror #26
ldr r8, [r3, #228]
add r7, r7, r9
bic r10, r6, r4
ldr r9, [r1, #24]
eor r10, r10, r5
add r7, r7, r8
sub r7, r7, r10
add r7, r4, r7, ror #22
ldr r8, [r3, #232]
add r6, r6, r9
bic r10, r5, r7
ldr r9, [r1, #52]
eor r10, r10, r4
add r6, r6, r8
sub r6, r6, r10
add r6, r7, r6, ror #17
ldr r8, [r3, #236]
add r5, r5, r9
bic r10, r4, r6
ldr r9, [r1, #16]
eor r10, r10, r7
add r5, r5, r8
sub r5, r5, r10
add r5, r6, r5, ror #11
ldr r8, [r3, #240]
add r4, r4, r9
bic r10, r7, r5
ldr r9, [r1, #44]
eor r10, r10, r6
add r4, r4, r8
sub r4, r4, r10
add r4, r5, r4, ror #26
ldr r8, [r3, #244]
add r7, r7, r9
bic r10, r6, r4
ldr r9, [r1, #8]
eor r10, r10, r5
add r7, r7, r8
sub r7, r7, r10
add r7, r4, r7, ror #22
ldr r8, [r3, #248]
add r6, r6, r9
bic r10, r5, r7
ldr r9, [r1, #36]
eor r10, r10, r4
add r6, r6, r8
sub r6, r6, r10
add r6, r7, r6, ror #17
ldr r8, [r3, #252]
add r5, r5, r9
bic r10, r4, r6
eor r10, r10, r7
add r5, r5, r8
sub r5, r5, r10
add r5, r6, r5, ror #11
ldm r0, {{r8-r11}}
add r4, r4, r8
add r5, r5, r9
add r6, r6, r10
add r7, r7, r11
stm r0, {{r4-r7}}
add r1, r1, #64
cmp r1, r2
bne 2b
pop {{r4-r11}}
bx lr
