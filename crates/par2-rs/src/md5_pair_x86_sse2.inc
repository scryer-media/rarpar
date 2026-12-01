movdqu 0({x}), %xmm8
movdqu 0({y}), %xmm5
movdqa 0({k}), %xmm4
movdqa %xmm8, %xmm9
punpcklqdq %xmm5, %xmm8
punpckhqdq %xmm5, %xmm9
movdqa 16({k}), %xmm5
paddd %xmm8, %xmm4
paddd %xmm9, %xmm5
movdqa %xmm3, %xmm6
pxor %xmm2, %xmm6
pand %xmm1, %xmm6
pxor %xmm3, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $25, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm1, %xmm6
pand %xmm0, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $20, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm0, %xmm6
pand %xmm3, %xmm6
pxor %xmm1, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $15, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm3, %xmm6
pand %xmm2, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $10, %xmm1
paddd %xmm2, %xmm1
movdqu 16({x}), %xmm10
movdqu 16({y}), %xmm5
movdqa 32({k}), %xmm4
movdqa %xmm10, %xmm11
punpcklqdq %xmm5, %xmm10
punpckhqdq %xmm5, %xmm11
movdqa 48({k}), %xmm5
paddd %xmm10, %xmm4
paddd %xmm11, %xmm5
movdqa %xmm3, %xmm6
pxor %xmm2, %xmm6
pand %xmm1, %xmm6
pxor %xmm3, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $25, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm1, %xmm6
pand %xmm0, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $20, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm0, %xmm6
pand %xmm3, %xmm6
pxor %xmm1, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $15, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm3, %xmm6
pand %xmm2, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $10, %xmm1
paddd %xmm2, %xmm1
movdqu 32({x}), %xmm12
movdqu 32({y}), %xmm5
movdqa 64({k}), %xmm4
movdqa %xmm12, %xmm13
punpcklqdq %xmm5, %xmm12
punpckhqdq %xmm5, %xmm13
movdqa 80({k}), %xmm5
paddd %xmm12, %xmm4
paddd %xmm13, %xmm5
movdqa %xmm3, %xmm6
pxor %xmm2, %xmm6
pand %xmm1, %xmm6
pxor %xmm3, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $25, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm1, %xmm6
pand %xmm0, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $20, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm0, %xmm6
pand %xmm3, %xmm6
pxor %xmm1, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $15, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm3, %xmm6
pand %xmm2, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $10, %xmm1
paddd %xmm2, %xmm1
movdqu 48({x}), %xmm14
movdqu 48({y}), %xmm5
movdqa 96({k}), %xmm4
movdqa %xmm14, %xmm15
punpcklqdq %xmm5, %xmm14
punpckhqdq %xmm5, %xmm15
movdqa 112({k}), %xmm5
paddd %xmm14, %xmm4
paddd %xmm15, %xmm5
movdqa %xmm3, %xmm6
pxor %xmm2, %xmm6
pand %xmm1, %xmm6
pxor %xmm3, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $25, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm1, %xmm6
pand %xmm0, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $20, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm0, %xmm6
pand %xmm3, %xmm6
pxor %xmm1, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $15, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm3, %xmm6
pand %xmm2, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $10, %xmm1
paddd %xmm2, %xmm1
movaps %xmm11, %xmm5
movdqa 128({k}), %xmm4
shufps $0b11011000, %xmm13, %xmm5
paddd %xmm8, %xmm4
shufps $0b11011000, %xmm5, %xmm5
pshufd $0b10110001, %xmm4, %xmm7
paddd 144({k}), %xmm5
movdqa %xmm3, %xmm6
paddd %xmm7, %xmm0
pandn %xmm2, %xmm6
movdqa %xmm3, %xmm7
paddd %xmm6, %xmm0
pand %xmm1, %xmm7
paddd %xmm7, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $27, %xmm0
paddd %xmm1, %xmm0
movdqa %xmm2, %xmm6
paddd %xmm5, %xmm3
pandn %xmm1, %xmm6
movdqa %xmm2, %xmm7
paddd %xmm6, %xmm3
pand %xmm0, %xmm7
paddd %xmm7, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $23, %xmm3
paddd %xmm0, %xmm3
psrlq $32, %xmm5
movdqa %xmm1, %xmm6
paddd %xmm5, %xmm2
pandn %xmm0, %xmm6
movdqa %xmm1, %xmm7
paddd %xmm6, %xmm2
pand %xmm3, %xmm7
paddd %xmm7, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $18, %xmm2
paddd %xmm3, %xmm2
movdqa %xmm0, %xmm6
paddd %xmm4, %xmm1
pandn %xmm3, %xmm6
movdqa %xmm0, %xmm7
paddd %xmm6, %xmm1
pand %xmm2, %xmm7
paddd %xmm7, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $12, %xmm1
paddd %xmm2, %xmm1
movaps %xmm13, %xmm5
movdqa 160({k}), %xmm4
shufps $0b11011000, %xmm15, %xmm5
paddd %xmm10, %xmm4
shufps $0b11011000, %xmm5, %xmm5
pshufd $0b10110001, %xmm4, %xmm7
paddd 176({k}), %xmm5
movdqa %xmm3, %xmm6
paddd %xmm7, %xmm0
pandn %xmm2, %xmm6
movdqa %xmm3, %xmm7
paddd %xmm6, %xmm0
pand %xmm1, %xmm7
paddd %xmm7, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $27, %xmm0
paddd %xmm1, %xmm0
movdqa %xmm2, %xmm6
paddd %xmm5, %xmm3
pandn %xmm1, %xmm6
movdqa %xmm2, %xmm7
paddd %xmm6, %xmm3
pand %xmm0, %xmm7
paddd %xmm7, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $23, %xmm3
paddd %xmm0, %xmm3
psrlq $32, %xmm5
movdqa %xmm1, %xmm6
paddd %xmm5, %xmm2
pandn %xmm0, %xmm6
movdqa %xmm1, %xmm7
paddd %xmm6, %xmm2
pand %xmm3, %xmm7
paddd %xmm7, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $18, %xmm2
paddd %xmm3, %xmm2
movdqa %xmm0, %xmm6
paddd %xmm4, %xmm1
pandn %xmm3, %xmm6
movdqa %xmm0, %xmm7
paddd %xmm6, %xmm1
pand %xmm2, %xmm7
paddd %xmm7, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $12, %xmm1
paddd %xmm2, %xmm1
movaps %xmm15, %xmm5
movdqa 192({k}), %xmm4
shufps $0b11011000, %xmm9, %xmm5
paddd %xmm12, %xmm4
shufps $0b11011000, %xmm5, %xmm5
pshufd $0b10110001, %xmm4, %xmm7
paddd 208({k}), %xmm5
movdqa %xmm3, %xmm6
paddd %xmm7, %xmm0
pandn %xmm2, %xmm6
movdqa %xmm3, %xmm7
paddd %xmm6, %xmm0
pand %xmm1, %xmm7
paddd %xmm7, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $27, %xmm0
paddd %xmm1, %xmm0
movdqa %xmm2, %xmm6
paddd %xmm5, %xmm3
pandn %xmm1, %xmm6
movdqa %xmm2, %xmm7
paddd %xmm6, %xmm3
pand %xmm0, %xmm7
paddd %xmm7, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $23, %xmm3
paddd %xmm0, %xmm3
psrlq $32, %xmm5
movdqa %xmm1, %xmm6
paddd %xmm5, %xmm2
pandn %xmm0, %xmm6
movdqa %xmm1, %xmm7
paddd %xmm6, %xmm2
pand %xmm3, %xmm7
paddd %xmm7, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $18, %xmm2
paddd %xmm3, %xmm2
movdqa %xmm0, %xmm6
paddd %xmm4, %xmm1
pandn %xmm3, %xmm6
movdqa %xmm0, %xmm7
paddd %xmm6, %xmm1
pand %xmm2, %xmm7
paddd %xmm7, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $12, %xmm1
paddd %xmm2, %xmm1
movaps %xmm9, %xmm5
movdqa 224({k}), %xmm4
shufps $0b11011000, %xmm11, %xmm5
paddd %xmm14, %xmm4
shufps $0b11011000, %xmm5, %xmm5
pshufd $0b10110001, %xmm4, %xmm7
paddd 240({k}), %xmm5
movdqa %xmm3, %xmm6
paddd %xmm7, %xmm0
pandn %xmm2, %xmm6
movdqa %xmm3, %xmm7
paddd %xmm6, %xmm0
pand %xmm1, %xmm7
paddd %xmm7, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $27, %xmm0
paddd %xmm1, %xmm0
movdqa %xmm2, %xmm6
paddd %xmm5, %xmm3
pandn %xmm1, %xmm6
movdqa %xmm2, %xmm7
paddd %xmm6, %xmm3
pand %xmm0, %xmm7
paddd %xmm7, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $23, %xmm3
paddd %xmm0, %xmm3
psrlq $32, %xmm5
movdqa %xmm1, %xmm6
paddd %xmm5, %xmm2
pandn %xmm0, %xmm6
movdqa %xmm1, %xmm7
paddd %xmm6, %xmm2
pand %xmm3, %xmm7
paddd %xmm7, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $18, %xmm2
paddd %xmm3, %xmm2
movdqa %xmm0, %xmm6
paddd %xmm4, %xmm1
pandn %xmm3, %xmm6
movdqa %xmm0, %xmm7
paddd %xmm6, %xmm1
pand %xmm2, %xmm7
paddd %xmm7, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $12, %xmm1
paddd %xmm2, %xmm1
movaps %xmm10, %xmm4
shufps $0b10001101, %xmm12, %xmm4
movaps %xmm13, %xmm5
shufps $0b01110010, %xmm4, %xmm4
shufps $0b10001101, %xmm15, %xmm5
shufps $0b01110010, %xmm5, %xmm5
paddd 256({k}), %xmm4
paddd 272({k}), %xmm5
pshufd $0b11110101, %xmm4, %xmm7
movdqa %xmm3, %xmm6
pxor %xmm2, %xmm6
pxor %xmm1, %xmm6
paddd %xmm7, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $28, %xmm0
paddd %xmm1, %xmm0
pxor %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $21, %xmm3
paddd %xmm0, %xmm3
pshufd $0b11110101, %xmm5, %xmm7
pxor %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm7, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $16, %xmm2
paddd %xmm3, %xmm2
pxor %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $9, %xmm1
paddd %xmm2, %xmm1
movaps %xmm8, %xmm4
shufps $0b10001101, %xmm10, %xmm4
movaps %xmm11, %xmm5
shufps $0b01110010, %xmm4, %xmm4
shufps $0b10001101, %xmm13, %xmm5
shufps $0b01110010, %xmm5, %xmm5
paddd 288({k}), %xmm4
paddd 304({k}), %xmm5
pshufd $0b11110101, %xmm4, %xmm7
pxor %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm7, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $28, %xmm0
paddd %xmm1, %xmm0
pxor %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $21, %xmm3
paddd %xmm0, %xmm3
pshufd $0b11110101, %xmm5, %xmm7
pxor %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm7, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $16, %xmm2
paddd %xmm3, %xmm2
pxor %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $9, %xmm1
paddd %xmm2, %xmm1
movaps %xmm14, %xmm4
shufps $0b10001101, %xmm8, %xmm4
movaps %xmm9, %xmm5
shufps $0b01110010, %xmm4, %xmm4
shufps $0b10001101, %xmm11, %xmm5
shufps $0b01110010, %xmm5, %xmm5
paddd 320({k}), %xmm4
paddd 336({k}), %xmm5
pshufd $0b11110101, %xmm4, %xmm7
pxor %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm7, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $28, %xmm0
paddd %xmm1, %xmm0
pxor %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $21, %xmm3
paddd %xmm0, %xmm3
pshufd $0b11110101, %xmm5, %xmm7
pxor %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm7, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $16, %xmm2
paddd %xmm3, %xmm2
pxor %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $9, %xmm1
paddd %xmm2, %xmm1
movaps %xmm12, %xmm4
shufps $0b10001101, %xmm14, %xmm4
movaps %xmm15, %xmm5
shufps $0b01110010, %xmm4, %xmm4
shufps $0b10001101, %xmm9, %xmm5
shufps $0b01110010, %xmm5, %xmm5
paddd 352({k}), %xmm4
paddd 368({k}), %xmm5
pshufd $0b11110101, %xmm4, %xmm7
pxor %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm7, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $28, %xmm0
paddd %xmm1, %xmm0
pxor %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $21, %xmm3
paddd %xmm0, %xmm3
pshufd $0b11110101, %xmm5, %xmm7
pxor %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm7, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $16, %xmm2
paddd %xmm3, %xmm2
pxor %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $9, %xmm1
paddd %xmm2, %xmm1
pcmpeqb %xmm7, %xmm7
movaps %xmm8, %xmm4
movaps %xmm15, %xmm5
shufps $0b11011000, %xmm11, %xmm4
shufps $0b11011000, %xmm10, %xmm5
shufps $0b11011000, %xmm4, %xmm4
shufps $0b11011000, %xmm5, %xmm5
paddd 384({k}), %xmm4
paddd 400({k}), %xmm5
movdqa %xmm3, %xmm6
pxor %xmm7, %xmm6
por %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $26, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm7, %xmm6
por %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $22, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm7, %xmm6
por %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $17, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm7, %xmm6
por %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $11, %xmm1
paddd %xmm2, %xmm1
movaps %xmm14, %xmm4
movaps %xmm13, %xmm5
shufps $0b11011000, %xmm9, %xmm4
shufps $0b11011000, %xmm8, %xmm5
shufps $0b11011000, %xmm4, %xmm4
shufps $0b11011000, %xmm5, %xmm5
paddd 416({k}), %xmm4
paddd 432({k}), %xmm5
movdqa %xmm3, %xmm6
pxor %xmm7, %xmm6
por %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $26, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm7, %xmm6
por %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $22, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm7, %xmm6
por %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $17, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm7, %xmm6
por %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $11, %xmm1
paddd %xmm2, %xmm1
movaps %xmm12, %xmm4
movaps %xmm11, %xmm5
shufps $0b11011000, %xmm15, %xmm4
shufps $0b11011000, %xmm14, %xmm5
shufps $0b11011000, %xmm4, %xmm4
shufps $0b11011000, %xmm5, %xmm5
paddd 448({k}), %xmm4
paddd 464({k}), %xmm5
movdqa %xmm3, %xmm6
pxor %xmm7, %xmm6
por %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $26, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm7, %xmm6
por %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $22, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm7, %xmm6
por %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $17, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm7, %xmm6
por %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $11, %xmm1
paddd %xmm2, %xmm1
movaps %xmm10, %xmm4
movaps %xmm9, %xmm5
shufps $0b11011000, %xmm13, %xmm4
shufps $0b11011000, %xmm12, %xmm5
shufps $0b11011000, %xmm4, %xmm4
shufps $0b11011000, %xmm5, %xmm5
paddd 480({k}), %xmm4
paddd 496({k}), %xmm5
movdqa %xmm3, %xmm6
pxor %xmm7, %xmm6
por %xmm1, %xmm6
pxor %xmm2, %xmm6
paddd %xmm4, %xmm0
paddd %xmm6, %xmm0
pshufd $0b10100000, %xmm0, %xmm0
psrlq $26, %xmm0
paddd %xmm1, %xmm0
psrlq $32, %xmm4
movdqa %xmm2, %xmm6
pxor %xmm7, %xmm6
por %xmm0, %xmm6
pxor %xmm1, %xmm6
paddd %xmm4, %xmm3
paddd %xmm6, %xmm3
pshufd $0b10100000, %xmm3, %xmm3
psrlq $22, %xmm3
paddd %xmm0, %xmm3
movdqa %xmm1, %xmm6
pxor %xmm7, %xmm6
por %xmm3, %xmm6
pxor %xmm0, %xmm6
paddd %xmm5, %xmm2
paddd %xmm6, %xmm2
pshufd $0b10100000, %xmm2, %xmm2
psrlq $17, %xmm2
paddd %xmm3, %xmm2
psrlq $32, %xmm5
movdqa %xmm0, %xmm6
pxor %xmm7, %xmm6
por %xmm2, %xmm6
pxor %xmm3, %xmm6
paddd %xmm5, %xmm1
paddd %xmm6, %xmm1
pshufd $0b10100000, %xmm1, %xmm1
psrlq $11, %xmm1
paddd %xmm2, %xmm1
