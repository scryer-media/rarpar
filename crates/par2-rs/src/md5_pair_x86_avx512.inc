vmovdqu 0({x}), %xmm8
vmovdqu 0({y}), %xmm4
vpunpckhqdq %xmm4, %xmm8, %xmm9
vpunpcklqdq %xmm4, %xmm8, %xmm8
vpaddd 0({k}), %xmm8, %xmm4
vpaddd 16({k}), %xmm9, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0xD8, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0xD8, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0xD8, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0xD8, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 16({x}), %xmm10
vmovdqu 16({y}), %xmm4
vpunpckhqdq %xmm4, %xmm10, %xmm11
vpunpcklqdq %xmm4, %xmm10, %xmm10
vpaddd 32({k}), %xmm10, %xmm4
vpaddd 48({k}), %xmm11, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0xD8, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0xD8, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0xD8, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0xD8, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 32({x}), %xmm12
vmovdqu 32({y}), %xmm4
vpunpckhqdq %xmm4, %xmm12, %xmm13
vpunpcklqdq %xmm4, %xmm12, %xmm12
vpaddd 64({k}), %xmm12, %xmm4
vpaddd 80({k}), %xmm13, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0xD8, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0xD8, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0xD8, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0xD8, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 48({x}), %xmm14
vmovdqu 48({y}), %xmm4
vpunpckhqdq %xmm4, %xmm14, %xmm15
vpunpcklqdq %xmm4, %xmm14, %xmm14
vpaddd 96({k}), %xmm14, %xmm4
vpaddd 112({k}), %xmm15, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0xD8, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0xD8, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0xD8, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0xD8, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm13, %xmm11, %xmm5
vpaddd 128({k}), %xmm8, %xmm4
vpaddd 144({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vmovdqa %xmm3, %xmm6
vpternlogd $0xAC, %xmm1, %xmm2, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vmovdqa %xmm2, %xmm6
vpternlogd $0xAC, %xmm0, %xmm1, %xmm6
vpaddd %xmm5, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm1, %xmm6
vpternlogd $0xAC, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vmovdqa %xmm0, %xmm6
vpternlogd $0xAC, %xmm2, %xmm3, %xmm6
vpaddd %xmm4, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm15, %xmm13, %xmm5
vpaddd 160({k}), %xmm10, %xmm4
vpaddd 176({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vmovdqa %xmm3, %xmm6
vpternlogd $0xAC, %xmm1, %xmm2, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vmovdqa %xmm2, %xmm6
vpternlogd $0xAC, %xmm0, %xmm1, %xmm6
vpaddd %xmm5, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm1, %xmm6
vpternlogd $0xAC, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vmovdqa %xmm0, %xmm6
vpternlogd $0xAC, %xmm2, %xmm3, %xmm6
vpaddd %xmm4, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm9, %xmm15, %xmm5
vpaddd 192({k}), %xmm12, %xmm4
vpaddd 208({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vmovdqa %xmm3, %xmm6
vpternlogd $0xAC, %xmm1, %xmm2, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vmovdqa %xmm2, %xmm6
vpternlogd $0xAC, %xmm0, %xmm1, %xmm6
vpaddd %xmm5, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm1, %xmm6
vpternlogd $0xAC, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vmovdqa %xmm0, %xmm6
vpternlogd $0xAC, %xmm2, %xmm3, %xmm6
vpaddd %xmm4, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm11, %xmm9, %xmm5
vpaddd 224({k}), %xmm14, %xmm4
vpaddd 240({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vmovdqa %xmm3, %xmm6
vpternlogd $0xAC, %xmm1, %xmm2, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vmovdqa %xmm2, %xmm6
vpternlogd $0xAC, %xmm0, %xmm1, %xmm6
vpaddd %xmm5, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm1, %xmm6
vpternlogd $0xAC, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vmovdqa %xmm0, %xmm6
vpternlogd $0xAC, %xmm2, %xmm3, %xmm6
vpaddd %xmm4, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm10, %xmm12, %xmm4
vpblendd $0b1010, %xmm13, %xmm15, %xmm5
vpaddd 256({k}), %xmm4, %xmm4
vpaddd 272({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vmovdqa %xmm3, %xmm6
vpternlogd $0x96, %xmm1, %xmm2, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpternlogd $0x96, %xmm0, %xmm3, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm7
vpternlogd $0x96, %xmm3, %xmm2, %xmm6
vpaddd %xmm7, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpternlogd $0x96, %xmm2, %xmm1, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm8, %xmm10, %xmm4
vpblendd $0b1010, %xmm11, %xmm13, %xmm5
vpaddd 288({k}), %xmm4, %xmm4
vpaddd 304({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vpternlogd $0x96, %xmm1, %xmm0, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpternlogd $0x96, %xmm0, %xmm3, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm7
vpternlogd $0x96, %xmm3, %xmm2, %xmm6
vpaddd %xmm7, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpternlogd $0x96, %xmm2, %xmm1, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm14, %xmm8, %xmm4
vpblendd $0b1010, %xmm9, %xmm11, %xmm5
vpaddd 320({k}), %xmm4, %xmm4
vpaddd 336({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vpternlogd $0x96, %xmm1, %xmm0, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpternlogd $0x96, %xmm0, %xmm3, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm7
vpternlogd $0x96, %xmm3, %xmm2, %xmm6
vpaddd %xmm7, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpternlogd $0x96, %xmm2, %xmm1, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm12, %xmm14, %xmm4
vpblendd $0b1010, %xmm15, %xmm9, %xmm5
vpaddd 352({k}), %xmm4, %xmm4
vpaddd 368({k}), %xmm5, %xmm5
vpsrlq $32, %xmm4, %xmm7
vpternlogd $0x96, %xmm1, %xmm0, %xmm6
vpaddd %xmm7, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpternlogd $0x96, %xmm0, %xmm3, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrlq $32, %xmm5, %xmm7
vpternlogd $0x96, %xmm3, %xmm2, %xmm6
vpaddd %xmm7, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpternlogd $0x96, %xmm2, %xmm1, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm11, %xmm8, %xmm4
vpblendd $0b1010, %xmm10, %xmm15, %xmm5
vpaddd 384({k}), %xmm4, %xmm4
vpaddd 400({k}), %xmm5, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0x63, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0x63, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0x63, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0x63, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm9, %xmm14, %xmm4
vpblendd $0b1010, %xmm8, %xmm13, %xmm5
vpaddd 416({k}), %xmm4, %xmm4
vpaddd 432({k}), %xmm5, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0x63, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0x63, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0x63, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0x63, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm15, %xmm12, %xmm4
vpblendd $0b1010, %xmm14, %xmm11, %xmm5
vpaddd 448({k}), %xmm4, %xmm4
vpaddd 464({k}), %xmm5, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0x63, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0x63, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0x63, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0x63, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpblendd $0b1010, %xmm13, %xmm10, %xmm4
vpblendd $0b1010, %xmm12, %xmm9, %xmm5
vpaddd 480({k}), %xmm4, %xmm4
vpaddd 496({k}), %xmm5, %xmm5
vmovdqa %xmm3, %xmm6
vpternlogd $0x63, %xmm1, %xmm2, %xmm6
vpaddd %xmm4, %xmm0, %xmm0
vpaddd %xmm6, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm4, %xmm4
vmovdqa %xmm2, %xmm6
vpternlogd $0x63, %xmm0, %xmm1, %xmm6
vpaddd %xmm4, %xmm3, %xmm3
vpaddd %xmm6, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vmovdqa %xmm1, %xmm6
vpternlogd $0x63, %xmm3, %xmm0, %xmm6
vpaddd %xmm5, %xmm2, %xmm2
vpaddd %xmm6, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm5, %xmm5
vmovdqa %xmm0, %xmm6
vpternlogd $0x63, %xmm2, %xmm3, %xmm6
vpaddd %xmm5, %xmm1, %xmm1
vpaddd %xmm6, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
