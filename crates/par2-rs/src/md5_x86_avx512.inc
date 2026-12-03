vmovdqa %xmm13, %xmm5
vmovdqu 0({x}), %xmm6
vpaddd 0({k}), %xmm6, %xmm6
vpaddd %xmm6, %xmm10, %xmm0
vpternlogd $0xd8, %xmm11, %xmm12, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vmovdqa %xmm12, %xmm5
vpaddd %xmm11, %xmm0, %xmm0
vpsrlq $32, %xmm6, %xmm4
vpaddd %xmm4, %xmm13, %xmm3
vpternlogd $0xd8, %xmm0, %xmm11, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vmovdqa %xmm11, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm6, %xmm6, %xmm4
vpaddd %xmm4, %xmm12, %xmm2
vpternlogd $0xd8, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm4, %xmm4
vpaddd %xmm4, %xmm11, %xmm1
vpternlogd $0xd8, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 16({x}), %xmm7
vpaddd 16({k}), %xmm7, %xmm7
vpaddd %xmm7, %xmm0, %xmm0
vpternlogd $0xd8, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm7, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xd8, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm7, %xmm7, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xd8, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm4, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0xd8, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 32({x}), %xmm8
vpaddd 32({k}), %xmm8, %xmm8
vpaddd %xmm8, %xmm0, %xmm0
vpternlogd $0xd8, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm8, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xd8, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm8, %xmm8, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xd8, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm4, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0xd8, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vmovdqu 48({x}), %xmm9
vpaddd 48({k}), %xmm9, %xmm9
vpaddd %xmm9, %xmm0, %xmm0
vpternlogd $0xd8, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $25, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrlq $32, %xmm9, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xd8, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $20, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm9, %xmm9, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xd8, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $15, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm4, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0xd8, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $10, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd 64({k}), %xmm6, %xmm6
vpaddd 80({k}), %xmm7, %xmm7
vpaddd 96({k}), %xmm8, %xmm8
vpsrlq $32, %xmm6, %xmm4
vpaddd %xmm4, %xmm0, %xmm0
vpternlogd $0xac, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpunpckhqdq %xmm7, %xmm7, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xac, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm8, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xac, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpaddd %xmm6, %xmm1, %xmm1
vpternlogd $0xac, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd 112({k}), %xmm9, %xmm9
vpsrlq $32, %xmm7, %xmm4
vpaddd %xmm4, %xmm0, %xmm0
vpternlogd $0xac, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpunpckhqdq %xmm8, %xmm8, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xac, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm9, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xac, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpaddd %xmm7, %xmm1, %xmm1
vpternlogd $0xac, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpsrlq $32, %xmm8, %xmm4
vpaddd %xmm4, %xmm0, %xmm0
vpternlogd $0xac, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpunpckhqdq %xmm9, %xmm9, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xac, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm6, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xac, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpaddd %xmm8, %xmm1, %xmm1
vpternlogd $0xac, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpsrlq $32, %xmm9, %xmm4
vpaddd %xmm4, %xmm0, %xmm0
vpternlogd $0xac, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $27, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpunpckhqdq %xmm6, %xmm6, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0xac, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $23, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm7, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0xac, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $18, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpaddd %xmm9, %xmm1, %xmm1
vpternlogd $0xac, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $12, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd 144({k}), %xmm7, %xmm7
vpsrlq $32, %xmm7, %xmm4
vpaddd %xmm4, %xmm0, %xmm0
vpternlogd $0x96, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpaddd 160({k}), %xmm8, %xmm8
vpaddd %xmm8, %xmm3, %xmm4
vpternlogd $0x96, %xmm0, %xmm3, %xmm5
vpaddd %xmm5, %xmm4, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm8, %xmm4
vpaddd 176({k}), %xmm9, %xmm9
vpaddd %xmm4, %xmm2, %xmm4
vpternlogd $0x96, %xmm3, %xmm2, %xmm5
vpaddd %xmm5, %xmm4, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpunpckhqdq %xmm9, %xmm9, %xmm4
vpaddd %xmm4, %xmm1, %xmm4
vpternlogd $0x96, %xmm2, %xmm1, %xmm5
vpaddd %xmm5, %xmm4, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpaddd 128({k}), %xmm6, %xmm6
vpsrlq $32, %xmm6, %xmm4
vpaddd %xmm4, %xmm0, %xmm4
vpternlogd $0x96, %xmm1, %xmm0, %xmm5
vpaddd %xmm5, %xmm4, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpaddd %xmm7, %xmm3, %xmm4
vpternlogd $0x96, %xmm0, %xmm3, %xmm5
vpaddd %xmm5, %xmm4, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm7, %xmm4
vpaddd %xmm4, %xmm2, %xmm4
vpternlogd $0x96, %xmm3, %xmm2, %xmm5
vpaddd %xmm5, %xmm4, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpunpckhqdq %xmm8, %xmm8, %xmm4
vpaddd %xmm4, %xmm1, %xmm4
vpternlogd $0x96, %xmm2, %xmm1, %xmm5
vpaddd %xmm5, %xmm4, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpsrlq $32, %xmm9, %xmm4
vpaddd %xmm4, %xmm0, %xmm4
vpternlogd $0x96, %xmm1, %xmm0, %xmm5
vpaddd %xmm5, %xmm4, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpaddd %xmm6, %xmm3, %xmm4
vpternlogd $0x96, %xmm0, %xmm3, %xmm5
vpaddd %xmm5, %xmm4, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm6, %xmm4
vpaddd %xmm4, %xmm2, %xmm4
vpternlogd $0x96, %xmm3, %xmm2, %xmm5
vpaddd %xmm5, %xmm4, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpunpckhqdq %xmm7, %xmm7, %xmm4
vpaddd %xmm4, %xmm1, %xmm4
vpternlogd $0x96, %xmm2, %xmm1, %xmm5
vpaddd %xmm5, %xmm4, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vpsrlq $32, %xmm8, %xmm4
vpaddd %xmm4, %xmm0, %xmm4
vpternlogd $0x96, %xmm1, %xmm0, %xmm5
vpaddd %xmm5, %xmm4, %xmm0
vprord $28, %xmm0, %xmm0
vpaddd %xmm1, %xmm0, %xmm0
vpaddd %xmm9, %xmm3, %xmm4
vpternlogd $0x96, %xmm0, %xmm3, %xmm5
vpaddd %xmm5, %xmm4, %xmm3
vprord $21, %xmm3, %xmm3
vpaddd %xmm0, %xmm3, %xmm3
vpsrldq $12, %xmm9, %xmm4
vpaddd %xmm4, %xmm2, %xmm4
vpternlogd $0x96, %xmm3, %xmm2, %xmm5
vpaddd %xmm5, %xmm4, %xmm2
vprord $16, %xmm2, %xmm2
vpaddd %xmm3, %xmm2, %xmm2
vpunpckhqdq %xmm6, %xmm6, %xmm4
vpaddd %xmm4, %xmm1, %xmm4
vpternlogd $0x96, %xmm2, %xmm1, %xmm5
vpaddd %xmm5, %xmm4, %xmm1
vprord $9, %xmm1, %xmm1
vpaddd %xmm2, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd 192({k}), %xmm6, %xmm6
vpaddd 208({k}), %xmm7, %xmm7
vpaddd 240({k}), %xmm9, %xmm9
vpaddd %xmm6, %xmm0, %xmm0
vpternlogd $0x63, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrldq $12, %xmm7, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0x63, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm9, %xmm9, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0x63, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm7, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0x63, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd 224({k}), %xmm8, %xmm8
vpaddd %xmm9, %xmm0, %xmm0
vpternlogd $0x63, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrldq $12, %xmm6, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0x63, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm8, %xmm8, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0x63, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm6, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0x63, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd %xmm8, %xmm0, %xmm0
vpternlogd $0x63, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrldq $12, %xmm9, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0x63, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm7, %xmm7, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0x63, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm9, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0x63, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
vpaddd %xmm7, %xmm0, %xmm0
vpternlogd $0x63, %xmm1, %xmm2, %xmm5
vpaddd %xmm5, %xmm0, %xmm0
vprord $26, %xmm0, %xmm0
vmovdqa %xmm2, %xmm5
vpaddd %xmm1, %xmm0, %xmm0
vpsrldq $12, %xmm8, %xmm4
vpaddd %xmm4, %xmm3, %xmm3
vpternlogd $0x63, %xmm0, %xmm1, %xmm5
vpaddd %xmm5, %xmm3, %xmm3
vprord $22, %xmm3, %xmm3
vmovdqa %xmm1, %xmm5
vpaddd %xmm0, %xmm3, %xmm3
vpunpckhqdq %xmm6, %xmm6, %xmm4
vpaddd %xmm4, %xmm2, %xmm2
vpternlogd $0x63, %xmm3, %xmm0, %xmm5
vpaddd %xmm5, %xmm2, %xmm2
vprord $17, %xmm2, %xmm2
vmovdqa %xmm0, %xmm5
vpaddd %xmm3, %xmm2, %xmm2
vpsrlq $32, %xmm8, %xmm4
vpaddd %xmm4, %xmm1, %xmm1
vpternlogd $0x63, %xmm2, %xmm3, %xmm5
vpaddd %xmm5, %xmm1, %xmm1
vprord $11, %xmm1, %xmm1
vmovdqa %xmm3, %xmm5
vpaddd %xmm2, %xmm1, %xmm1
