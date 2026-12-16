# Writes src/md5_arm.inc and src/md5_pair_arm.inc: python3 gen/md5_arm.py src/md5_arm.inc src/md5_pair_arm.inc
import sys
ROT = {'F':[25,20,15,10],'G':[27,23,18,12],'H':[28,21,16,9],'I':[26,22,17,11]}
def idx(r,i):
    return {'F':i,'G':(1+5*i)%16,'H':(5+3*i)%16,'I':(7*i)%16}[r]
order=[]
for r in 'FGHI':
    for i in range(16):
        order.append((r,i,idx(r,i),ROT[r][i%4]))

def single():
    A,B,C,D='r4','r5','r6','r7'
    K,M,T='r8','r9','r10'
    regs=[A,B,C,D]
    out=[]
    e=out.append
    e("push {r4-r11}")
    e("add r2, r1, r2, lsl #6")
    e("ldm r0, {r4-r7}")
    e("2:")
    e(f"ldr {M}, [r1]")
    for n,(r,i,w,rot) in enumerate(order):
        a,b,c,d=[regs[(j - n) % 4] for j in range(4)]
        nxt = order[n+1][2] if n+1<64 else None
        e(f"ldr {K}, [r3, #{4*n}]")
        e(f"add {a}, {a}, {M}")
        if r=='F':
            e(f"eor {T}, {c}, {d}")
            if nxt is not None: e(f"ldr {M}, [r1, #{4*nxt}]")
            e(f"and {T}, {T}, {b}")
            e(f"add {a}, {a}, {K}")
            e(f"eor {T}, {T}, {d}")
            e(f"add {a}, {a}, {T}")
        elif r=='G':
            e(f"bic {T}, {c}, {d}")
            if nxt is not None: e(f"ldr {M}, [r1, #{4*nxt}]")
            e(f"add {a}, {a}, {K}")
            e(f"and {K}, {b}, {d}")
            e(f"add {a}, {a}, {T}")
            e(f"add {a}, {a}, {K}")
        elif r=='H':
            e(f"eor {T}, {c}, {d}")
            if nxt is not None: e(f"ldr {M}, [r1, #{4*nxt}]")
            e(f"eor {T}, {T}, {b}")
            e(f"add {a}, {a}, {K}")
            e(f"add {a}, {a}, {T}")
        else:
            e(f"bic {T}, {d}, {b}")
            if nxt is not None: e(f"ldr {M}, [r1, #{4*nxt}]")
            e(f"eor {T}, {T}, {c}")
            e(f"add {a}, {a}, {K}")
            e(f"sub {a}, {a}, {T}")
        e(f"add {a}, {b}, {a}, ror #{rot}")
    e("ldm r0, {r8-r11}")
    e("add r4, r4, r8")
    e("add r5, r5, r9")
    e("add r6, r6, r10")
    e("add r7, r7, r11")
    e("stm r0, {r4-r7}")
    e("add r1, r1, #64")
    e("cmp r1, r2")
    e("bne 2b")
    e("pop {r4-r11}")
    e("bx lr")
    return out

def pair():
    # r2 = x, r3 = y, r1 = K, lr = end, r0 / r12 temps
    s1=['r4','r5','r6','r7']; s2=['r8','r9','r10','r11']
    T1,T2,KP='r0','r12','r1'
    out=[]; e=out.append
    e("push {r4-r11, lr}")
    e("push {r0, r1}")
    e("ldr r12, [sp, #44]")
    e("ldr r1, [sp, #48]")
    e("add lr, r2, r12, lsl #6")
    e("ldm r0, {r4-r7}")
    e("ldr r0, [sp, #4]")
    e("ldm r0, {r8-r11}")
    e("2:")
    e(f"ldr {T1}, [r2]")
    e(f"ldr {T2}, [r3]")
    for n,(r,i,w,rot) in enumerate(order):
        a1,b1,c1,d1=[s1[(j-n)%4] for j in range(4)]
        a2,b2,c2,d2=[s2[(j-n)%4] for j in range(4)]
        nxt = order[n+1][2] if n+1<64 else None
        e(f"add {a1}, {a1}, {T1}")
        e(f"ldr {T1}, [{KP}, #{4*n}]")
        e(f"add {a2}, {a2}, {T2}")
        if r=='F':
            e(f"eor {T2}, {c2}, {d2}")
            e(f"add {a1}, {a1}, {T1}")
            e(f"add {a2}, {a2}, {T1}")
            e(f"eor {T1}, {c1}, {d1}")
            e(f"and {T2}, {T2}, {b2}")
            e(f"and {T1}, {T1}, {b1}")
            e(f"eor {T2}, {T2}, {d2}")
            e(f"eor {T1}, {T1}, {d1}")
            e(f"add {a2}, {a2}, {T2}")
            e(f"add {a1}, {a1}, {T1}")
        elif r=='G':
            e(f"bic {T2}, {c2}, {d2}")
            e(f"add {a1}, {a1}, {T1}")
            e(f"add {a2}, {a2}, {T1}")
            e(f"bic {T1}, {c1}, {d1}")
            e(f"add {a2}, {a2}, {T2}")
            e(f"add {a1}, {a1}, {T1}")
            e(f"and {T2}, {b2}, {d2}")
            e(f"and {T1}, {b1}, {d1}")
            e(f"add {a2}, {a2}, {T2}")
            e(f"add {a1}, {a1}, {T1}")
        elif r=='H':
            e(f"eor {T2}, {c2}, {d2}")
            e(f"add {a1}, {a1}, {T1}")
            e(f"add {a2}, {a2}, {T1}")
            e(f"eor {T1}, {c1}, {d1}")
            e(f"eor {T2}, {T2}, {b2}")
            e(f"eor {T1}, {T1}, {b1}")
            e(f"add {a2}, {a2}, {T2}")
            e(f"add {a1}, {a1}, {T1}")
        else:
            e(f"bic {T2}, {d2}, {b2}")
            e(f"add {a1}, {a1}, {T1}")
            e(f"add {a2}, {a2}, {T1}")
            e(f"bic {T1}, {d1}, {b1}")
            e(f"eor {T2}, {T2}, {c2}")
            e(f"eor {T1}, {T1}, {c1}")
            e(f"sub {a2}, {a2}, {T2}")
            e(f"sub {a1}, {a1}, {T1}")
        if nxt is not None:
            e(f"ldr {T1}, [r2, #{4*nxt}]")
            e(f"ldr {T2}, [r3, #{4*nxt}]")
        e(f"add {a1}, {b1}, {a1}, ror #{rot}")
        e(f"add {a2}, {b2}, {a2}, ror #{rot}")
    for base,regs in (('[sp]',s1),('[sp, #4]',s2)):
        e(f"ldr r0, {base}")
        for k,rg in enumerate(regs):
            e(f"ldr r12, [r0, #{4*k}]")
            e(f"add {rg}, {rg}, r12")
        e(f"stm r0, {{{regs[0]}-{regs[3]}}}")
    e("add r2, r2, #64")
    e("add r3, r3, #64")
    e("cmp r2, lr")
    e("bne 2b")
    e("add sp, sp, #8")
    e("pop {r4-r11, pc}")
    return out

def emit(lines):
    return "\n".join(lines).replace("{","{{").replace("}","}}")+"\n"
open(sys.argv[1],'w').write(emit(single()))
open(sys.argv[2],'w').write(emit(pair()))
