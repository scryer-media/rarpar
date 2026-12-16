# Writes src/md5_neon_arm.inc: python3 gen/md5_neon_arm.py src/md5_neon_arm.inc
import sys
ROT = {'F':[7,12,17,22],'G':[5,9,14,20],'H':[4,11,16,23],'I':[6,10,15,21]}
def idx(r,i):
    return {'F':i,'G':(1+5*i)%16,'H':(5+3*i)%16,'I':(7*i)%16}[r]
order=[(r,i,idx(r,i),ROT[r][i%4]) for r in 'FGHI' for i in range(16)]
# state: q0/q1 a, q2/q3 b, q4/q5 c, q6/q7 d (set 0 / set 1)
# temps: set0 q8 (f) q10 (rot), set1 q9 q11; message q12/q13; K q14
S=[['q0','q2','q4','q6'],['q1','q3','q5','q7']]
F=['q8','q9']; R=['q10','q11']; M=['q12','q13']
out=[]; e=out.append
e(".fpu neon")
e("push {r4-r11, lr}")
e("vpush {d8-d15}")
e("sub sp, sp, #640")
e("ldm r1, {r4-r11}")
e("vldm r0, {d0-d15}")
e("2:")
e("add r1, sp, #512")
e("vstm r1, {d0-d15}")
lanes=['r4','r5','r6','r7','r8','r9','r10','r11']
def lane_regs(lane, g):
    # lane within set -> d register index and element
    l=lane%4
    base=16 if lane<4 else 24
    dreg=[base+(l//2)+2*j for j in range(4)]
    return ", ".join(f"d{d}[{l%2}]" for d in dreg)
for g in range(4):
    for lane in range(8):
        e(f"vld4.32 {{{lane_regs(lane,g)}}}, [{lanes[lane]}]!")
    e(f"add r1, sp, #{g*128}")
    for j in range(4):
        e(f"vst1.32 {{d{16+2*j}-d{17+2*j}}}, [r1]!")
        e(f"vst1.32 {{d{24+2*j}-d{25+2*j}}}, [r1]!")
e("mov lr, r3")
for n,(r,i,w,s) in enumerate(order):
    regs=[[S[t][(j-n)%4] for j in range(4)] for t in range(2)]
    e(f"add r1, sp, #{w*32}")
    e("vld1.32 {d24-d27}, [r1]")
    e("vld1.32 {d28[], d29[]}, [lr]!")
    e("vadd.i32 q12, q12, q14")
    e("vadd.i32 q13, q13, q14")
    for t in range(2):
        a,b,c,d=regs[t]
        e(f"vadd.i32 {a}, {a}, {M[t]}")
    for t in range(2):
        a,b,c,d=regs[t]; f=F[t]
        if r=='F':
            e(f"vmov {f}, {b}"); e(f"vbsl {f}, {c}, {d}")
        elif r=='G':
            e(f"vmov {f}, {d}"); e(f"vbsl {f}, {b}, {c}")
        elif r=='H':
            e(f"veor {f}, {c}, {d}"); e(f"veor {f}, {f}, {b}")
        else:
            e(f"vorn {f}, {b}, {d}"); e(f"veor {f}, {f}, {c}")
    for t in range(2):
        a,b,c,d=regs[t]
        e(f"vadd.i32 {a}, {a}, {F[t]}")
    for t in range(2):
        a,b,c,d=regs[t]
        if s==16:
            e(f"vrev32.16 {a}, {a}")
            e(f"vadd.i32 {a}, {b}, {a}")
        else:
            e(f"vshl.i32 {R[t]}, {a}, #{s}")
            e(f"vsri.32 {R[t]}, {a}, #{32-s}")
            e(f"vadd.i32 {a}, {b}, {R[t]}")
e("add r1, sp, #512")
e("vldm r1, {d16-d31}")
for k in range(8):
    e(f"vadd.i32 q{k}, q{k}, q{8+k}")
e("subs r2, r2, #1")
e("bne 2b")
e("vstm r0, {d0-d15}")
e("add sp, sp, #640")
e("vpop {d8-d15}")
e("pop {r4-r11, pc}")
txt="\n".join(out).replace("{","{{").replace("}","}}")+"\n"
open(sys.argv[1],'w').write(txt)
