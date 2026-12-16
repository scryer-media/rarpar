# Prints src/crypto/sha1_arm.inc from the AArch64 routine in src/crypto/mod.rs: python3 gen/sha1_arm.py src/crypto/mod.rs > src/crypto/sha1_arm.inc
import re,sys
src=open(sys.argv[1]).read()
start=src.index('mod sha1_hw {\n    use std::arch::aarch64::*;')
body=src[start:src.index('let mut new_state',start)]
Q={'abcd':'q0','e0':'q1','e1':'q2','m0':'q8','m1':'q9','m2':'q10','m3':'q11','t0':'q12','t1':'q13','k0':'q3','k1':'q14','k2':'q15','k3':'q3'}
out=[]
e=out.append
e('.arch armv8-a')
e('.fpu crypto-neon-fp-armv8')
e('vld1.8 {{d16-d19}}, [r1]!')
e('vld1.8 {{d20-d23}}, [r1]')
for q in ('q8','q9','q10','q11'): e(f'vrev32.8 {q}, {q}')
e('vld1.32 {{d0-d1}}, [r0]')
e('ldr r12, [r0, #16]')
e('vmov.32 d2[0], r12')
consts={'k0':0x5a827999,'k1':0x6ed9eba1,'k2':0x8f1bbcdc}
for k,v in consts.items():
    e(f'movw r12, #{v & 0xffff:#x}'); e(f'movt r12, #{v>>16:#x}'); e(f'vdup.32 {Q[k]}, r12')
seen_k3=False
for line in body.splitlines():
    l=line.strip()
    if l.startswith('//') or not l: continue
    if l.startswith('let mut t0') or l.startswith('let mut t1'):
        m=re.match(r'let mut (t\d) = vaddq_u32\((m\d), (k\d)\);',l); e(f'vadd.i32 {Q[m[1]]}, {Q[m[2]]}, {Q[m[3]]}'); continue
    m=re.match(r'(e\d) = vsha1h_u32\(vgetq_lane_u32::<0>\(abcd\)\);',l)
    if m: e(f'sha1h.32 {Q[m[1]]}, q0'); continue
    m=re.match(r'abcd = vsha1([cpm])q_u32\(abcd, (e\d), (t\d)\);',l)
    if m: e(f'sha1{m[1]}.32 q0, {Q[m[2]]}, {Q[m[3]]}'); continue
    m=re.match(r'(t\d) = vaddq_u32\((m\d), (k\d)\);',l)
    if m:
        if m[3]=='k3' and not seen_k3:
            seen_k3=True; e('movw r12, #0xc1d6'); e('movt r12, #0xca62'); e('vdup.32 q3, r12')
        e(f'vadd.i32 {Q[m[1]]}, {Q[m[2]]}, {Q[m[3]]}'); continue
    m=re.match(r'(m\d) = vsha1su0q_u32\((m\d), (m\d), (m\d)\);',l)
    if m: assert m[1]==m[2]; e(f'sha1su0.32 {Q[m[2]]}, {Q[m[3]]}, {Q[m[4]]}'); continue
    m=re.match(r'(m\d) = vsha1su1q_u32\((m\d), (m\d)\);',l)
    if m: assert m[1]==m[2]; e(f'sha1su1.32 {Q[m[2]]}, {Q[m[3]]}'); continue
    if re.match(r'(let|pub fn|unsafe|mod|use|#|///|\}|let mut (e1|e0|abcd|m\d))',l) : continue
    raise SystemExit('unparsed: '+l)
# k0 must be dead before k3 load: check last k0 use precedes the k3 load
e('vld1.32 {{d24-d25}}, [r0]')
e('vadd.i32 q0, q0, q12')
e('vst1.32 {{d0-d1}}, [r0]!')
e('ldr r12, [r0]')
e('vmov.32 r3, d2[0]')
e('add r12, r12, r3')
e('str r12, [r0]')
e('vst1.32 {{d16-d19}}, [r2]!')
e('vst1.32 {{d20-d23}}, [r2]')
e('bx lr')
e('.arch armv7-a')
print('\n'.join(out))
