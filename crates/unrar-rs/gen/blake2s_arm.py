# Writes src/crypto/blake2sp_simd/blake2s_arm.inc: python3 gen/blake2s_arm.py src/crypto/blake2sp_simd/blake2s_arm.inc
import sys
# BLAKE2s over four lanes (one leaf per lane), NEON Q registers, ARMv7.
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
GS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
      (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
FRAME = 704
MSG = 0
SLOT = 256
HSAVE = 512
T0 = 640
T1 = 656
V14 = 672
V15 = 688

out = []
e = out.append


def d(q, h=0):
    return f"d{2 * int(q[1:]) + h}"


def ldq(q, off):
    e(f"vldr {d(q)}, [sp, #{off}]")
    e(f"vldr {d(q, 1)}, [sp, #{off + 8}]")


def stq(q, off):
    e(f"vstr {d(q)}, [sp, #{off}]")
    e(f"vstr {d(q, 1)}, [sp, #{off + 8}]")


def splat(q, value):
    e(f"movw r12, #0x{value & 0xffff:04x}")
    e(f"movt r12, #0x{value >> 16:04x}")
    e(f"vdup.32 {q}, r12")


units = []
for r in range(10):
    s = SIGMA[r]
    for p in range(4):
        units.append([(GS[k], s[2 * k], s[2 * k + 1]) for k in (2 * p, 2 * p + 1)])


def rows_of(unit):
    return {x for g in unit for x in g[0]}


def next_use(row, at):
    for i in range(at, len(units)):
        if row in rows_of(units[i]):
            return i
    return len(units) + (0 if row < 8 else 100)


e(".fpu neon")
e("push {r4-r11, lr}")
e("vpush {d8-d15}")
e(f"sub sp, sp, #{FRAME}")
e("ldm r1!, {r4-r9}")
e("sub r8, r8, #64")
e("vld1.32 {d16-d19}, [r1]!")
e("vld1.32 {d20-d23}, [r1]")
stq("q8", T0)
stq("q9", T1)
splat("q12", IV[6])
e("veor q10, q10, q12")
splat("q12", IV[7])
e("veor q11, q11, q12")
stq("q10", V14)
stq("q11", V15)
e("vldm r0, {d0-d15}")
e("cmp r9, #0")
e("beq 4f")
e("1:")
for quad in range(4):
    for lane in range(4):
        e(f"vld1.32 {{{{d{16 + 2 * lane}-d{17 + 2 * lane}}}}}, [r{4 + lane}]!")
    e("vtrn.32 q8, q9")
    e("vtrn.32 q10, q11")
    e("vswp d17, d20")
    e("vswp d19, d22")
    e(f"add r12, sp, #{MSG + 64 * quad}")
    e("vstm r12, {{d16-d23}}")
for lane in range(4):
    e(f"add r{4 + lane}, r{4 + lane}, r8")
e(f"add r12, sp, #{HSAVE}")
e("vstm r12, {{d0-d15}}")
# Counter for this block, and the next block's.
ldq("q12", T0)
ldq("q13", T1)
e("vmov.i32 q14, #64")
e("vadd.i32 q15, q12, q14")
e("vclt.u32 q14, q15, q14")
e("vsub.i32 q14, q13, q14")
stq("q15", T0)
stq("q14", T1)
splat("q14", IV[4])
e("veor q12, q12, q14")
splat("q14", IV[5])
e("veor q13, q13, q14")
ldq("q14", V14)
ldq("q15", V15)
for i in range(4):
    splat(f"q{8 + i}", IV[i])

reg = {r: f"q{r}" for r in range(16)}
spilled = None
temp = None


def ensure(unit, at):
    global spilled, temp
    need = rows_of(unit)
    if temp is None:
        cands = [r for r in reg if r not in need]
        victim = max(cands, key=lambda r: next_use(r, at + 1))
        stq(reg[victim], SLOT + 16 * victim)
        temp = reg.pop(victim)
        spilled = victim
    if spilled in need:
        cands = [r for r in reg if r not in need]
        victim = max(cands, key=lambda r: next_use(r, at + 1))
        q = reg.pop(victim)
        stq(q, SLOT + 16 * victim)
        ldq(q, SLOT + 16 * spilled)
        reg[spilled] = q
        spilled = victim


def g_steps(g, mx, my, t):
    (a, b, c, dd) = [reg[x] for x in g]
    return [
        [f"vadd.i32 {a}, {a}, {b}"],
        [f"vldr {d(t)}, [sp, #{MSG + 16 * mx}]",
         f"vldr {d(t, 1)}, [sp, #{MSG + 16 * mx + 8}]",
         f"vadd.i32 {a}, {a}, {t}"],
        [f"veor {dd}, {dd}, {a}"],
        [f"vrev32.16 {dd}, {dd}"],
        [f"vadd.i32 {c}, {c}, {dd}"],
        [f"veor {t}, {b}, {c}", f"vshl.i32 {b}, {t}, #20", f"vsri.32 {b}, {t}, #12"],
        [f"vadd.i32 {a}, {a}, {b}"],
        [f"vldr {d(t)}, [sp, #{MSG + 16 * my}]",
         f"vldr {d(t, 1)}, [sp, #{MSG + 16 * my + 8}]",
         f"vadd.i32 {a}, {a}, {t}"],
        [f"veor {t}, {dd}, {a}", f"vshl.i32 {dd}, {t}, #24", f"vsri.32 {dd}, {t}, #8"],
        [f"vadd.i32 {c}, {c}, {dd}"],
        [f"veor {t}, {b}, {c}", f"vshl.i32 {b}, {t}, #25", f"vsri.32 {b}, {t}, #7"],
    ]


swaps = 0
for at, unit in enumerate(units):
    before = spilled
    ensure(unit, at)
    swaps += before is not None and before != spilled
    steps = [g_steps(g, mx, my, temp) for (g, mx, my) in unit]
    for k in range(len(steps[0])):
        for s in steps:
            for line in s[k]:
                e(line)

# v_j ^ v_(j+8) for each j, moved into q0..q7, then xored into the saved h.
res = {}
for i in range(8):
    lo, hi = i, i + 8
    if lo == spilled:
        ldq(temp, SLOT + 16 * lo)
        e(f"veor {temp}, {temp}, {reg[hi]}")
        res[i] = temp
        temp = reg.pop(hi)
        spilled = None
    elif hi == spilled:
        ldq(temp, SLOT + 16 * hi)
        e(f"veor {reg[lo]}, {reg[lo]}, {temp}")
        res[i] = reg[lo]
        spilled = None
    else:
        e(f"veor {reg[lo]}, {reg[lo]}, {reg[hi]}")
        res[i] = reg[lo]
for i in range(8):
    want = f"q{i}"
    have = res[i]
    if have == want:
        continue
    owner = [j for j in res if res[j] == want]
    if owner:
        e(f"vswp {have}, {want}")
        res[owner[0]] = have
    else:
        e(f"vmov {want}, {have}")
    res[i] = want
e(f"add r12, sp, #{HSAVE}")
e("vldm r12, {{d16-d31}}")
for i in range(8):
    e(f"veor q{i}, q{i}, q{8 + i}")
e("subs r9, r9, #1")
e("bne 1b")
e("vstm r0, {{d0-d15}}")
e("4:")
e(f"add sp, sp, #{FRAME}")
e("vpop {{d8-d15}}")
e("pop {{r4-r11, pc}}")

text = []
for line in out:
    if "{{" not in line and "}}" not in line:
        line = line.replace("{", "{{").replace("}", "}}")
    text.append(line)
open(sys.argv[1], "w").write("\n".join(text) + "\n")
print("swaps", swaps, "lines", len(text), file=sys.stderr)
