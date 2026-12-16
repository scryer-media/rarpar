# Writes src/blake3_arm.inc: python3 gen/blake3_arm.py src/blake3_arm.inc
import sys
# BLAKE3 hash_many, four lanes in NEON Q registers, ARMv7 (ARM and Thumb-2).
SCHEDULE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
]
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
GS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
      (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
FRAME = 576
MSG = 0
SLOT = 256
CNT = 512
ARGS = FRAME + 36 + 64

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


# Units: pairs of independent G functions, with their message words.
units = []
for r in range(7):
    s = SCHEDULE[r]
    for p in range(4):
        pair = []
        for k in (2 * p, 2 * p + 1):
            pair.append((GS[k], s[2 * k], s[2 * k + 1]))
        units.append(pair)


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
# Counter words per lane: lo in r4-r7, hi in r8-r11.
e("mov r4, r2")
e("mov r8, r3")
for lane in (1, 2, 3):
    e(f"adds r{4 + lane}, r2, #{lane}")
    e(f"adc r{8 + lane}, r3, #0")
e(f"ldrb r12, [sp, #{ARGS}]")
e("cmp r12, #0")
e("bne 2f")
for lane in (1, 2, 3):
    e(f"mov r{4 + lane}, r2")
    e(f"mov r{8 + lane}, r3")
e("2:")
e(f"add r12, sp, #{CNT}")
e("stm r12, {r4-r11}")
e("lsl lr, r1, #6")
e("mov r4, r0")
e("add r5, r4, lr")
e("add r6, r5, lr")
e("add r7, r6, lr")
e("mov r8, r1")
e(f"ldr r9, [sp, #{ARGS + 4}]")
e(f"ldr r10, [sp, #{ARGS + 8}]")
e(f"ldr r11, [sp, #{ARGS + 12}]")
for i in range(8):
    splat(f"q{i}", IV[i])
e("1:")
# Message words, transposed: word w of the four lanes at MSG + 16 w.
for quad in range(4):
    for lane in range(4):
        e(f"vld1.32 {{{{d{16 + 2 * lane}-d{17 + 2 * lane}}}}}, [r{4 + lane}]!")
    e("vtrn.32 q8, q9")
    e("vtrn.32 q10, q11")
    e("vswp d17, d20")
    e("vswp d19, d22")
    e(f"add r12, sp, #{MSG + 64 * quad}")
    e("vstm r12, {{d16-d23}}")
for i in range(4):
    splat(f"q{8 + i}", IV[i])
e(f"add r12, sp, #{CNT}")
e("vld1.32 {{d24-d27}}, [r12]")
e("vmov.i32 q14, #64")
e("orr r12, r9, r10")
e("cmp r8, #1")
e("bne 3f")
e("orr r12, r12, r11")
e("3:")
e("vdup.32 q15, r12")

reg = {r: f"q{r}" for r in range(16)}  # row -> register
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

# Chaining values: cv_i = v_i ^ v_(i+8), then into q0..q7.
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
e("mov r10, #0")
e("subs r8, r8, #1")
e("bne 1b")
e(f"ldr r12, [sp, #{ARGS + 16}]")
for lane in range(4):
    x = lane % 2
    h = lane // 2
    e(f"vst4.32 {{{{d{0 + h}[{x}], d{2 + h}[{x}], d{4 + h}[{x}], d{6 + h}[{x}]}}}}, [r12]!")
    e(f"vst4.32 {{{{d{8 + h}[{x}], d{10 + h}[{x}], d{12 + h}[{x}], d{14 + h}[{x}]}}}}, [r12]!")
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
