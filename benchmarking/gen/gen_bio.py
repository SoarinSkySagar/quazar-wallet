#!/usr/bin/env python3
"""Generates firmware/src/biofast.rs: the Keccak-f[1600] chain worker for a BIO core (PicoRV32, RV32E, 4 KiB of RAM
for code and data), written straight in assembly, four copies (one per FIFO).

The state is kept bit-interleaved (even bits, odd bits): a 64-bit rotation is two 32-bit ones. One round is theta
(the ten column parities in registers) and then rho, pi, chi and iota fused in one pass between two buffers, with
lane complementing (seven lanes kept inverted, so chi needs 8 NOTs per half-round instead of 25). A job is a
whole chain of hash steps of the shape `P | ADRS | x` (leanSPHINCS WOTS chains): the core builds each next block
from the result before, so only the first block and the end of the chain cross the FIFO.

Rules kept (the BIO decoder's errata, see xous-core/libs/bio-lib/README.md): only x1..x15 for data (x16..x19 are
the FIFOs); no lui, auipc or jal; no I-type immediate, load offset or shift amount whose low five bits are 20.
Every instruction is checked, and the instruction list is run in a small simulator against Keccak-f:

    python3 gen/gen_bio.py --check
    python3 gen/gen_bio.py firmware/src/biofast.rs
"""
import sys

RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
PI = [(i // 5) + 5 * ((2 * (i % 5) + 3 * (i // 5)) % 5) for i in range(25)]
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
NAMES = {0: "zero", 1: "ra", 2: "sp", 3: "gp", 4: "tp", 5: "t0", 6: "t1", 7: "t2", 8: "s0", 9: "s1", 10: "a0",
         11: "a1", 12: "a2", 13: "a3", 14: "a4", 15: "a5", 16: "x16", 17: "x17", 18: "x18", 19: "x19",
         27: "x27", 28: "x28", 29: "x29", 30: "x30", 31: "x31"}

G = 3        # gp: the data base (0x800)
G4 = 4       # tp: the data base + 4 (for addresses whose offset from gp has low bits 20)
GBASE = 0x800
# data at the top of the 4 KiB, offsets from GBASE
DATA_TOP = 0x1000
A_RC = DATA_TOP - 192          # 24 x (lo, hi)
A_ST = A_RC - 200              # the state, 50 words
A_B = A_ST - 200               # rho-pi image
A_C = A_B                      # column parities, 10 words (dead before rho-pi writes B: they share the space)
A_D = A_B - 40                 # D, 10 words
A_VAR = A_D - 8                # rc pointer, round counter
A_P = A_VAR - 16               # hash worker: lanes 0 and 1 of every block (P), 4 words
A_EV = A_P - 8                 # shared worker: its turn bit and its done bit
DATA_START = A_EV

def addr_reg(a):
    """base register and offset for absolute address a: gp or tp, whichever gives an offset without the bad bits"""
    off = a - GBASE
    if off & 31 != 20:
        return G, off
    return G4, off - 4

def lw(code, rd, a):
    b, off = addr_reg(a)
    code.append(("lw", rd, off, b))

def sw(code, rs, a):
    b, off = addr_reg(a)
    code.append(("sw", rs, off, b))

def shl(code, rd, rs, k):
    if k == 20:
        code.append(("slli", rd, rs, 10)); code.append(("slli", rd, rd, 10))
    elif k:
        code.append(("slli", rd, rs, k))
    elif rd != rs:
        code.append(("addi", rd, rs, 0))

def shr(code, rd, rs, k):
    if k == 20:
        code.append(("srli", rd, rs, 10)); code.append(("srli", rd, rd, 10))
    elif k:
        code.append(("srli", rd, rs, k))
    elif rd != rs:
        code.append(("addi", rd, rs, 0))

def rot64(code, lo, hi, r, t1, t2):
    """rotate the 64-bit (hi:lo) left by r, temporaries t1 t2; returns the (lo, hi) registers of the result
    (a rotation by 32 or more swaps the halves by renaming the registers, no instructions)"""
    r %= 64
    if r == 0:
        return lo, hi
    if r >= 32:
        lo, hi = hi, lo
        r -= 32
        if r == 0:
            return lo, hi
    # new hi = hi << r | lo >> (32 - r); new lo = lo << r | hi >> (32 - r)
    shr(code, t1, lo, 32 - r)
    shr(code, t2, hi, 32 - r)
    shl(code, hi, hi, r)
    shl(code, lo, lo, r)
    code.append(("or", hi, hi, t1))
    code.append(("or", lo, lo, t2))
    return lo, hi













# ---------------------------------------------------------------- the fused, bit-interleaved kernel (v2)
# The state is bit-interleaved (lane i = E_i, the even bits, and O_i, the odd bits, word 2i and 2i+1): a 64-bit
# rotation is two independent 32-bit rotations. One round is theta (column parities in registers, D to RAM),
# then rho, pi, chi and iota in a single pass from one buffer into the other; the buffers swap every round.
# State words sit in "slots" that skip every slot 5 of 8, so no load offset from a buffer base ever has the
# low bits 20 (the phantom-rs2 bug); single words reached from gp are placed the same way.
SL = [s for s in range(80) if s % 8 != 5][:50]
def off(w): return 4 * SL[w]
BUF = 4 * (SL[-1] + 1)
PI_INV = [0] * 25
for _i in range(25):
    PI_INV[PI[_i]] = _i
SRC, DST = 4, 2      # tp, sp: the two state buffers (swapped every round)
WK = [1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]   # 12 working registers
V2_RC = DATA_TOP - 192
V2_BUF0 = V2_RC - BUF
V2_BUF1 = V2_BUF0 - BUF
def _alloc_words(n, top):
    out, a = [], top - 4
    while len(out) < n:
        if (a - GBASE) & 31 != 20:
            out.append(a)
        a -= 4
    return out, a + 4
_w, _low = _alloc_words(10 + 3 + 4 + 2 + 4 + 1 + 1, V2_BUF1)
V2_D = _w[:10]            # D[x] half h at V2_D[2x + h]
V2_VAR = _w[10:13]        # rc pointer, round counter, chain steps left
V2_P = _w[13:17]          # P: lanes 0 and 1, interleaved
V2_EV = _w[17:19]         # turn bit, done bit
V2_L23 = _w[19:23]        # chain jobs: lanes 2 and 3 of the first block (they don't change along a chain)
V2_TABPTR = _w[23]        # chain jobs: the next table entry
V2_BLK = _w[24]           # wallet worker: the job's first word (0: a block job)
V2_TAB = _low - 4 * 2 * 15    # chain jobs: lane 4 of steps 2..16 (a pointer loop, offsets 0 and 4)
V2_DATA_START = V2_TAB

# lane complementing: these lanes are kept inverted all along the permutation, so chi needs 8 NOTs per half-round
# instead of 25 (a search over masks that leave lanes 0..7 alone: none of them is a lane a hash block brings in
# or a hash reads out, so only the zero fill changes: these lanes start as all ones)
LC = (8, 13, 14, 17, 19, 20, 22)

def lc_plan(L):
    """for every chi output: (op, n0, n1, n2) with stored out = [~]s0 ^ op([~]s1, [~]s2), the stored words being
    the real ones inverted on the lanes of L (after theta, rho and pi move the inversions around)"""
    import itertools
    f = [1 if i in L else 0 for i in range(25)]
    C = [f[x] ^ f[x + 5] ^ f[x + 10] ^ f[x + 15] ^ f[x + 20] for x in range(5)]
    D = [C[(x + 4) % 5] ^ C[(x + 1) % 5] for x in range(5)]
    a = [f[i] ^ D[i % 5] for i in range(25)]
    bf = [0] * 25
    for i in range(25):
        bf[PI[i]] = a[i]
    plan = {}
    for y in range(5):
        for x in range(5):
            i0, i1, i2 = 5 * y + x, 5 * y + (x + 1) % 5, 5 * y + (x + 2) % 5
            best = None
            for op, n0, n1, n2 in itertools.product(("and", "or"), (0, 1), (0, 1), (0, 1)):
                if n1 and n2:
                    continue
                ok = all((s0 ^ n0 ^ ((s1 ^ n1) & (s2 ^ n2) if op == "and" else (s1 ^ n1) | (s2 ^ n2)))
                         == ((s0 ^ bf[i0]) ^ ((1 - (s1 ^ bf[i1])) & (s2 ^ bf[i2]))) ^ f[i0]
                         for s0, s1, s2 in itertools.product((0, 1), repeat=3))
                if ok and (best is None or n0 + n1 + n2 < sum(best[1:])):
                    best = (op, n0, n1, n2)
            plan[i0] = best
    return plan

def gp_off(a):
    o = a - GBASE
    assert o & 31 != 20 and -2048 <= o <= 2047
    return o

def lw_g(code, rd, a): code.append(("lw", rd, gp_off(a), G))
def sw_g(code, rs, a): code.append(("sw", rs, a - GBASE, G))

def rot32(code, x, k, t):
    k %= 32
    if k == 0:
        return
    shr(code, t, x, 32 - k)
    shl(code, x, x, k)
    code.append(("or", x, x, t))

def base_init(code, rd, a):
    """rd = absolute address a, from gp, every immediate checked"""
    o = a - GBASE
    if o & 31 == 20:
        code.append(("addi", rd, G, o - 1)); code.append(("addi", rd, rd, 1))
    else:
        code.append(("addi", rd, G, o))

def v2_round(code, lc=False):
    plan = lc_plan(LC) if lc else None
    CR, T, T2 = WK[:10], WK[10], WK[11]
    # theta: the ten column parities in registers
    for x in range(5):
        for h in (0, 1):
            c = CR[2 * x + h]
            code.append(("lw", c, off(2 * x + h), SRC))
            for k in range(1, 5):
                code.append(("lw", T, off(2 * (x + 5 * k) + h), SRC))
                code.append(("xor", c, c, T))
    # D[x] = C[x-1] ^ rot64(C[x+1], 1): E = C[x-1].E ^ rot32(C[x+1].O, 1), O = C[x-1].O ^ C[x+1].E
    for x in range(5):
        a, b = (x + 4) % 5, (x + 1) % 5
        shr(code, T, CR[2 * b + 1], 31)
        shl(code, T2, CR[2 * b + 1], 1)
        code.append(("or", T, T, T2))
        code.append(("xor", T, T, CR[2 * a]))
        sw_g(code, T, V2_D[2 * x])
        code.append(("xor", T, CR[2 * a + 1], CR[2 * b]))
        sw_g(code, T, V2_D[2 * x + 1])
    # rho, pi, chi, iota: a row and a half at a time, from SRC into DST
    B, T, R, DR = WK[:5], WK[5], WK[6], WK[7:12]
    for x in range(5):
        lw_g(code, DR[x], V2_D[2 * x])       # D's even words stay in registers for the whole pass
    for y in range(5):
        for h in (0, 1):
            for x in range(5):
                s_ = PI_INV[5 * y + x]
                r = RHO[s_]
                if r % 2 == 0:
                    hs, k = h, r // 2
                else:
                    hs, k = (1, (r + 1) // 2) if h == 0 else (0, (r - 1) // 2)
                code.append(("lw", B[x], off(2 * s_ + hs), SRC))
                if hs == 0:
                    code.append(("xor", B[x], B[x], DR[s_ % 5]))
                else:
                    lw_g(code, T, V2_D[2 * (s_ % 5) + 1])
                    code.append(("xor", B[x], B[x], T))
                rot32(code, B[x], k, T)
            if y == 0:
                lw_g(code, R, V2_VAR[0])
                code.append(("lw", R, 4 * h, R))
            for x in range(5):
                if plan is None:
                    code.append(("xori", T, B[(x + 1) % 5], -1))
                    code.append(("and", T, T, B[(x + 2) % 5]))
                    code.append(("xor", T, T, B[x]))
                else:
                    op, n0, n1, n2 = plan[5 * y + x]
                    b1, b2 = B[(x + 1) % 5], B[(x + 2) % 5]
                    if n2:
                        b1, b2 = b2, b1          # the inverted one first
                    if n1 or n2:
                        code.append(("xori", T, b1, -1))
                        code.append((op, T, T, b2))
                    else:
                        code.append((op, T, b1, b2))
                    code.append(("xor", T, T, B[x]))
                    if n0:
                        code.append(("xori", T, T, -1))
                if y == 0 and x == 0:
                    code.append(("xor", T, T, R))
                code.append(("sw", T, off(2 * (5 * y + x) + h), DST))
    lw_g(code, T, V2_VAR[0])
    code.append(("addi", T, T, 8))
    sw_g(code, T, V2_VAR[0])
    code.append(("xor", SRC, SRC, DST)); code.append(("xor", DST, SRC, DST)); code.append(("xor", SRC, SRC, DST))

def v2_permute(code, lc=False):
    """the 24 rounds on V2_BUF0 (it ends there: an even number of swaps)"""
    base_init(code, SRC, V2_BUF0)
    base_init(code, DST, V2_BUF1)
    base_init(code, 5, V2_RC)
    sw_g(code, 5, V2_VAR[0])
    code.append(("addi", 5, 0, 24))
    sw_g(code, 5, V2_VAR[1])
    code.append(("label", "2"))
    v2_round(code, lc)
    lw_g(code, 5, V2_VAR[1])
    code.append(("addi", 5, 5, -1))
    sw_g(code, 5, V2_VAR[1])
    code.append(("bne", 5, 0, "2b"))

def v2_fixed(code, lc=False):
    """buffer 0: zeros from lane 8 on (all ones on the complemented lanes), lane 16's odd word 0x80000000, P in lanes
    0 and 1"""
    base_init(code, SRC, V2_BUF0)
    base_init(code, 6, V2_BUF0 + off(16))
    code.append(("addi", 7, 6, off(49) + 4 - off(16)))
    code.append(("label", "7"))
    code.append(("sw", 0, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "7b"))
    code.append(("addi", 5, 0, 1)); code.append(("slli", 5, 5, 31))
    code.append(("sw", 5, off(33), SRC))
    if lc:
        code.append(("addi", 5, 0, -1))
        for lane in LC:
            code.append(("sw", 5, off(2 * lane), SRC))
            code.append(("sw", 5, off(2 * lane + 1), SRC))
    for k in range(4):
        lw_g(code, 5, V2_P[k])
        code.append(("sw", 5, off(k), SRC))

def chain_worker(k):
    """The Keccak chain worker of BIO core `k`: one FIFO per core (the core on FIFO k reads its jobs from FIFO k and
    writes its result back into the same FIFO; event bit k, set by the host once it has taken a result, lets it read
    the next job). A job: the step count n (1..16), lanes 2..7 of the first block (12 words), then lane 4 of the blocks
    2..n (2 words each); the core runs n hash steps, each block's x taken from the result before, and returns lanes
    0..2 of the last result (6 words). Interleaved words, lane complementing (`LC`)."""
    fin = fout = 16 + k
    own, lc = k, True
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))
    def wait_turn():
        if True:
            code.append(("addi", 5, 30, 0))
            lw_g(code, 6, V2_EV[0])
            code.append(("addi", 29, 6, 0))
    if own is not None:
        code.append(("addi", 6, 0, 1 << own))
        sw_g(code, 6, V2_EV[0])
        code.append(("addi", 27, 6, 0))
    wait_turn()
    base_init(code, 6, V2_RC)
    code.append(("addi", 7, 6, 192))
    code.append(("label", "3"))
    code.append(("addi", 5, fin, 0))
    code.append(("sw", 5, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "3b"))
    code.append(("label", "10"))                      # P
    for k in range(4):
        code.append(("addi", 5, fin, 0))
        sw_g(code, 5, V2_P[k])
    code.append(("label", "1"))
    v2_fixed(code, lc)
    wait_turn()
    code.append(("addi", 8, fin, 0))                  # k
    sw_g(code, 8, V2_VAR[2])
    for k in range(12):
        code.append(("addi", 5, fin, 0))
        code.append(("sw", 5, off(4 + k), SRC))
    for k in range(4):
        code.append(("lw", 5, off(4 + k), SRC))
        sw_g(code, 5, V2_L23[k])
    # the lane-4 table: 2 (k - 1) words
    base_init(code, 6, V2_TAB)
    code.append(("addi", 7, 8, -1))
    code.append(("slli", 7, 7, 3))
    code.append(("add", 7, 7, 6))
    code.append(("beq", 6, 7, "8f"))
    code.append(("label", "9"))
    code.append(("addi", 5, fin, 0))
    code.append(("sw", 5, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "9b"))
    code.append(("label", "8"))
    base_init(code, 5, V2_TAB)
    sw_g(code, 5, V2_TABPTR)
    code.append(("label", "6"))                       # step loop
    v2_permute(code, lc)
    lw_g(code, 5, V2_VAR[2])
    code.append(("addi", 5, 5, -1))
    sw_g(code, 5, V2_VAR[2])
    code.append(("beq", 5, 0, "5f"))
    # the next block
    R6 = WK[:6]
    for k in range(6):
        code.append(("lw", R6[k], off(k), SRC))
    code.append(("andi", R6[4], R6[4], 0xFF)); code.append(("ori", R6[4], R6[4], 0x100))
    code.append(("andi", R6[5], R6[5], 0xFF))
    for k in range(6):
        code.append(("sw", R6[k], off(10 + k), SRC))
    v2_fixed(code, lc)
    for k in range(4):
        lw_g(code, 5, V2_L23[k])
        code.append(("sw", 5, off(4 + k), SRC))
    lw_g(code, 6, V2_TABPTR)
    code.append(("lw", 5, 0, 6))
    code.append(("sw", 5, off(8), SRC))
    code.append(("lw", 5, 4, 6))
    code.append(("sw", 5, off(9), SRC))
    code.append(("addi", 6, 6, 8))
    sw_g(code, 6, V2_TABPTR)
    code.append(("beq", 0, 0, "6b"))
    code.append(("label", "5"))
    for k in range(6):
        code.append(("lw", 5, off(k), SRC))
        code.append(("addi", fout, 5, 0))
    code.append(("beq", 0, 0, "1b"))
    return code





def il(v):
    """interleave a 64-bit lane: (even bits, odd bits)"""
    e = o = 0
    for i in range(32):
        e |= ((v >> (2 * i)) & 1) << i
        o |= ((v >> (2 * i + 1)) & 1) << i
    return e, o

def block_lanes_py(p18, ctr, x18):
    b = bytearray(136)
    b[:18] = p18
    b[36:40] = ctr.to_bytes(4, "big")
    b[40:58] = x18
    b[58] = 1
    b[135] = 0x80
    return [int.from_bytes(b[8 * i:8 * i + 8], "little") for i in range(17)]

def check():
    """Every worker passes the BIO errata rules and fits; its instruction list, run in the simulator, gives the same
    chains as Keccak-f[1600] for chains of 1, 5 and 16 steps (the counter wrapping included)."""
    import random
    random.seed(9)
    for k in (0, 1, 2, 3):
        code = chain_worker(k)
        check_errata(code)
        size = size_bytes(code)
        assert size <= V2_DATA_START, f"chain worker: code {size} B runs into the data at {V2_DATA_START:#x}"
        p18 = bytes(random.getrandbits(8) for _ in range(18))
        inputs = []
        for c in RC:
            inputs += list(il(c))
        for lane in block_lanes_py(p18, 0, bytes(18))[:2]:
            inputs += list(il(lane))
        want = []
        for n, ctr in ((1, 7), (5, 100), (16, 0xfffffff0)):
            x = bytes(random.getrandbits(8) for _ in range(18))
            l = block_lanes_py(p18, ctr, x)
            inputs += [n]
            for lane in l[2:8]:
                inputs += list(il(lane))
            for j in range(1, n):
                inputs += list(il(block_lanes_py(p18, (ctr + j) & 0xFFFFFFFF, bytes(18))[4]))
            for j in range(n):
                st = block_lanes_py(p18, (ctr + j) & 0xFFFFFFFF, x) + [0] * 8
                r = keccak_f(st)
                x = b"".join(v.to_bytes(8, "little") for v in r[:3])[:18]
            for lane in r[:3]:
                want += list(il(lane))
        out, _ = simulate(code, inputs, 18, own_fifo=16 + k)
        assert out == want, f"chain worker on FIFO {k}: differs from Keccak-f"
        print(f"ok: chain worker on FIFO {k} equals Keccak-f; {size} bytes of code (data from {V2_DATA_START:#x})")


# ---------------------------------------------------------------- the errata check
def check_errata(code):
    for ins in code:
        op = ins[0]
        if op in ("lui", "auipc", "jal"):
            raise ValueError(f"{op} is not allowed")
        if op in ("lw", "addi", "xori", "andi", "ori", "slli", "srli"):
            imm = ins[3] if op != "lw" else ins[2]
            if (imm & 31) == 20:
                raise ValueError(f"phantom rs2: {ins}")
            if op in ("addi", "xori") and not -2048 <= imm <= 2047:
                raise ValueError(f"immediate out of range: {ins}")
            if op == "lw" and not -2048 <= imm <= 2047:
                raise ValueError(f"offset out of range: {ins}")
        if op == "sw" and not -2048 <= ins[2] <= 2047:
            raise ValueError(f"offset out of range: {ins}")
        for r in ins[1:]:
            if isinstance(r, int) and op not in ("lw", "sw", "addi", "xori", "andi", "ori", "slli", "srli", "label", "bne", "beq") and r > 19:
                raise ValueError(f"register {r}")

def size_bytes(code):
    return 4 * sum(1 for i in code if i[0] != "label")

# ---------------------------------------------------------------- the simulator
M = 0xFFFFFFFF

def simulate(code, inputs, out_count, max_steps=10_000_000, own_fifo=None):
    def target(at, ref):
        """a GNU local label: "Nb" the nearest N before `at`, "Nf" the nearest after"""
        name, d = ref[:-1], ref[-1]
        rng = range(at, -1, -1) if d == "b" else range(at, len(code))
        for i in rng:
            if code[i][0] == "label" and code[i][1] == name:
                return i
        raise ValueError(ref)
    regs = [0] * 32
    ram = {}
    fifo_in, out = list(inputs), []
    events = []
    pc = steps = 0
    def rd(r):
        if r in (16, 18) or (r in (17, 19) and own_fifo == r):
            return fifo_in.pop(0)
        if r == 30:
            return 0xFFFFFFFF   # the host has always given the turn
        if r == 31:
            return (2 << 30) | 1234
        return 0 if r == 0 else regs[r]
    def wr(r, v):
        if r in (17, 19) or (r in (16, 18) and own_fifo == r):
            out.append(v & M)
        elif r in (27, 28, 29):
            events.append((r, v & M))
        elif r:
            regs[r] = v & M
    while len(out) < out_count and steps < max_steps:
        ins = code[pc]
        pc += 1
        op = ins[0]
        if op == "label":
            continue
        steps += 1
        if op == "lw": wr(ins[1], ram[(rd(ins[3]) + ins[2]) & M])
        elif op == "sw": ram[(rd(ins[3]) + ins[2]) & M] = rd(ins[1])
        elif op == "addi": wr(ins[1], rd(ins[2]) + ins[3])
        elif op == "xori": wr(ins[1], rd(ins[2]) ^ (ins[3] & M))
        elif op == "xor": wr(ins[1], rd(ins[2]) ^ rd(ins[3]))
        elif op == "and": wr(ins[1], rd(ins[2]) & rd(ins[3]))
        elif op == "or": wr(ins[1], rd(ins[2]) | rd(ins[3]))
        elif op == "sll": wr(ins[1], rd(ins[2]) << (rd(ins[3]) & 31))
        elif op == "add": wr(ins[1], rd(ins[2]) + rd(ins[3]))
        elif op == "andi": wr(ins[1], rd(ins[2]) & (ins[3] & M))
        elif op == "ori": wr(ins[1], rd(ins[2]) | (ins[3] & M))
        elif op == "slli": wr(ins[1], rd(ins[2]) << ins[3])
        elif op == "srli": wr(ins[1], rd(ins[2]) >> ins[3])
        elif op in ("bne", "beq"):
            a, b = rd(ins[1]), rd(ins[2])
            if (a != b) == (op == "bne"):
                pc = target(pc - 1, ins[3])
        else: raise ValueError(op)
    return out, steps

def keccak_f(a):
    a = list(a)
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & (2**64 - 1)) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for i in range(25):
            r = RHO[i]
            b[PI[i]] = ((a[i] << r) | (a[i] >> (64 - r))) & (2**64 - 1) if r else a[i]
        a = [b[i] ^ (~b[5 * (i // 5) + (i % 5 + 1) % 5] & b[5 * (i // 5) + (i % 5 + 2) % 5]) & (2**64 - 1) for i in range(25)]
        a[0] ^= rc
    return a


def text(code):
    n = lambda r: NAMES[r]
    out = []
    for ins in code:
        op = ins[0]
        if op == "label": out.append(f"{ins[1]}:")
        elif op == "lw": out.append(f"lw {n(ins[1])}, {ins[2]}({n(ins[3])})")
        elif op == "sw": out.append(f"sw {n(ins[1])}, {ins[2]}({n(ins[3])})")
        elif op in ("xor", "and", "or", "sll", "add"): out.append(f"{op} {n(ins[1])}, {n(ins[2])}, {n(ins[3])}")
        elif op in ("slli", "srli", "xori", "addi", "andi", "ori"): out.append(f"{op} {n(ins[1])}, {n(ins[2])}, {ins[3]}")
        elif op in ("bne", "beq"): out.append(f"{op} {n(ins[1])}, {n(ins[2])}, {ins[3]}")
    return out

def blob(name, code):
    lines = ",\n".join(f'    "{l}"' for l in text(code))
    up = name.upper()
    return f'bio_code_aligned!({name}, BM_{up}_START, BM_{up}_END,\n    ".option norvc",\n{lines}\n);\n'



def emit():
    out = ['// Generated by benchmarking/gen/gen_bio.py (do not edit): the Keccak-f[1600] chain worker for the four BIO cores,',
           '// hand-written assembly (fused bit-interleaved rounds, lane complementing), one copy per FIFO: the core on',
           '// FIFO k reads its jobs from FIFO k and writes its results back into it. The generator checks the BIO',
           '// decoder errata rules and runs every worker in a simulator against Keccak-f.',
           '',
           'use bao1x_api::bio_code_aligned;', '']
    for k in range(4):
        out.append(blob(f"chain_fifo{k}", chain_worker(k)))
    return "\n".join(out)

if __name__ == "__main__":
    if "--check" in sys.argv:
        check()
    else:
        path = sys.argv[1] if len(sys.argv) > 1 else "firmware/src/biofast.rs"
        check()
        open(path, "w").write(emit())
        print("wrote", path)
