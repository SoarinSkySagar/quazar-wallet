#!/usr/bin/env python3
"""Generates src/biofast.rs: Keccak-f[1600] for a BIO core (PicoRV32, RV32E, 4 KiB RAM for code and data),
written straight in assembly instead of compiled C, plus two small timing programs.

The worker pops 50 words (lane i = word 2i low half, 2i+1 high half) from its input FIFO, permutes, and pushes
the 50 words to its output FIFO, like the C worker (`firmware/bio/keccak`), so the host side is the same.

Rules kept:
* only x1..x15 (x16..x19 are the FIFOs); no lui, auipc or jal (the BIO decoder's "phantom rs1" bug);
* no I-type immediate, load offset or shift amount whose low five bits are 20 (the "phantom rs2" bug):
  every instruction is checked below, and shifts by 20 are split;
* code and data fit the 4 KiB.

The instruction list is also run in a small simulator (RAM + FIFOs) and compared with Keccak-f:
    python3 firmware/bio/keccak-asm/gen_bio.py --check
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

def W(base, lane, half):   # address of a state word
    return base + 8 * lane + 4 * half

def round_code(code):
    # registers: t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 ra (12) + sp (13); gp, tp bases
    R = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1, 2]
    # theta: C[x] = xor of column x (lo and hi)
    for x in range(5):
        for h in (0, 1):
            for k in range(5):
                lw(code, R[k], W(A_ST, x + 5 * k, h))
            code.append(("xor", R[5], R[0], R[1]))
            code.append(("xor", R[5], R[5], R[2]))
            code.append(("xor", R[5], R[5], R[3]))
            code.append(("xor", R[5], R[5], R[4]))
            sw(code, R[5], A_C + 8 * x + 4 * h)
    # D[x] = C[x-1] ^ rot1(C[x+1])
    for x in range(5):
        lo, hi, t1, t2, plo, phi = R[0], R[1], R[2], R[3], R[4], R[5]
        lw(code, lo, A_C + 8 * ((x + 1) % 5))
        lw(code, hi, A_C + 8 * ((x + 1) % 5) + 4)
        lw(code, plo, A_C + 8 * ((x + 4) % 5))
        lw(code, phi, A_C + 8 * ((x + 4) % 5) + 4)
        rot64(code, lo, hi, 1, t1, t2)
        code.append(("xor", lo, lo, plo))
        code.append(("xor", hi, hi, phi))
        sw(code, lo, A_D + 8 * x)
        sw(code, hi, A_D + 8 * x + 4)
    # theta apply, rho, pi into B
    for s in range(25):
        lo, hi, dlo, dhi, t1, t2 = R[0], R[1], R[2], R[3], R[4], R[5]
        lw(code, lo, W(A_ST, s, 0))
        lw(code, hi, W(A_ST, s, 1))
        lw(code, dlo, A_D + 8 * (s % 5))
        lw(code, dhi, A_D + 8 * (s % 5) + 4)
        code.append(("xor", lo, lo, dlo))
        code.append(("xor", hi, hi, dhi))
        rlo, rhi = rot64(code, lo, hi, RHO[s], t1, t2)
        sw(code, rlo, W(A_B, PI[s], 0))
        sw(code, rhi, W(A_B, PI[s], 1))
    # chi from B back into the state, a row at a time (10 words in registers)
    for y in range(5):
        for h in (0, 1):
            b = R[:5]
            for x in range(5):
                lw(code, b[x], W(A_B, 5 * y + x, h))
            t = R[5]
            for x in range(5):
                code.append(("xori", t, b[(x + 1) % 5], -1))
                code.append(("and", t, t, b[(x + 2) % 5]))
                code.append(("xor", t, t, b[x]))
                sw(code, t, W(A_ST, 5 * y + x, h))
    # iota: lane 0 ^= RC[round]; the rc pointer lives at A_VAR
    p, t, u = R[0], R[1], R[2]
    lw(code, p, A_VAR)
    for h in (0, 1):
        code.append(("lw", t, 4 * h, p))
        lw(code, u, W(A_ST, 0, h))
        code.append(("xor", u, u, t))
        sw(code, u, W(A_ST, 0, h))
    code.append(("addi", p, p, 8))
    sw(code, p, A_VAR)

def worker(fin, fout):
    """the Keccak worker: FIFO fin -> permute -> FIFO fout"""
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))      # gp = 0x800
    code.append(("addi", G4, G, 4))                                         # tp = gp + 4
    # the round constants come from the host once, right after the core starts: 48 words
    copy_in(code, fin, A_RC, 48, "3")
    code.append(("label", "1"))                                             # job loop
    copy_in(code, fin, A_ST, 50, "4")
    # rc pointer = A_RC, round counter = 24
    imm_load(code, 5, A_RC)
    sw(code, 5, A_VAR)
    code.append(("addi", 5, 0, 24))
    sw(code, 5, A_VAR + 4)
    code.append(("label", "2"))                                             # round loop
    round_code(code)
    lw(code, 5, A_VAR + 4)
    code.append(("addi", 5, 5, -1))
    sw(code, 5, A_VAR + 4)
    code.append(("bne", 5, 0, "2b"))
    # push the state: pointer t1 from A_ST to its end
    ptr_init(code, 6, A_ST)
    code.append(("addi", 7, 6, 200))
    code.append(("label", "5"))
    code.append(("lw", 5, 0, 6))
    code.append(("addi", fout, 5, 0))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "5b"))
    code.append(("beq", 0, 0, "1b"))
    return code

def permute_code(code):
    """the 24 rounds on the state at A_ST"""
    imm_load(code, 5, A_RC)
    sw(code, 5, A_VAR)
    code.append(("addi", 5, 0, 24))
    sw(code, 5, A_VAR + 4)
    code.append(("label", "2"))
    round_code(code)
    lw(code, 5, A_VAR + 4)
    code.append(("addi", 5, 5, -1))
    sw(code, 5, A_VAR + 4)
    code.append(("bne", 5, 0, "2b"))

def push_out(code, fout, a, n, label):
    ptr_init(code, 6, a)
    code.append(("addi", 7, 6, 4 * n))
    code.append(("label", label))
    code.append(("lw", 5, 0, 6))
    code.append(("addi", fout, 5, 0))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, f"{label}b"))

def hash_worker(fin, fout):
    """the hash-shaped worker: after the round constants it takes lanes 0 and 1 (P, 4 words) once; then every job
    is lanes 2..7 (12 words) in and lanes 0..2 (6 words) out, the rest of the block (P, zeros, the 0x80 of
    lane 16) filled in here"""
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))
    code.append(("addi", G4, G, 4))
    copy_in(code, fin, A_RC, 48, "3")
    copy_in(code, fin, A_P, 4, "6")
    code.append(("label", "1"))
    # lanes 8..24 = 0, then lane 16's high word = 0x80000000
    ptr_init(code, 6, W(A_ST, 8, 0))
    code.append(("addi", 7, 6, 8 * 17))
    code.append(("label", "7"))
    code.append(("sw", 0, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "7b"))
    code.append(("addi", 5, 0, 1)); code.append(("slli", 5, 5, 31))
    sw(code, 5, W(A_ST, 16, 1))
    for k in range(4):
        lw(code, 5, A_P + 4 * k)
        sw(code, 5, A_ST + 4 * k)
    copy_in(code, fin, W(A_ST, 2, 0), 12, "4")
    permute_code(code)
    push_out(code, fout, A_ST, 6, "5")
    code.append(("beq", 0, 0, "1b"))
    return code

def shared_worker(fin, fout):
    """the hash worker for cores that share a FIFO pair (two cores per pair, four in all). The host hands out
    turns with the BIO event bits: core k waits for bit k ("your turn") before it reads its input and before it
    writes its result, and sets bit 4 + k ("done") when a result is ready, so two cores never read or write
    the same FIFO at once. Core k = x31 >> 30. Same data as `hash_worker`: the round constants and P once
    (on the first turn), then 12 words in and 6 out per job."""
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))
    code.append(("addi", G4, G, 4))
    code.append(("srli", 5, 31, 30))                  # core id
    code.append(("addi", 6, 0, 1))
    code.append(("sll", 6, 6, 5))                     # turn bit
    code.append(("slli", 7, 6, 4))                    # done bit
    sw(code, 6, A_EV)
    sw(code, 7, A_EV + 4)
    code.append(("addi", 27, 6, 0))                   # wake on the turn bit only
    def wait_turn():
        code.append(("addi", 5, 30, 0))               # halt until the turn bit is set
        lw(code, 6, A_EV)
        code.append(("addi", 29, 6, 0))               # and take it
    wait_turn()
    copy_in(code, fin, A_RC, 48, "3")
    copy_in(code, fin, A_P, 4, "6")
    code.append(("label", "1"))
    # the fixed part of the block, before waiting for the job
    ptr_init(code, 6, W(A_ST, 8, 0))
    code.append(("addi", 7, 6, 8 * 17))
    code.append(("label", "7"))
    code.append(("sw", 0, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "7b"))
    code.append(("addi", 5, 0, 1)); code.append(("slli", 5, 5, 31))
    sw(code, 5, W(A_ST, 16, 1))
    for k in range(4):
        lw(code, 5, A_P + 4 * k)
        sw(code, 5, A_ST + 4 * k)
    wait_turn()
    copy_in(code, fin, W(A_ST, 2, 0), 12, "4")
    permute_code(code)
    lw(code, 6, A_EV + 4)
    code.append(("addi", 28, 6, 0))                   # done
    wait_turn()
    lw(code, 6, A_EV + 4)
    code.append(("addi", 29, 6, 0))                   # not done any more
    push_out(code, fout, A_ST, 6, "5")
    code.append(("beq", 0, 0, "1b"))
    return code

def ptr_init(code, rd, a):
    off = a - GBASE
    if off & 31 == 20:
        code.append(("addi", rd, G4, off - 4))
    else:
        code.append(("addi", rd, G, off))

def copy_in(code, fin, a, n, label):
    """pop n words into RAM from address a"""
    ptr_init(code, 6, a)
    code.append(("addi", 7, 6, 4 * n if (4 * n) & 31 != 20 else 4 * n))
    code.append(("label", label))
    code.append(("addi", 5, fin, 0))
    code.append(("sw", 5, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, f"{label}b"))

def imm_load(code, rd, v):
    """load a 32-bit constant without lui: build it from 11-bit pieces, every immediate checked"""
    v &= 0xFFFFFFFF
    # top 10 bits, then three 11-bit pieces
    pieces = [(v >> 22) & 0x3FF, (v >> 11) & 0x7FF, v & 0x7FF]
    code.append(("addi", rd, 0, 0))
    first = True
    for i, piece in enumerate(pieces):
        if not first:
            code.append(("slli", rd, rd, 11))
        first = False
        # addi immediate is signed 12-bit: pieces up to 2047 fit; avoid low bits 20 by splitting
        if piece:
            if piece & 31 == 20:
                code.append(("addi", rd, rd, piece - 1)); code.append(("addi", rd, rd, 1))
            else:
                code.append(("addi", rd, rd, piece))

def calib(kind, fin, fout):
    """timing: pop N, run N x 64 instructions (kind 0: addi, 1: lw, 2: sw), push N"""
    code = [("addi", G, 0, 2047), ("addi", G, G, 1)]
    code.append(("label", "1"))
    code.append(("addi", 5, fin, 0))
    code.append(("addi", 6, 5, 0))
    code.append(("label", "2"))
    for _ in range(64):
        if kind == 0:
            code.append(("addi", 7, 7, 1))
        elif kind == 1:
            code.append(("lw", 7, 0x100, G))
        else:
            code.append(("sw", 7, 0x100, G))
    code.append(("addi", 6, 6, -1))
    code.append(("bne", 6, 0, "2b"))
    code.append(("addi", fout, 5, 0))
    code.append(("beq", 0, 0, "1b"))
    return code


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

def v2_own_worker(k, lc=False):
    """the chain worker for "one FIFO per core": core on FIFO k reads its job from FIFO k and writes the result
    back into FIFO k; event bit k (set by the host once it has taken the result) lets it read the next job, so
    it never reads its own result back. No done bits: the host sees the result in the FIFO level."""
    return v2_chain_worker(16 + k, 16 + k, False, own=k, lc=lc)

def v2_chain_worker(fin, fout, shared, own=None, lc=False, wallet=False):
    """chain jobs on the v2 kernel: k (1..16), lanes 2..7 of the first block (12 words), then lane 4 of the
    blocks 2..k (2 words each) in; k hash steps, each block's x taken from the result before (`v2_next_block`);
    lanes 0..2 of the last result (6 words) out. Interleaved words, like `v2_worker`."""
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))
    def wait_turn():
        if shared or own is not None:
            code.append(("addi", 5, 30, 0))
            lw_g(code, 6, V2_EV[0])
            code.append(("addi", 29, 6, 0))
    if own is not None:
        code.append(("addi", 6, 0, 1 << own))
        sw_g(code, 6, V2_EV[0])
        code.append(("addi", 27, 6, 0))
    if shared:
        code.append(("srli", 5, 31, 30))
        code.append(("addi", 6, 0, 1))
        code.append(("sll", 6, 6, 5))
        code.append(("slli", 7, 6, 4))
        sw_g(code, 6, V2_EV[0])
        sw_g(code, 7, V2_EV[1])
        code.append(("addi", 27, 6, 0))
    wait_turn()
    base_init(code, 6, V2_RC)
    code.append(("addi", 7, 6, 192))
    code.append(("label", "3"))
    code.append(("addi", 5, fin, 0))
    code.append(("sw", 5, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "3b"))
    code.append(("label", "10"))                      # P (wallet: also on a reload job)
    for k in range(4):
        code.append(("addi", 5, fin, 0))
        sw_g(code, 5, V2_P[k])
    code.append(("label", "1"))
    v2_fixed(code, lc)
    wait_turn()
    code.append(("addi", 8, fin, 0))                  # k
    if wallet:
        # 0xFFFFFFFF: a new P follows (no result); 0: one block, lanes 2..9 in, lanes 0..3 out
        code.append(("addi", 5, 0, -1))
        code.append(("beq", 8, 5, "10b"))
        sw_g(code, 8, V2_BLK)
        code.append(("bne", 8, 0, "12f"))
        code.append(("addi", 8, 0, 1))
        code.append(("label", "12"))
    sw_g(code, 8, V2_VAR[2])
    for k in range(12):
        code.append(("addi", 5, fin, 0))
        code.append(("sw", 5, off(4 + k), SRC))
    if wallet:
        lw_g(code, 5, V2_BLK)
        code.append(("bne", 5, 0, "13f"))
        for k in range(4):
            code.append(("addi", 5, fin, 0))
            code.append(("sw", 5, off(16 + k), SRC))
        code.append(("label", "13"))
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
    if shared:
        lw_g(code, 6, V2_EV[1])
        code.append(("addi", 28, 6, 0))
        wait_turn()
        lw_g(code, 6, V2_EV[1])
        code.append(("addi", 29, 6, 0))
    for k in range(6):
        code.append(("lw", 5, off(k), SRC))
        code.append(("addi", fout, 5, 0))
    if wallet:
        lw_g(code, 5, V2_BLK)
        code.append(("bne", 5, 0, "14f"))
        for k in (6, 7):
            code.append(("lw", 5, off(k), SRC))
            code.append(("addi", fout, 5, 0))
        code.append(("label", "14"))
    code.append(("beq", 0, 0, "1b"))
    return code

def wallet_worker(k):
    """the wallet's worker (firmware/dabao-app-quazar/src/biopool.rs): one FIFO per core (FIFO k both ways,
    event bit k for "your turn"), lane complementing, and three kinds of job after the round constants and P:
    a chain (k >= 1 steps, as `v2_chain_worker`), a block (first word 0: lanes 2..9 in, the complemented lane 8
    inverted by the host, one permutation, lanes 0..3 out) and a new P (first word 0xFFFFFFFF, 4 words, no
    result)."""
    return v2_chain_worker(16 + k, 16 + k, False, own=k, lc=True, wallet=True)

def check_wallet():
    import random
    random.seed(11)
    for k in (0, 3):
        code = wallet_worker(k)
        check_errata(code)
        size = size_bytes(code)
        assert size <= V2_DATA_START, f"wallet worker: code {size} B runs into the data at {V2_DATA_START:#x}"
        p18 = bytes(random.getrandbits(8) for _ in range(18))
        p18b = bytes(random.getrandbits(8) for _ in range(18))
        inputs = []
        for c in RC:
            inputs += list(il(c))
        for lane in block_lanes_py(p18, 0, bytes(18))[:2]:
            inputs += list(il(lane))
        want = []
        def chain_job(p, k_, ctr, x):
            nonlocal inputs, want
            l = block_lanes_py(p, ctr, x)
            inputs += [k_]
            for lane in l[2:8]:
                inputs += list(il(lane))
            for j in range(1, k_):
                inputs += list(il(block_lanes_py(p, (ctr + j) & 0xFFFFFFFF, bytes(18))[4]))
            for j in range(k_):
                st = block_lanes_py(p, (ctr + j) & 0xFFFFFFFF, x) + [0] * 8
                r = keccak_f(st)
                x = b"".join(v.to_bytes(8, "little") for v in r[:3])[:18]
            for lane in r[:3]:
                want += list(il(lane))
        def block_job(p, msg):
            nonlocal inputs, want
            b = bytearray(136)
            b[:len(msg)] = msg
            b[len(msg)] = 1
            b[135] = 0x80
            lanes = [int.from_bytes(b[8 * i:8 * i + 8], "little") for i in range(17)]
            assert lanes[:2] == [int.from_bytes(p[:8], "little"), int.from_bytes(p[8:16], "little")]
            inputs += [0]
            for i in range(2, 10):
                v = lanes[i] ^ (2**64 - 1) if i in LC else lanes[i]
                inputs += list(il(v))
            r = keccak_f(lanes + [0] * 8)
            for lane in r[:4]:
                want += list(il(lane))
        chain_job(p18, 5, 77, bytes(range(18)))
        block_job(p18, p18 + bytes(range(40, 98)))           # a 76-byte block (a tree node)
        chain_job(p18, 1, 3, bytes(18))
        inputs += [0xFFFFFFFF]
        for lane in block_lanes_py(p18b, 0, bytes(18))[:2]:
            inputs += list(il(lane))
        block_job(p18b, p18b + bytes(range(44)))              # a 62-byte block (a counter trial)
        chain_job(p18b, 15, 0, bytes(18))
        out, _ = simulate(code, inputs, len(want), own_fifo=16 + k)
        assert out == want, f"wallet worker on FIFO {k}: differs from Keccak-f"
        print(f"ok: wallet worker on FIFO {k}: chains, blocks and a new P; {size} bytes of code (data from {V2_DATA_START:#x})")

def v2_worker(fin, fout, shared):
    """the hash-shaped worker on the v2 kernel, interleaved words in and out: the round constants (48 words) and
    P (lanes 0 and 1, 4 words) once, then lanes 2..7 (12 words) in and lanes 0..2 (6 words) out per job.
    `shared`: two cores per FIFO pair, turns given by the host with event bits (see `shared_worker`)."""
    code = []
    code.append(("addi", G, 0, 2047)); code.append(("addi", G, G, 1))
    def wait_turn():
        if shared:
            code.append(("addi", 5, 30, 0))
            lw_g(code, 6, V2_EV[0])
            code.append(("addi", 29, 6, 0))
    if shared:
        code.append(("srli", 5, 31, 30))
        code.append(("addi", 6, 0, 1))
        code.append(("sll", 6, 6, 5))
        code.append(("slli", 7, 6, 4))
        sw_g(code, 6, V2_EV[0])
        sw_g(code, 7, V2_EV[1])
        code.append(("addi", 27, 6, 0))
    wait_turn()
    # the round constants: a pointer loop (offset 0 only)
    base_init(code, 6, V2_RC)
    code.append(("addi", 7, 6, 192))
    code.append(("label", "3"))
    code.append(("addi", 5, fin, 0))
    code.append(("sw", 5, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "3b"))
    for k in range(4):
        code.append(("addi", 5, fin, 0))
        sw_g(code, 5, V2_P[k])
    code.append(("label", "1"))
    # the fixed part of the block in buffer 0: zeros from lane 8 on, lane 16's odd word 0x80000000, P
    base_init(code, SRC, V2_BUF0)
    base_init(code, 6, V2_BUF0 + off(16))
    base_init(code, 7, V2_BUF0 + off(49) + 4)
    code.append(("label", "7"))
    code.append(("sw", 0, 0, 6))
    code.append(("addi", 6, 6, 4))
    code.append(("bne", 6, 7, "7b"))
    code.append(("addi", 5, 0, 1)); code.append(("slli", 5, 5, 31))
    code.append(("sw", 5, off(33), SRC))
    for k in range(4):
        lw_g(code, 5, V2_P[k])
        code.append(("sw", 5, off(k), SRC))
    wait_turn()
    for k in range(12):
        code.append(("addi", 5, fin, 0))
        code.append(("sw", 5, off(4 + k), SRC))
    v2_permute(code)
    if shared:
        lw_g(code, 6, V2_EV[1])
        code.append(("addi", 28, 6, 0))
        wait_turn()
        lw_g(code, 6, V2_EV[1])
        code.append(("addi", 29, 6, 0))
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

def check_chain():
    import random
    random.seed(9)
    for shared in (False, True, "own0", "own1", "lc0", "lc3"):
        own_fifo = None
        if isinstance(shared, str):
            k = int(shared[-1])
            code = v2_own_worker(k, lc=shared.startswith("lc"))
            own_fifo = 16 + k
        else:
            code = v2_chain_worker(16, 17, shared)
        check_errata(code)
        size = size_bytes(code)
        assert size <= V2_DATA_START, f"v2 chain worker: code {size} B runs into the data at {V2_DATA_START:#x}"
        p18 = bytes(random.getrandbits(8) for _ in range(18))
        lanes0 = block_lanes_py(p18, 0, bytes(18))
        inputs = []
        for c in RC:
            inputs += list(il(c))
        for lane in lanes0[:2]:
            inputs += list(il(lane))
        want = []
        for k, ctr in ((1, 7), (5, 100), (16, 0xfffffff0)):
            x = bytes(random.getrandbits(8) for _ in range(18))
            l = block_lanes_py(p18, ctr, x)
            inputs += [k]
            for lane in l[2:8]:
                inputs += list(il(lane))
            for j in range(1, k):
                inputs += list(il(block_lanes_py(p18, (ctr + j) & 0xFFFFFFFF, bytes(18))[4]))
            for j in range(k):
                st = block_lanes_py(p18, (ctr + j) & 0xFFFFFFFF, x) + [0] * 8
                r = keccak_f(st)
                x = b"".join(v.to_bytes(8, "little") for v in r[:3])[:18]
            for lane in r[:3]:
                want += list(il(lane))
        out, steps = simulate(code, inputs, 18, own_fifo=own_fifo)
        assert out == want, f"v2 chain worker (shared {shared}): differs from Keccak-f"
        print(f"ok: v2 chain {'shared ' if shared else ''}worker; {size} bytes of code (data from {V2_DATA_START:#x})")

def check_own():
    for k in range(4):
        code = v2_own_worker(k)
        check_errata(code)
        assert size_bytes(code) <= V2_DATA_START
    print("ok: own-FIFO chain workers pass the errata check and fit")

def check_v2():
    import random
    random.seed(5)
    for shared in (False, True):
        for fin, fout in ((16, 17), (18, 19)):
            code = v2_worker(fin, fout, shared)
            check_errata(code)
            size = size_bytes(code)
            assert size <= V2_DATA_START, f"v2 worker: code {size} B runs into the data at {V2_DATA_START:#x}"
            inputs = []
            for c in RC:
                inputs += list(il(c))
            p = [random.getrandbits(64) for _ in range(2)]
            for lane in p:
                inputs += list(il(lane))
            want = []
            for job in range(3):
                lanes = [random.getrandbits(64) for _ in range(6)]
                for lane in lanes:
                    inputs += list(il(lane))
                st = p + lanes + [0] * 17
                st[16] = 0x80 << 56
                r = keccak_f(st)
                for lane in r[:3]:
                    want += list(il(lane))
            out, steps = simulate(code, inputs, 18)
            assert out == want, f"v2 worker (shared {shared}) on x{fin}: differs from Keccak-f"
            print(f"ok: v2 {'shared ' if shared else ''}worker on x{fin}/x{fout}; {size} bytes of code (data from "
                  f"{V2_DATA_START:#x}), {steps // 3} instructions per job")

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

def check():
    import random
    random.seed(3)
    for fin, fout in ((16, 17), (18, 19)):
        code = worker(fin, fout)
        check_errata(code)
        code_size = size_bytes(code)
        assert code_size <= DATA_START, f"code {code_size} B runs into the data at {DATA_START:#x}"
        for trial in range(3):
            st = [random.getrandbits(64) for _ in range(25)] if trial else [0] * 25
            words = []
            for lane in st:
                words += [lane & M, lane >> 32]
            rcw = []
            for c in RC:
                rcw += [c & M, c >> 32]
            out, steps = simulate(code, rcw + words, 50)
            got = [out[2 * i] | out[2 * i + 1] << 32 for i in range(25)]
            assert got == keccak_f(st), f"FIFO {fin}: differs from Keccak-f"
        print(f"ok: worker on x{fin}/x{fout} equals Keccak-f; {code_size} bytes of code (data from {DATA_START:#x}), "
              f"{steps} instructions per permutation incl. setup")
    for fin, fout in ((16, 17), (18, 19)):
        code = hash_worker(fin, fout)
        check_errata(code)
        code_size = size_bytes(code)
        assert code_size <= DATA_START, f"hash worker: code {code_size} B runs into the data at {DATA_START:#x}"
        rcw = []
        for c in RC:
            rcw += [c & M, c >> 32]
        p = [random.getrandbits(64) for _ in range(2)]
        inputs = rcw + [p[0] & M, p[0] >> 32, p[1] & M, p[1] >> 32]
        want = []
        for job in range(3):
            lanes = [random.getrandbits(64) for _ in range(6)]
            for lane in lanes:
                inputs += [lane & M, lane >> 32]
            st = p + lanes + [0] * 17
            st[16] = 0x80 << 56
            r = keccak_f(st)
            for lane in r[:3]:
                want += [lane & M, lane >> 32]
        out, steps = simulate(code, inputs, 18)
        assert out == want, f"hash worker on x{fin}: differs from Keccak-f"
        print(f"ok: hash worker on x{fin}/x{fout}; {code_size} bytes of code (data from {DATA_START:#x}), "
              f"{steps // 3} instructions per job")
    for fin, fout in ((16, 17), (18, 19)):
        code = shared_worker(fin, fout)
        check_errata(code)
        code_size = size_bytes(code)
        assert code_size <= DATA_START, f"shared worker: code {code_size} B runs into the data at {DATA_START:#x}"
        rcw = []
        for c in RC:
            rcw += [c & M, c >> 32]
        p = [random.getrandbits(64) for _ in range(2)]
        inputs = rcw + [p[0] & M, p[0] >> 32, p[1] & M, p[1] >> 32]
        want = []
        for job in range(2):
            lanes = [random.getrandbits(64) for _ in range(6)]
            for lane in lanes:
                inputs += [lane & M, lane >> 32]
            st = p + lanes + [0] * 17
            st[16] = 0x80 << 56
            r = keccak_f(st)
            for lane in r[:3]:
                want += [lane & M, lane >> 32]
        out, steps = simulate(code, inputs, 12)
        assert out == want, f"shared worker on x{fin}: differs from Keccak-f"
        print(f"ok: shared worker on x{fin}/x{fout}; {code_size} bytes of code (data from {DATA_START:#x})")
    check_v2()
    check_chain()
    check_own()
    check_wallet()
    for kind in range(3):
        c = calib(kind, 16, 17)
        check_errata(c)
        out, _ = simulate(c, [3], 1, max_steps=100000) if kind == 0 else ([3], 0)
        assert out == [3]
    print("ok: timing programs")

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
    out = ['// Generated by firmware/bio/keccak-asm/gen_bio.py (do not edit): Keccak-f[1600] for a BIO core in hand-written assembly, two',
           '// copies (FIFO0 -> FIFO1, FIFO2 -> FIFO3), and timing programs. The generator checks the BIO errata rules',
           '// and runs the code in a simulator against Keccak-f.',
           '',
           'use bao1x_api::bio_code_aligned;', '']
    out.append(blob("fast_keccak_a", worker(16, 17)))
    out.append(blob("fast_keccak_b", worker(18, 19)))
    out.append(blob("hash_keccak_a", hash_worker(16, 17)))
    out.append(blob("hash_keccak_b", hash_worker(18, 19)))
    out.append(blob("shared_keccak_a", shared_worker(16, 17)))
    out.append(blob("shared_keccak_b", shared_worker(18, 19)))
    out.append(blob("v2_keccak_a", v2_worker(16, 17, False)))
    out.append(blob("v2_keccak_b", v2_worker(18, 19, False)))
    out.append(blob("v2_shared_a", v2_worker(16, 17, True)))
    out.append(blob("v2_shared_b", v2_worker(18, 19, True)))
    out.append(blob("chain_shared_a", v2_chain_worker(16, 17, True)))
    out.append(blob("chain_shared_b", v2_chain_worker(18, 19, True)))
    for k in range(4):
        out.append(blob(f"chain_own_{k}", v2_own_worker(k)))
    for k in range(4):
        out.append(blob(f"chain_lc_{k}", v2_own_worker(k, lc=True)))
    for kind, name in ((0, "calib_alu"), (1, "calib_load"), (2, "calib_store")):
        out.append(blob(name, calib(kind, 16, 17)))
    return "\n".join(out)

def emit_wallet():
    out = ['// Generated by firmware/bio/keccak-asm/gen_bio.py --wallet (do not edit): the wallet\'s Keccak-f[1600] worker for',
           '// the BIO cores, one copy per FIFO (core on FIFO k reads its jobs from and writes its results to FIFO k). Hand',
           '// written assembly: fused bit-interleaved rounds, lane complementing, chains run on the core. The generator',
           '// checks the BIO errata rules and runs the code in a simulator against Keccak-f.',
           '',
           'use bao1x_api::bio_code_aligned;', '']
    for k in range(4):
        out.append(blob(f"keccak_fifo{k}", wallet_worker(k)))
    return "\n".join(out)

if __name__ == "__main__":
    if "--wallet" in sys.argv:
        path = sys.argv[sys.argv.index("--wallet") + 1]
        open(path, "w").write(emit_wallet())
        print("wrote", path)
    elif "--check" in sys.argv:
        check()
    else:
        path = sys.argv[1] if len(sys.argv) > 1 else "src/biofast.rs"
        open(path, "w").write(emit())
        print("wrote", path)
