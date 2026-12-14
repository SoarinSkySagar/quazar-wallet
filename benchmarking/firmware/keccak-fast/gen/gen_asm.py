#!/usr/bin/env python3
"""Generates src/asm.rs: Keccak-f[1600] in RV32 assembly for the Baochip's VexRiscv (single-issue, no
rotate, no and-not). The state is bit-interleaved (25 even-bit words, then 25 odd-bit words, in memory),
two rounds per loop iteration between the state and a 200-byte scratch buffer; the iteration count is an argument
(a3) and the round constants are read from the pointer in a2, so a permutation can be run in slices.

Register plan (27 registers, x5..x31): a0 = state, a1 = scratch, a2 = round-constant pointer;
s0 s1 s2..s9 hold D (theta's ten words); t0 t1 t2 a3 a4 a5 a6 a7 s10 s11 hold a row of the rho-pi image
(5 even words, 5 odd words); t3..t6 are temporaries.

It also simulates the instruction list in Python and checks it against a plain Keccak-f[1600], so a
generator bug is found here and not on the board:   python3 gen_asm.py --check
"""
import sys

RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
PI = [(i // 5) + 5 * ((2 * (i % 5) + 3 * (i // 5)) % 5) for i in range(25)]
INV = {PI[s]: s for s in range(25)}
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

ABI = {5: "t0", 6: "t1", 7: "t2", 8: "s0", 9: "s1", 10: "a0", 11: "a1", 12: "a2", 13: "a3", 14: "a4", 15: "a5",
       16: "a6", 17: "a7", 18: "s2", 19: "s3", 20: "s4", 21: "s5", 22: "s6", 23: "s7", 24: "s8", 25: "s9",
       26: "s10", 27: "s11", 28: "t3", 29: "t4", 30: "t5", 31: "t6", 2: "sp", 0: "zero"}
ST, SC, RP = 10, 11, 12
D_E = [8, 9, 18, 19, 20]       # s0 s1 s2 s3 s4
D_O = [21, 22, 23, 24, 25]     # s5 s6 s7 s8 s9
B_E = [5, 6, 7, 13, 14]        # t0 t1 t2 a3 a4
B_O = [15, 16, 17, 26, 27]     # a5 a6 a7 s10 s11
T0, T1, T2, T3 = 28, 29, 30, 31
CNT_SLOT = 48                  # stack slot of the loop counter

# lane complementing (the same mask as the BIO kernel, firmware/dabao-bench/gen/gen_bio.py): these lanes are kept
# inverted, so chi needs 8 NOTs per half-round instead of 25. The caller's state must have them inverted.
LC = (8, 13, 14, 17, 19, 20, 22)

def lc_plan(L):
    """for every chi output: (op, n0, n1, n2) with stored out = [~]s0 ^ op([~]s1, [~]s2)"""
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

def E(i): return 4 * i
def O(i): return 100 + 4 * i

def rot(code, r, k, t):
    """rotate register r left by k (1..31) in place, using temporary t"""
    if k % 32 == 0:
        return
    code.append(("srli", t, r, 32 - k))
    code.append(("slli", r, r, k))
    code.append(("or", r, r, t))

def round_code(code, src, dst, rc_off, plan=None):
    """one round from the state at register `src` to the state at register `dst`"""
    # theta: column parities. The five words of a column are loaded back to back into the D registers (still
    # free here) and then xored, so no instruction waits for the load before it.
    for x in range(5):
        for base, regs, tmp in ((E, B_E, D_E), (O, B_O, D_O)):
            for k in range(5):
                code.append(("lw", tmp[k], base(x + 5 * k), src))
            c = regs[x]
            code.append(("xor", c, tmp[0], tmp[1]))
            code.append(("xor", c, c, tmp[2]))
            code.append(("xor", c, c, tmp[3]))
            code.append(("xor", c, c, tmp[4]))
    # D[x] = C[x-1] ^ rot1(C[x+1]): even' = rotl(odd, 1), odd' = even
    for x in range(5):
        code.append(("srli", T0, B_O[(x + 1) % 5], 31))
        code.append(("slli", T1, B_O[(x + 1) % 5], 1))
        code.append(("or", T0, T0, T1))
        code.append(("xor", D_E[x], B_E[(x + 4) % 5], T0))
        code.append(("xor", D_O[x], B_O[(x + 4) % 5], B_E[(x + 1) % 5]))
    # rho, pi, chi row by row; the lanes of output row y come from five source lanes
    for y in range(5):
        for x in range(5):
            d = 5 * y + x
            s = INV[d]
            r, cs = RHO[s], s % 5
            if r % 2 == 0:
                code.append(("lw", B_E[x], E(s), src))
                code.append(("lw", B_O[x], O(s), src))
                code.append(("xor", B_E[x], B_E[x], D_E[cs]))
                code.append(("xor", B_O[x], B_O[x], D_O[cs]))
                rot(code, B_E[x], r // 2, T0)
                rot(code, B_O[x], r // 2, T0)
            else:
                code.append(("lw", B_E[x], O(s), src))     # even' = rotl(odd, (r+1)/2)
                code.append(("lw", B_O[x], E(s), src))     # odd' = rotl(even, (r-1)/2)
                code.append(("xor", B_E[x], B_E[x], D_O[cs]))
                code.append(("xor", B_O[x], B_O[x], D_E[cs]))
                rot(code, B_E[x], (r + 1) // 2, T0)
                rot(code, B_O[x], (r - 1) // 2, T0)
        for x in range(5):
            for regs, base in ((B_E, E), (B_O, O)):
                if plan is None:
                    code.append(("xori", T0, regs[(x + 1) % 5], -1))
                    code.append(("and", T0, T0, regs[(x + 2) % 5]))
                    code.append(("xor", T0, T0, regs[x]))
                else:
                    op, n0, n1, n2 = plan[5 * y + x]
                    b1, b2 = regs[(x + 1) % 5], regs[(x + 2) % 5]
                    if n2:
                        b1, b2 = b2, b1
                    if n1 or n2:
                        code.append(("xori", T0, b1, -1))
                        code.append((op, T0, T0, b2))
                    else:
                        code.append((op, T0, b1, b2))
                    code.append(("xor", T0, T0, regs[x]))
                    if n0:
                        code.append(("xori", T0, T0, -1))
                if y == 0 and x == 0:
                    code.append(("lw", T1, rc_off + (0 if base is E else 4), RP))
                    code.append(("xor", T0, T0, T1))
                code.append(("sw", T0, base(5 * y + x), dst))

def program(lc=False):
    plan = lc_plan(LC) if lc else None
    loop = "loop_lc" if lc else "loop"
    code = []
    code.append(("addi", 2, 2, -64))
    for i, r in enumerate([8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27]):
        code.append(("sw", r, 4 * i, 2))
    code.append(("addi", T0, 13, 0))        # a3: the number of iterations (two rounds each); the rc pointer a2 says where to start
    code.append(("sw", T0, CNT_SLOT, 2))
    code.append(("label", loop))
    round_code(code, ST, SC, 0, plan)
    round_code(code, SC, ST, 8, plan)
    code.append(("addi", RP, RP, 16))
    code.append(("lw", T0, CNT_SLOT, 2))
    code.append(("addi", T0, T0, -1))
    code.append(("sw", T0, CNT_SLOT, 2))
    code.append(("bne", T0, 0, loop))
    for i, r in enumerate([8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27]):
        code.append(("lw", r, 4 * i, 2))
    code.append(("addi", 2, 2, 64))
    code.append(("jalr", 0, 1, 0))
    return code

def text(code):
    n = lambda r: ABI[r]
    out = []
    for ins in code:
        op = ins[0]
        if op == "label":
            out.append(f"{ins[1]}:")
        elif op == "lw":
            out.append(f"    lw {n(ins[1])}, {ins[2]}({n(ins[3])})")
        elif op == "sw":
            out.append(f"    sw {n(ins[1])}, {ins[2]}({n(ins[3])})")
        elif op in ("xor", "and", "or"):
            out.append(f"    {op} {n(ins[1])}, {n(ins[2])}, {n(ins[3])}")
        elif op in ("slli", "srli", "xori", "addi"):
            out.append(f"    {op} {n(ins[1])}, {n(ins[2])}, {ins[3]}")
        elif op == "bne":
            out.append(f"    bne {n(ins[1])}, {n(ins[2])}, {ins[3]}")
        elif op == "jalr":
            out.append(f"    jalr {n(ins[1])}, {ins[3]}({n(ins[2])})" if False else "    ret")
    return "\n".join(out)

# ---------------------------------------------------------------- the simulator
M32 = 0xFFFFFFFF

def simulate(code, mem, regs):
    labels = {ins[1]: i for i, ins in enumerate(code) if ins[0] == "label"}
    pc, steps = 0, 0
    def rd(r): return 0 if r == 0 else regs[r]
    def wr(r, v):
        if r: regs[r] = v & M32
    while pc < len(code):
        ins = code[pc]
        pc += 1
        op = ins[0]
        steps += 1
        if op == "label": steps -= 1
        elif op == "lw": wr(ins[1], mem.get(rd(ins[3]) + ins[2], None) if (rd(ins[3]) + ins[2]) in mem else (_ for _ in ()).throw(KeyError(f"load from unset {rd(ins[3]) + ins[2]:#x} at {pc}")))
        elif op == "sw": mem[rd(ins[3]) + ins[2]] = rd(ins[1])
        elif op == "xor": wr(ins[1], rd(ins[2]) ^ rd(ins[3]))
        elif op == "and": wr(ins[1], rd(ins[2]) & rd(ins[3]))
        elif op == "or": wr(ins[1], rd(ins[2]) | rd(ins[3]))
        elif op == "slli": wr(ins[1], rd(ins[2]) << ins[3])
        elif op == "srli": wr(ins[1], rd(ins[2]) >> ins[3])
        elif op == "xori": wr(ins[1], rd(ins[2]) ^ (ins[3] & M32))
        elif op == "addi": wr(ins[1], rd(ins[2]) + ins[3])
        elif op == "bne":
            if rd(ins[1]) != rd(ins[2]): pc = labels[ins[3]]
        elif op == "jalr": break
        else: raise ValueError(op)
    return steps

def interleave(x):
    e = o = 0
    for i in range(32):
        e |= ((x >> (2 * i)) & 1) << i
        o |= ((x >> (2 * i + 1)) & 1) << i
    return e, o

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
    random.seed(7)
    code = program()
    for trial in range(6):
        st = [random.getrandbits(64) for _ in range(25)]
        if trial == 0: st = [0] * 25
        mem = {}
        base, scratch, rcp = 0x1000, 0x2000, 0x3000
        for i, lane in enumerate(st):
            e, o = interleave(lane)
            mem[base + E(i)], mem[base + O(i)] = e, o
        for i in range(50): mem[scratch + 4 * i] = 0
        for r, c in enumerate(RC):
            e, o = interleave(c)
            mem[rcp + 8 * r], mem[rcp + 8 * r + 4] = e, o
        regs = [0] * 32
        regs[ST], regs[SC], regs[RP], regs[2], regs[1], regs[13] = base, scratch, rcp, 0x9000, 0, 12
        steps = simulate(code, mem, regs)
        want = keccak_f(st)
        got = []
        for i in range(25):
            e, o = mem[base + E(i)], mem[base + O(i)]
            lane = 0
            for k in range(32):
                lane |= ((e >> k) & 1) << (2 * k) | ((o >> k) & 1) << (2 * k + 1)
            got.append(lane)
        assert got == want, f"trial {trial}: asm differs from Keccak-f"
    # the same permutation in slices of 3, 5 and 4 iterations (state kept in memory between them)
    st = [random.getrandbits(64) for _ in range(25)]
    mem = {}
    base, scratch, rcp = 0x1000, 0x2000, 0x3000
    for i, lane in enumerate(st):
        mem[base + E(i)], mem[base + O(i)] = interleave(lane)
    for i in range(50): mem[scratch + 4 * i] = 0
    for r, c in enumerate(RC):
        mem[rcp + 8 * r], mem[rcp + 8 * r + 4] = interleave(c)
    done = 0
    for n in (3, 5, 4):
        regs = [0] * 32
        regs[ST], regs[SC], regs[RP], regs[2], regs[1], regs[13] = base, scratch, rcp + 16 * done, 0x9000, 0, n
        simulate(code, mem, regs)
        done += n
    got = []
    for i in range(25):
        e, o = mem[base + E(i)], mem[base + O(i)]
        lane = 0
        for k in range(32):
            lane |= ((e >> k) & 1) << (2 * k) | ((o >> k) & 1) << (2 * k + 1)
        got.append(lane)
    assert got == keccak_f(st), "sliced run differs"
    # the complemented variant: the same permutation with the LC lanes inverted on the way in and out
    code_lc = program(lc=True)
    for trial in range(4):
        st = [random.getrandbits(64) for _ in range(25)]
        mem = {}
        for i, lane in enumerate(st):
            v = lane ^ (2**64 - 1) if i in LC else lane
            mem[base + E(i)], mem[base + O(i)] = interleave(v)
        for i in range(50): mem[scratch + 4 * i] = 0
        for r, c in enumerate(RC):
            mem[rcp + 8 * r], mem[rcp + 8 * r + 4] = interleave(c)
        regs = [0] * 32
        regs[ST], regs[SC], regs[RP], regs[2], regs[1], regs[13] = base, scratch, rcp, 0x9000, 0, 12
        steps_lc = simulate(code_lc, mem, regs)
        want = keccak_f(st)
        for i in range(25):
            e, o = mem[base + E(i)], mem[base + O(i)]
            lane = 0
            for k in range(32):
                lane |= ((e >> k) & 1) << (2 * k) | ((o >> k) & 1) << (2 * k + 1)
            if i in LC:
                lane ^= 2**64 - 1
            assert lane == want[i], f"lane-complemented variant differs (lane {i})"
    print(f"ok: the lane-complemented variant too; {steps_lc} instructions per permutation")
    n_ins = sum(1 for i in code if i[0] != "label")
    print(f"ok: the generated code equals Keccak-f[1600]; {n_ins} instructions in the file, {steps} executed per permutation")

def emit():
    body = text(program())
    return f'''//! Keccak-f[1600] in RV32 assembly for the Baochip's VexRiscv (generated by `gen/gen_asm.py`, which
//! also checks the instruction list against a plain Keccak-f in Python). The state is bit-interleaved
//! (see `interleaved.rs`): 25 even-bit words, then 25 odd-bit words, in memory. Two rounds per loop
//! iteration between the state and a scratch buffer; only the state in memory is ever the input, so the
//! result is again in the state.

#[cfg(target_arch = "riscv32")]
use crate::interleaved::{{deinterleave, interleave}};

#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    ".section .text.keccak_rv32,\\"ax\\",@progbits",
    ".globl quazar_keccak_rv32",
    ".type quazar_keccak_rv32,@function",
    ".balign 4",
    "quazar_keccak_rv32:",
{chr(10).join('    "' + l.strip() + '",' if l.endswith(":") else '    "' + l.strip() + '",' for l in body.splitlines())}
    ".size quazar_keccak_rv32, . - quazar_keccak_rv32",
);

#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    ".section .text.keccak_rv32_lc,\\"ax\\",@progbits",
    ".globl quazar_keccak_rv32_lc",
    ".type quazar_keccak_rv32_lc,@function",
    ".balign 4",
    "quazar_keccak_rv32_lc:",
{chr(10).join('    "' + l.strip() + '",' for l in text(program(lc=True)).splitlines())}
    ".size quazar_keccak_rv32_lc, . - quazar_keccak_rv32_lc",
);

#[cfg(target_arch = "riscv32")]
extern "C" {{
    /// `state`: 50 words (25 even, 25 odd) permuted in place; `scratch`: 50 words; `rc`: where the interleaved
    /// round constants (even, odd per round) start for the first round to run; `iterations`: two rounds each.
    fn quazar_keccak_rv32(state: *mut u32, scratch: *mut u32, rc: *const u32, iterations: u32);
    /// The same with lane complementing: lanes `LC` of the state are kept inverted (in and out).
    fn quazar_keccak_rv32_lc(state: *mut u32, scratch: *mut u32, rc: *const u32, iterations: u32);
}}

/// The lanes `core_slice_lc` keeps inverted: a state goes in with them inverted and comes out the same way.
pub const LC: [usize; 7] = [8, 13, 14, 17, 19, 20, 22];

/// The interleaved round constants, even word then odd word, for the 24 rounds.
pub static RC_PAIRS: [u32; 48] = {{
    let mut t = [0u32; 48];
    let mut i = 0;
    while i < 24 {{
        let (e, o) = crate::interleaved::il_const(crate::RC[i]);
        t[2 * i] = e;
        t[2 * i + 1] = o;
        i += 1;
    }}
    t
}};

/// The 24 rounds on a state already interleaved (words 0..25 even, 25..50 odd).
#[cfg(target_arch = "riscv32")]
pub fn core(state: &mut [u32; 50]) {{
    let mut scratch = [0u32; 50];
    // SAFETY: the sizes the assembly reads and writes are exactly these arrays.
    unsafe {{ quazar_keccak_rv32(state.as_mut_ptr(), scratch.as_mut_ptr(), RC_PAIRS.as_ptr(), 12) }}
}}

/// A slice of the 24 rounds: `iterations` pairs of rounds starting at pair `from` (0..12). Run a permutation as
/// several slices to do other work in between (the engine and the BIO cores are polled between them).
#[cfg(target_arch = "riscv32")]
pub fn core_slice(state: &mut [u32; 50], scratch: &mut [u32; 50], from: usize, iterations: usize) {{
    assert!(from + iterations <= 12);
    // SAFETY: as above; the constants for pairs from..from+iterations lie inside RC_PAIRS.
    unsafe {{ quazar_keccak_rv32(state.as_mut_ptr(), scratch.as_mut_ptr(), RC_PAIRS.as_ptr().add(4 * from), iterations as u32) }}
}}

/// `core_slice` with lane complementing (chi needs 8 NOTs per half-round instead of 25): the lanes in `LC` must be
/// inverted in `state`, and they are inverted in the result.
#[cfg(target_arch = "riscv32")]
pub fn core_slice_lc(state: &mut [u32; 50], scratch: &mut [u32; 50], from: usize, iterations: usize) {{
    assert!(from + iterations <= 12);
    // SAFETY: as for `core_slice`.
    unsafe {{ quazar_keccak_rv32_lc(state.as_mut_ptr(), scratch.as_mut_ptr(), RC_PAIRS.as_ptr().add(4 * from), iterations as u32) }}
}}

/// Keccak-f[1600] on plain lanes: interleave, 24 rounds, back.
#[cfg(target_arch = "riscv32")]
pub fn f1600(state: &mut [u64; 25]) {{
    let mut w = [0u32; 50];
    for i in 0..25 {{
        (w[i], w[25 + i]) = interleave(state[i]);
    }}
    core(&mut w);
    for i in 0..25 {{
        state[i] = deinterleave(w[i], w[25 + i]);
    }}
}}

/// The rounds alone on a state that stays interleaved: the lanes' 200 bytes are read as the 50 words (the
/// benchmark's best case; not a Keccak state in the plain form).
#[cfg(target_arch = "riscv32")]
pub fn core_in_place(state: &mut [u64; 25]) {{
    let mut scratch = [0u32; 50];
    // SAFETY: 200 bytes, 8-byte aligned; the assembly reads and writes the first 50 words only.
    unsafe {{ quazar_keccak_rv32(state.as_mut_ptr() as *mut u32, scratch.as_mut_ptr(), RC_PAIRS.as_ptr(), 12) }}
}}

#[cfg(not(target_arch = "riscv32"))]
pub fn f1600(state: &mut [u64; 25]) {{
    // no RISC-V here (the host): the same permutation by the plain route, so the variant list is the same
    crate::reference(state);
}}

#[cfg(not(target_arch = "riscv32"))]
pub fn core_in_place(state: &mut [u64; 25]) {{
    crate::interleaved::core_in_place(state);
}}
'''

if __name__ == "__main__":
    if "--check" in sys.argv:
        check()
    else:
        open(sys.argv[1] if len(sys.argv) > 1 else "src/asm.rs", "w").write(emit())
        print("wrote", sys.argv[1] if len(sys.argv) > 1 else "src/asm.rs")
