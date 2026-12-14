//! The shape of a leanSPHINCS hash for the benchmark: one Keccak-256 block of `P (18) | ADRS (22) | x (18)`
//! with the padding bytes, whose first 18 output bytes are the next `x` (a chain walk). Only lanes 2..7 of
//! the 17 absorbed lanes change from one step to the next (`P` is fixed), and only 3 lanes are read back:
//! the engine and the interleaved CPU code can skip most of the conversion work for a hash this shape.

use crate::reference;

pub const N: usize = 18;

/// The 17 absorbed lanes of the block: `p | adrs(ctr) | x | 0x01 ... 0x80` (rate 136 bytes).
pub fn block_lanes(p: &[u8; N], ctr: u32, x: &[u8; N]) -> [u64; 17] {
    let mut b = [0u8; 136];
    b[..18].copy_from_slice(p);
    // a 22-byte address: layer 1, tree 8, type 1, key pair 4, word2 4, word3 4 (here only the counter varies)
    b[18 + 18..18 + 22].copy_from_slice(&ctr.to_be_bytes());
    b[40..58].copy_from_slice(x);
    b[58] = 0x01;
    b[135] = 0x80;
    let mut l = [0u64; 17];
    for (i, lane) in l.iter_mut().enumerate() {
        *lane = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    l
}

/// The first 18 bytes of lanes 0..3.
pub fn first18(lanes: &[u64; 3]) -> [u8; N] {
    let mut b = [0u8; 24];
    for i in 0..3 {
        b[8 * i..8 * i + 8].copy_from_slice(&lanes[i].to_le_bytes());
    }
    b[..N].try_into().unwrap()
}

/// One hash step with any plain-lane permutation.
pub fn step_with(f: fn(&mut [u64; 25]), p: &[u8; N], ctr: u32, x: &mut [u8; N]) {
    let l = block_lanes(p, ctr, x);
    let mut s = [0u64; 25];
    s[..17].copy_from_slice(&l);
    f(&mut s);
    *x = first18(&[s[0], s[1], s[2]]);
}

/// One hash step with the assembly core: only the 17 absorbed lanes are interleaved on the way in and only the
/// 3 lanes that are read on the way out.
#[cfg(target_arch = "riscv32")]
pub fn step_asm(p: &[u8; N], ctr: u32, x: &mut [u8; N]) {
    use crate::interleaved::{deinterleave, interleave};
    let l = block_lanes(p, ctr, x);
    let mut w = [0u32; 50];
    for i in 0..17 {
        (w[i], w[25 + i]) = interleave(l[i]);
    }
    crate::asm::core(&mut w);
    *x = first18(&[deinterleave(w[0], w[25]), deinterleave(w[1], w[26]), deinterleave(w[2], w[27])]);
}

#[cfg(not(target_arch = "riscv32"))]
pub fn step_asm(p: &[u8; N], ctr: u32, x: &mut [u8; N]) {
    step_with(reference, p, ctr, x);
}

/// The interleaved state of a hash block with everything that doesn't change already in place: `P` (lanes 0 and 1),
/// the closing 0x80 (lane 16) and zeros. A step copies it and fills in lanes 2..7 only.
pub struct Template {
    w: [u32; 50],
}

impl Template {
    pub fn new(p: &[u8; N]) -> Self {
        use crate::interleaved::interleave;
        let l = block_lanes(p, 0, &[0; N]);
        let mut w = [0u32; 50];
        for i in [0usize, 1, 16] {
            (w[i], w[25 + i]) = interleave(l[i]);
        }
        Template { w }
    }

    /// The template for the lane-complemented assembly kernel (`asm::core_slice_lc`): the same, with the lanes in
    /// `asm::LC` inverted (they are all zero in a hash block, so they start as all ones). None of them is a lane
    /// `block`, `chain_next` or `next_x` touches.
    pub fn new_lc(p: &[u8; N]) -> Self {
        let mut t = Self::new(p);
        for lane in crate::asm::LC {
            t.w[lane] = !0;
            t.w[25 + lane] = !0;
        }
        t
    }

    /// The state for `(ctr, x)`: a copy of the template with lanes 2..7 written.
    pub fn block(&self, p: &[u8; N], ctr: u32, x: &[u8; N]) -> [u32; 50] {
        use crate::interleaved::interleave;
        let mut b = [0u8; 48]; // bytes 16..64 of the block
        b[..2].copy_from_slice(&p[16..18]);
        b[20..24].copy_from_slice(&ctr.to_be_bytes());
        b[24..42].copy_from_slice(x);
        b[42] = 0x01;
        let mut w = self.w;
        for k in 0..6 {
            let lane = u64::from_le_bytes(b[8 * k..8 * k + 8].try_into().unwrap());
            (w[2 + k], w[25 + 2 + k]) = interleave(lane);
        }
        w
    }

    /// Lane 4 of a block (bytes 32..40: the end of ADRS; here the counter in bytes 36..40, big-endian).
    pub fn lane4(ctr: u32) -> u64 {
        (ctr.swap_bytes() as u64) << 32
    }

    /// Lanes 2 and 3 of a block as interleaved words (E2, O2, E3, O3): they stay the same along a chain.
    pub fn lanes23(w: &[u32; 50]) -> [u32; 4] {
        [w[2], w[27], w[3], w[28]]
    }

    /// The next block of a chain, in place, from the permuted state: its first 18 bytes (the next x) move to
    /// lanes 5..7 (lane 7: the last two bytes, then the 0x01), lanes 2 and 3 come back from `l23`, lane 4 is
    /// `lane4`, the rest is the template. No conversion of x: the words move as they are.
    pub fn chain_next(&self, w: &mut [u32; 50], l23: &[u32; 4], lane4: u64) {
        use crate::interleaved::interleave;
        let o = [w[0], w[25], w[1], w[26], (w[2] & 0xFF) | 0x100, w[27] & 0xFF];
        *w = self.w;
        (w[2], w[27], w[3], w[28]) = (l23[0], l23[1], l23[2], l23[3]);
        (w[4], w[29]) = interleave(lane4);
        (w[5], w[30], w[6], w[31], w[7], w[32]) = (o[0], o[1], o[2], o[3], o[4], o[5]);
    }

    /// The next `x`: the first 18 bytes of the permuted state.
    pub fn next_x(w: &[u32; 50]) -> [u8; N] {
        use crate::interleaved::deinterleave;
        first18(&[deinterleave(w[0], w[25]), deinterleave(w[1], w[26]), deinterleave(w[2], w[27])])
    }
}

/// `steps` reference steps from `x` (counter `ctr0`, `ctr0 + 1`, ...), for the checks.
pub fn chain_reference(p: &[u8; N], ctr0: u32, x: &[u8; N], steps: u64) -> [u8; N] {
    let mut x = *x;
    for i in 0..steps {
        step_with(reference, p, ctr0.wrapping_add(i as u32), &mut x);
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_template_block_equals_the_plain_block() {
        use crate::interleaved::interleave;
        let p = [9u8; N];
        let t = Template::new(&p);
        let x = [3u8; N];
        let w = t.block(&p, 77, &x);
        let l = block_lanes(&p, 77, &x);
        for i in 0..25 {
            let want = if i < 17 { interleave(l[i]) } else { (0, 0) };
            assert_eq!((w[i], w[25 + i]), want, "lane {i}");
        }
    }

    #[test]
    fn a_chain_built_in_place_equals_the_reference_chain() {
        use crate::interleaved::{deinterleave, interleave};
        let p = [0x5au8; N];
        let t = Template::new(&p);
        let x0 = [7u8; N];
        let mut w = t.block(&p, 0xfffffffe, &x0);
        let l23 = Template::lanes23(&w);
        for step in 0..5u32 {
            // the permutation, on plain lanes
            let mut st = [0u64; 25];
            for i in 0..25 {
                st[i] = deinterleave(w[i], w[25 + i]);
            }
            reference(&mut st);
            for i in 0..25 {
                (w[i], w[25 + i]) = interleave(st[i]);
            }
            let want = chain_reference(&p, 0xfffffffe, &x0, step as u64 + 1);
            assert_eq!(Template::next_x(&w), want, "step {step}");
            t.chain_next(&mut w, &l23, Template::lane4(0xfffffffe_u32.wrapping_add(step + 1)));
            assert_eq!(w, t.block(&p, 0xfffffffe_u32.wrapping_add(step + 1), &want), "block after step {step}");
        }
    }

    #[test]
    fn the_asm_shaped_step_equals_the_reference_step() {
        let p = [7u8; N];
        let mut a = [1u8; N];
        let mut b = a;
        for ctr in 0..300u32 {
            step_with(reference, &p, ctr, &mut a);
            step_asm(&p, ctr, &mut b);
            assert_eq!(a, b, "step {ctr}");
        }
    }
}
