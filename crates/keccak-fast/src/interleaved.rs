//! Keccak-f[1600] on bit-interleaved lanes (generated).
//!
//! Each 64-bit lane is held as two 32-bit words: `e` has its even bits, `o` its odd bits. A 64-bit
//! rotation by `r` is then a rotation of each word by about `r / 2` (swapping the words when `r` is
//! odd): two 32-bit rotations of three instructions each, instead of six instructions on the plain
//! lanes, and every other lane operation is the same on the two words. The conversion to and from
//! this form costs about 1,500 instructions each way; a sponge that keeps its state interleaved
//! pays it only for the lanes it absorbs and squeezes.

use crate::RC;

/// The even and odd bits of `x`: bits 0, 2, .. 62 in the first word, bits 1, 3, .. 63 in the second.
pub fn interleave(x: u64) -> (u32, u32) {
    #[inline(always)]
    fn unzip(mut x: u32) -> u32 {
        // the even bits of x end up in its low half, the odd bits in its high half
        let mut t = (x ^ (x >> 1)) & 0x2222_2222;
        x ^= t ^ (t << 1);
        t = (x ^ (x >> 2)) & 0x0C0C_0C0C;
        x ^= t ^ (t << 2);
        t = (x ^ (x >> 4)) & 0x00F0_00F0;
        x ^= t ^ (t << 4);
        t = (x ^ (x >> 8)) & 0x0000_FF00;
        x ^ t ^ (t << 8)
    }
    let (lo, hi) = (unzip(x as u32), unzip((x >> 32) as u32));
    ((lo & 0xFFFF) | (hi << 16), (lo >> 16) | (hi & 0xFFFF_0000))
}

/// The inverse of [`interleave`].
pub fn deinterleave(e: u32, o: u32) -> u64 {
    #[inline(always)]
    fn zip(mut x: u32) -> u32 {
        let mut t = (x ^ (x >> 8)) & 0x0000_FF00;
        x ^= t ^ (t << 8);
        t = (x ^ (x >> 4)) & 0x00F0_00F0;
        x ^= t ^ (t << 4);
        t = (x ^ (x >> 2)) & 0x0C0C_0C0C;
        x ^= t ^ (t << 2);
        t = (x ^ (x >> 1)) & 0x2222_2222;
        x ^ t ^ (t << 1)
    }
    let lo = zip((e & 0xFFFF) | (o << 16));
    let hi = zip((e >> 16) | (o & 0xFFFF_0000));
    lo as u64 | (hi as u64) << 32
}

pub const fn il_const(x: u64) -> (u32, u32) {
    let (mut e, mut o) = (0u32, 0u32);
    let mut i = 0;
    while i < 32 {
        e |= (((x >> (2 * i)) & 1) as u32) << i;
        o |= (((x >> (2 * i + 1)) & 1) as u32) << i;
        i += 1;
    }
    (e, o)
}

/// The round constants, interleaved.
const RC_E: [u32; 24] = {
    let mut t = [0u32; 24];
    let mut i = 0;
    while i < 24 {
        t[i] = il_const(RC[i]).0;
        i += 1;
    }
    t
};
const RC_O: [u32; 24] = {
    let mut t = [0u32; 24];
    let mut i = 0;
    while i < 24 {
        t[i] = il_const(RC[i]).1;
        i += 1;
    }
    t
};

macro_rules! round {
    ($e:ident, $o:ident, $r:expr) => {{
        let mut be = [0u32; 25];
        let mut bo = [0u32; 25];

        let ce0 = $e[0] ^ $e[5] ^ $e[10] ^ $e[15] ^ $e[20];
        let co0 = $o[0] ^ $o[5] ^ $o[10] ^ $o[15] ^ $o[20];
        let ce1 = $e[1] ^ $e[6] ^ $e[11] ^ $e[16] ^ $e[21];
        let co1 = $o[1] ^ $o[6] ^ $o[11] ^ $o[16] ^ $o[21];
        let ce2 = $e[2] ^ $e[7] ^ $e[12] ^ $e[17] ^ $e[22];
        let co2 = $o[2] ^ $o[7] ^ $o[12] ^ $o[17] ^ $o[22];
        let ce3 = $e[3] ^ $e[8] ^ $e[13] ^ $e[18] ^ $e[23];
        let co3 = $o[3] ^ $o[8] ^ $o[13] ^ $o[18] ^ $o[23];
        let ce4 = $e[4] ^ $e[9] ^ $e[14] ^ $e[19] ^ $e[24];
        let co4 = $o[4] ^ $o[9] ^ $o[14] ^ $o[19] ^ $o[24];
        let de0 = ce4 ^ co1.rotate_left(1);
        let do0 = co4 ^ ce1;
        let de1 = ce0 ^ co2.rotate_left(1);
        let do1 = co0 ^ ce2;
        let de2 = ce1 ^ co3.rotate_left(1);
        let do2 = co1 ^ ce3;
        let de3 = ce2 ^ co4.rotate_left(1);
        let do3 = co2 ^ ce4;
        let de4 = ce3 ^ co0.rotate_left(1);
        let do4 = co3 ^ ce0;
        be[0] = ($e[0] ^ de0);
        bo[0] = ($o[0] ^ do0);
        be[10] = ($o[1] ^ do1).rotate_left(1);
        bo[10] = ($e[1] ^ de1);
        be[20] = ($e[2] ^ de2).rotate_left(31);
        bo[20] = ($o[2] ^ do2).rotate_left(31);
        be[5] = ($e[3] ^ de3).rotate_left(14);
        bo[5] = ($o[3] ^ do3).rotate_left(14);
        be[15] = ($o[4] ^ do4).rotate_left(14);
        bo[15] = ($e[4] ^ de4).rotate_left(13);
        be[16] = ($e[5] ^ de0).rotate_left(18);
        bo[16] = ($o[5] ^ do0).rotate_left(18);
        be[1] = ($e[6] ^ de1).rotate_left(22);
        bo[1] = ($o[6] ^ do1).rotate_left(22);
        be[11] = ($e[7] ^ de2).rotate_left(3);
        bo[11] = ($o[7] ^ do2).rotate_left(3);
        be[21] = ($o[8] ^ do3).rotate_left(28);
        bo[21] = ($e[8] ^ de3).rotate_left(27);
        be[6] = ($e[9] ^ de4).rotate_left(10);
        bo[6] = ($o[9] ^ do4).rotate_left(10);
        be[7] = ($o[10] ^ do0).rotate_left(2);
        bo[7] = ($e[10] ^ de0).rotate_left(1);
        be[17] = ($e[11] ^ de1).rotate_left(5);
        bo[17] = ($o[11] ^ do1).rotate_left(5);
        be[2] = ($o[12] ^ do2).rotate_left(22);
        bo[2] = ($e[12] ^ de2).rotate_left(21);
        be[12] = ($o[13] ^ do3).rotate_left(13);
        bo[12] = ($e[13] ^ de3).rotate_left(12);
        be[22] = ($o[14] ^ do4).rotate_left(20);
        bo[22] = ($e[14] ^ de4).rotate_left(19);
        be[23] = ($o[15] ^ do0).rotate_left(21);
        bo[23] = ($e[15] ^ de0).rotate_left(20);
        be[8] = ($o[16] ^ do1).rotate_left(23);
        bo[8] = ($e[16] ^ de1).rotate_left(22);
        be[18] = ($o[17] ^ do2).rotate_left(8);
        bo[18] = ($e[17] ^ de2).rotate_left(7);
        be[3] = ($o[18] ^ do3).rotate_left(11);
        bo[3] = ($e[18] ^ de3).rotate_left(10);
        be[13] = ($e[19] ^ de4).rotate_left(4);
        bo[13] = ($o[19] ^ do4).rotate_left(4);
        be[14] = ($e[20] ^ de0).rotate_left(9);
        bo[14] = ($o[20] ^ do0).rotate_left(9);
        be[24] = ($e[21] ^ de1).rotate_left(1);
        bo[24] = ($o[21] ^ do1).rotate_left(1);
        be[9] = ($o[22] ^ do2).rotate_left(31);
        bo[9] = ($e[22] ^ de2).rotate_left(30);
        be[19] = ($e[23] ^ de3).rotate_left(28);
        bo[19] = ($o[23] ^ do3).rotate_left(28);
        be[4] = ($e[24] ^ de4).rotate_left(7);
        bo[4] = ($o[24] ^ do4).rotate_left(7);
        $e[0] = be[0] ^ (!be[1] & be[2]);
        $o[0] = bo[0] ^ (!bo[1] & bo[2]);
        $e[1] = be[1] ^ (!be[2] & be[3]);
        $o[1] = bo[1] ^ (!bo[2] & bo[3]);
        $e[2] = be[2] ^ (!be[3] & be[4]);
        $o[2] = bo[2] ^ (!bo[3] & bo[4]);
        $e[3] = be[3] ^ (!be[4] & be[0]);
        $o[3] = bo[3] ^ (!bo[4] & bo[0]);
        $e[4] = be[4] ^ (!be[0] & be[1]);
        $o[4] = bo[4] ^ (!bo[0] & bo[1]);
        $e[5] = be[5] ^ (!be[6] & be[7]);
        $o[5] = bo[5] ^ (!bo[6] & bo[7]);
        $e[6] = be[6] ^ (!be[7] & be[8]);
        $o[6] = bo[6] ^ (!bo[7] & bo[8]);
        $e[7] = be[7] ^ (!be[8] & be[9]);
        $o[7] = bo[7] ^ (!bo[8] & bo[9]);
        $e[8] = be[8] ^ (!be[9] & be[5]);
        $o[8] = bo[8] ^ (!bo[9] & bo[5]);
        $e[9] = be[9] ^ (!be[5] & be[6]);
        $o[9] = bo[9] ^ (!bo[5] & bo[6]);
        $e[10] = be[10] ^ (!be[11] & be[12]);
        $o[10] = bo[10] ^ (!bo[11] & bo[12]);
        $e[11] = be[11] ^ (!be[12] & be[13]);
        $o[11] = bo[11] ^ (!bo[12] & bo[13]);
        $e[12] = be[12] ^ (!be[13] & be[14]);
        $o[12] = bo[12] ^ (!bo[13] & bo[14]);
        $e[13] = be[13] ^ (!be[14] & be[10]);
        $o[13] = bo[13] ^ (!bo[14] & bo[10]);
        $e[14] = be[14] ^ (!be[10] & be[11]);
        $o[14] = bo[14] ^ (!bo[10] & bo[11]);
        $e[15] = be[15] ^ (!be[16] & be[17]);
        $o[15] = bo[15] ^ (!bo[16] & bo[17]);
        $e[16] = be[16] ^ (!be[17] & be[18]);
        $o[16] = bo[16] ^ (!bo[17] & bo[18]);
        $e[17] = be[17] ^ (!be[18] & be[19]);
        $o[17] = bo[17] ^ (!bo[18] & bo[19]);
        $e[18] = be[18] ^ (!be[19] & be[15]);
        $o[18] = bo[18] ^ (!bo[19] & bo[15]);
        $e[19] = be[19] ^ (!be[15] & be[16]);
        $o[19] = bo[19] ^ (!bo[15] & bo[16]);
        $e[20] = be[20] ^ (!be[21] & be[22]);
        $o[20] = bo[20] ^ (!bo[21] & bo[22]);
        $e[21] = be[21] ^ (!be[22] & be[23]);
        $o[21] = bo[21] ^ (!bo[22] & bo[23]);
        $e[22] = be[22] ^ (!be[23] & be[24]);
        $o[22] = bo[22] ^ (!bo[23] & bo[24]);
        $e[23] = be[23] ^ (!be[24] & be[20]);
        $o[23] = bo[23] ^ (!bo[24] & bo[20]);
        $e[24] = be[24] ^ (!be[20] & be[21]);
        $o[24] = bo[24] ^ (!bo[20] & bo[21]);
        $e[0] ^= RC_E[$r];
        $o[0] ^= RC_O[$r];
    }};
}

/// The 24 rounds on a state already interleaved: `e` and `o` hold the even and odd bits of the 25 lanes.
pub fn core_rolled(e: &mut [u32; 25], o: &mut [u32; 25]) {
    for r in 0..24 {
        round!(e, o, r);
    }
}

/// The same, two rounds per loop iteration (less loop overhead, twice the code).
pub fn core_unrolled2(e: &mut [u32; 25], o: &mut [u32; 25]) {
    let mut r = 0;
    while r < 24 {
        round!(e, o, r);
        round!(e, o, r + 1);
        r += 2;
    }
}

fn split(state: &[u64; 25]) -> ([u32; 25], [u32; 25]) {
    let mut e = [0u32; 25];
    let mut o = [0u32; 25];
    for i in 0..25 {
        (e[i], o[i]) = interleave(state[i]);
    }
    (e, o)
}

fn join(e: &[u32; 25], o: &[u32; 25], state: &mut [u64; 25]) {
    for i in 0..25 {
        state[i] = deinterleave(e[i], o[i]);
    }
}

/// Keccak-f[1600] on plain lanes: interleave, 24 rounds, back.
pub fn f1600_rolled(state: &mut [u64; 25]) {
    let (mut e, mut o) = split(state);
    core_rolled(&mut e, &mut o);
    join(&e, &o, state);
}

pub fn f1600_unrolled2(state: &mut [u64; 25]) {
    let (mut e, mut o) = split(state);
    core_unrolled2(&mut e, &mut o);
    join(&e, &o, state);
}

/// The rounds alone on a state that stays interleaved: the 50 words are the 25 `e`'s then the 25 `o`'s,
/// stored in the lanes' memory. For the benchmark's best case (no conversion); the result is only a
/// Keccak state in the interleaved form.
pub fn core_in_place(state: &mut [u64; 25]) {
    let mut e = [0u32; 25];
    let mut o = [0u32; 25];
    for i in 0..25 {
        e[i] = state[i] as u32;
        o[i] = (state[i] >> 32) as u32;
    }
    core_unrolled2(&mut e, &mut o);
    for i in 0..25 {
        state[i] = e[i] as u64 | (o[i] as u64) << 32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaving_round_trips_and_splits_the_bits() {
        for x in [0u64, 1, 2, 3, u64::MAX, 0x8000_0000_0000_0001, 0x0123_4567_89AB_CDEF, 0xAAAA_AAAA_AAAA_AAAA] {
            let (e, o) = interleave(x);
            assert_eq!(deinterleave(e, o), x);
            let want = il_const(x);
            assert_eq!((e, o), want, "{x:x}");
        }
        assert_eq!(interleave(0xAAAA_AAAA_AAAA_AAAA), (0, u32::MAX), "odd bits only");
        assert_eq!(interleave(0x5555_5555_5555_5555), (u32::MAX, 0), "even bits only");
    }

    #[test]
    fn the_core_on_interleaved_lanes_is_keccak() {
        let mut s: [u64; 25] = core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut want = s;
        crate::reference(&mut want);
        let (mut e, mut o) = split(&s);
        core_unrolled2(&mut e, &mut o);
        join(&e, &o, &mut s);
        assert_eq!(s, want);
        // the in-place form: interleave the lanes by hand, run, undo
        let mut t: [u64; 25] = core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for l in t.iter_mut() {
            let (e, o) = interleave(*l);
            *l = e as u64 | (o as u64) << 32;
        }
        core_in_place(&mut t);
        for l in t.iter_mut() {
            *l = deinterleave(*l as u32, (*l >> 32) as u32);
        }
        assert_eq!(t, want);
    }
}
