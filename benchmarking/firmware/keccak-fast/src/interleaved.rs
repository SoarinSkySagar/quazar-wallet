//! Keccak-f[1600] on bit-interleaved lanes (generated).
//!
//! Each 64-bit lane is held as two 32-bit words: `e` has its even bits, `o` its odd bits. A 64-bit
//! rotation by `r` is then a rotation of each word by about `r / 2` (swapping the words when `r` is
//! odd): two 32-bit rotations of three instructions each, instead of six instructions on the plain
//! lanes, and every other lane operation is the same on the two words. The conversion to and from
//! this form costs about 1,500 instructions each way; a sponge that keeps its state interleaved
//! pays it only for the lanes it absorbs and squeezes.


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
