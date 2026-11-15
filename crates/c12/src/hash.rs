//! keccak256 built on a swappable Keccak-f[1600] permutation.
//!
//! The Baochip-1x hash engine only implements the bare permutation (it loads the
//! 200-byte state, runs 24 rounds and writes it back; no padding, no absorb), so the
//! sponge lives here in software and the permutation is the only thing a hardware
//! backend has to provide.

/// A Keccak-f[1600] permutation over the 25-lane state (lane `i` = bytes `8i..8i+8`
/// of the state, little-endian, as in FIPS 202).
pub trait Permutation {
    fn permute(&mut self, state: &mut [u64; 25]);

    /// Permute two independent states. The default runs them one after the other; a backend
    /// with a second compute unit (e.g. the Baochip-1x combohash engine next to the CPU) can
    /// run them concurrently. Results must equal two `permute` calls.
    fn permute2(&mut self, a: &mut [u64; 25], b: &mut [u64; 25]) {
        self.permute(a);
        self.permute(b);
    }

    /// Whether the work in progress should stop (e.g. the user rejected while the device was
    /// already signing in the background). Long computations poll it and give up early.
    fn cancelled(&self) -> bool {
        false
    }
}

/// keccak256 state after absorbing a message that fits in one block (`len < RATE`),
/// padding included: ready for a single permutation.
#[inline]
pub fn single_block_state(msg: &[u8]) -> [u64; 25] {
    debug_assert!(msg.len() < RATE);
    let mut s = [0u64; 25];
    for (i, &b) in msg.iter().enumerate() {
        s[i / 8] ^= (b as u64) << ((i % 8) * 8);
    }
    s[msg.len() / 8] ^= 1u64 << ((msg.len() % 8) * 8);
    s[(RATE - 1) / 8] ^= 0x80u64 << (((RATE - 1) % 8) * 8);
    s
}

/// Portable software permutation (RustCrypto `keccak`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftKeccak;

impl Permutation for SoftKeccak {
    #[inline]
    fn permute(&mut self, state: &mut [u64; 25]) {
        keccak::f1600(state);
    }
}

/// keccak256 rate in bytes (1600 - 2*256 bits).
pub const RATE: usize = 136;

/// Incremental keccak256 (original Keccak padding `0x01 .. 0x80`, as used by the EVM).
pub struct Keccak256<'a, P: Permutation> {
    perm: &'a mut P,
    state: [u64; 25],
    pos: usize,
}

impl<'a, P: Permutation> Keccak256<'a, P> {
    pub fn new(perm: &'a mut P) -> Self {
        Self { perm, state: [0; 25], pos: 0 }
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << ((i % 8) * 8);
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == RATE {
                self.perm.permute(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Absorb `n` zero bytes (zeros leave the state unchanged; only the position moves).
    pub fn update_zeros(&mut self, mut n: usize) {
        while n > 0 {
            let step = core::cmp::min(n, RATE - self.pos);
            self.pos += step;
            n -= step;
            if self.pos == RATE {
                self.perm.permute(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let p = self.pos;
        self.xor_byte(p, 0x01);
        self.xor_byte(RATE - 1, 0x80);
        self.perm.permute(&mut self.state);
        let mut out = [0u8; 32];
        for (i, lane) in self.state[..4].iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
        }
        out
    }
}

/// One-shot keccak256.
pub fn keccak256<P: Permutation>(perm: &mut P, data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new(perm);
    h.update(data);
    h.finalize()
}
