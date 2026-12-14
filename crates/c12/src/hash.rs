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

    /// Permute many independent states. The default goes two at a time through [`permute2`]
    /// (`Self::permute2`); a backend with several compute units hands them out to all of them.
    /// Results must equal one `permute` call per state.
    fn permute_many(&mut self, states: &mut [[u64; 25]]) {
        let mut it = states.chunks_exact_mut(2);
        for pair in &mut it {
            let (a, b) = pair.split_at_mut(1);
            self.permute2(&mut a[0], &mut b[0]);
        }
        if let [last] = it.into_remainder() {
            self.permute(last);
        }
    }

    /// [`permute_many`](Self::permute_many) when only the first `lanes` lanes of each result are
    /// read: the rest may be left as anything. Lets a backend skip reading back (or computing in a
    /// form it can return) what the caller ignores; the default permutes the whole states.
    fn permute_many_lanes(&mut self, states: &mut [[u64; 25]], lanes: usize) {
        let _ = lanes;
        self.permute_many(states);
    }

    /// Walk independent hash chains (see [`HashChain`]). The default walks them two at a time,
    /// a step of each per [`permute2`](Self::permute2) call; a backend with several compute units
    /// may instead run each chain where it sits (a whole chain per job, no data moved between the
    /// steps). Results must equal the plain definition, step by step.
    fn chains(&mut self, jobs: &mut [HashChain]) {
        let mut it = jobs.chunks_exact_mut(2);
        for pair in &mut it {
            let (a, b) = pair.split_at_mut(1);
            let (a, b) = (&mut a[0], &mut b[0]);
            let mut j = 0;
            while j < a.steps.max(b.steps) {
                match (j < a.steps, j < b.steps) {
                    (true, true) => {
                        let (mut sa, mut sb) = (a.state(j), b.state(j));
                        self.permute2(&mut sa, &mut sb);
                        a.x = HashChain::out(&sa);
                        b.x = HashChain::out(&sb);
                    }
                    (true, false) => a.step(self, j),
                    _ => b.step(self, j),
                }
                j += 1;
            }
        }
        if let [last] = it.into_remainder() {
            for j in 0..last.steps {
                last.step(self, j);
            }
        }
    }

    /// Whether the work in progress should stop (e.g. the user rejected while the device was
    /// already signing in the background). Long computations poll it and give up early.
    fn cancelled(&self) -> bool {
        false
    }
}

/// Bytes of a chain value.
pub const CHAIN_N: usize = 18;

/// A chain of single-block Keccak-256 hashes of the shape `prefix (40 bytes) | x (18 bytes)`:
/// step `j` hashes `prefix` with its bytes 36..40 set to `start + j` (big-endian), then the
/// current `x`, and `x` becomes the first 18 bytes of the hash. These are the WOTS chains of
/// SLH-DSA with n = 18 (`P | ADRS | x`, the hash address in ADRS's last word). After
/// [`Permutation::chains`], `x` is the end of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashChain {
    pub prefix: [u8; 40],
    pub start: u32,
    pub steps: u32,
    pub x: [u8; CHAIN_N],
}

impl HashChain {
    /// The block of step `j` as a padded single-block state.
    pub fn state(&self, j: u32) -> [u64; 25] {
        let mut b = [0u8; 40 + CHAIN_N];
        b[..40].copy_from_slice(&self.prefix);
        b[36..40].copy_from_slice(&self.start.wrapping_add(j).to_be_bytes());
        b[40..].copy_from_slice(&self.x);
        single_block_state(&b)
    }

    /// Step `j` on its own.
    pub fn step<P: Permutation + ?Sized>(&mut self, perm: &mut P, j: u32) {
        let mut s = self.state(j);
        perm.permute(&mut s);
        self.x = Self::out(&s);
    }

    /// The next `x` from a permuted state.
    pub fn out(state: &[u64; 25]) -> [u8; CHAIN_N] {
        let mut o = [0u8; CHAIN_N];
        for (i, b) in o.iter_mut().enumerate() {
            *b = (state[i / 8] >> (8 * (i % 8))) as u8;
        }
        o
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
