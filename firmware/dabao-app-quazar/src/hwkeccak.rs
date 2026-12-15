//! Keccak-f[1600] on the Baochip-1x combohash engine (SHA3 mode, `HashFunction::Sha3 = 6`).
//!
//! The engine implements only the bare permutation: it loads the 200-byte state from the
//! SCE MSG segment (`0x4002_0400`, 50 x u32), runs the 24 rounds (round constants and
//! rho/pi tables are loaded into SCE RAM by boot0's `init_hash`) and writes the state to the
//! HOUT segment (`0x4002_0600`). Absorbing and padding stay in software (`quazar_c12::hash`).
//!
//! How lanes map onto the segment words is fixed by `LayoutCfg` (word order inside a lane,
//! byte swap in the DMA via OPT3). It is established on the device with the `keccak-probe`
//! command against a known Keccak-f output, then hard-coded in `LAYOUT`.

use quazar_c12::Permutation;
use utralib::{utra, CSR};

const SEG_PAGE: usize = 0x4002_0000; // LKEY..SOB segments, one 4 KiB page
const MSG_OFF: usize = 0x400 / 4; // u32 index of SEG_MSG in the page
const HOUT_OFF: usize = 0x600 / 4; // u32 index of SEG_HOUT
const FUNC_SHA3: u32 = 6;

/// How a 64-bit lane is laid out in two 32-bit segment words, and the OPT3 endian flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutCfg {
    /// true: word 2i holds the lane's high half (else the low half)
    pub high_first: bool,
    /// OPT3 value (bit 4 = swap MSG, bit 5 = swap HOUT)
    pub opt3: u32,
}

/// Layout found with `keccak-probe` on a real dabao (2026-11-12): no DMA byte swap, and
/// each 64-bit lane stored high 32-bit half first.
pub const LAYOUT: LayoutCfg = LayoutCfg { high_first: true, opt3: 0 };

pub struct HwKeccak {
    csr: CSR<u32>,
    seg: *mut u32,
    pub layout: LayoutCfg,
    pub perms: u64,
}

impl HwKeccak {
    pub fn new() -> Result<Self, xous::Error> {
        let flags = xous::MemoryFlags::R | xous::MemoryFlags::W;
        let csr = xous::syscall::map_memory(
            xous::MemoryAddress::new(utra::combohash::HW_COMBOHASH_BASE),
            None,
            4096,
            flags,
        )?;
        let seg = xous::syscall::map_memory(xous::MemoryAddress::new(SEG_PAGE), None, 4096, flags)?;
        Ok(Self { csr: CSR::new(csr.as_mut_ptr() as *mut u32), seg: seg.as_mut_ptr() as *mut u32, layout: LAYOUT, perms: 0 })
    }

    /// Load a state and start the engine; returns at once (the engine runs on its own).
    /// Pair with [`Self::finish`]. The CPU is free in between.
    pub fn start(&mut self, state: &[u64; 25]) {
        let input = self.to_words(state);
        // safety: as in `raw`
        unsafe {
            for (i, w) in input.iter().enumerate() {
                self.seg.add(MSG_OFF + i).write_volatile(*w);
            }
        }
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT, 0);
        self.csr.wo(utra::combohash::SFR_OPT1, 0);
        self.csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, FUNC_SHA3);
        self.csr.wo(utra::combohash::SFR_OPT3, self.layout.opt3);
        self.csr.wo(utra::combohash::SFR_FR, 0xf);
        self.csr.wo(utra::combohash::SFR_AR, 0x5a);
    }

    /// Wait for the engine started by [`Self::start`] and read the permuted state.
    pub fn finish(&mut self, state: &mut [u64; 25]) {
        while self.csr.rf(utra::combohash::SFR_FR_MFSM_DONE) == 0 {}
        self.csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
        let mut out = [0u32; 50];
        unsafe {
            for (i, w) in out.iter_mut().enumerate() {
                *w = self.seg.add(HOUT_OFF + i).read_volatile();
            }
        }
        *state = self.from_words(&out);
        self.perms += 1;
    }

    /// Whether the permutation started last is done (the CPU polls this between its own work).
    pub fn is_done(&self) -> bool {
        self.csr.rf(utra::combohash::SFR_FR_MFSM_DONE) != 0
    }

    /// After `is_done()`: read only the first `lanes` lanes of the result (the rest of `state` is left as it is).
    pub fn finish_lanes(&mut self, state: &mut [u64; 25], lanes: usize) {
        self.csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
        for (i, lane) in state.iter_mut().enumerate().take(lanes) {
            // safety: HOUT (64 words) lies in the mapped segment page
            let (a, b) = unsafe { (self.seg.add(HOUT_OFF + 2 * i).read_volatile() as u64, self.seg.add(HOUT_OFF + 2 * i + 1).read_volatile() as u64) };
            *lane = if self.layout.high_first { (a << 32) | b } else { (b << 32) | a };
        }
        self.perms += 1;
    }

    /// Chain step (`quazar_c12::hash::HashChain`), after `is_done()`: the next block straight from the result in HOUT
    /// into the message segment, which still holds the block before (the engine doesn't write it): x, the
    /// first 18 bytes, moves to lanes 5..7 (lane 7: its last two bytes, then the 0x01), lane 4 becomes
    /// `lane4`. Then the engine starts again.
    pub fn chain_next(&mut self, lane4: u64) {
        self.csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
        let mut o = [0u64; 3];
        for (i, lane) in o.iter_mut().enumerate() {
            // safety: as in `finish_lanes`
            let (a, b) = unsafe { (self.seg.add(HOUT_OFF + 2 * i).read_volatile() as u64, self.seg.add(HOUT_OFF + 2 * i + 1).read_volatile() as u64) };
            *lane = if self.layout.high_first { (a << 32) | b } else { (b << 32) | a };
        }
        let lanes = [lane4, o[0], o[1], (o[2] & 0xFFFF) | 1 << 16];
        for (k, lane) in lanes.iter().enumerate() {
            let i = 4 + k;
            let (lo, hi) = (*lane as u32, (*lane >> 32) as u32);
            let (a, b) = if self.layout.high_first { (hi, lo) } else { (lo, hi) };
            // safety: MSG (128 words) lies in the mapped segment page
            unsafe {
                self.seg.add(MSG_OFF + 2 * i).write_volatile(a);
                self.seg.add(MSG_OFF + 2 * i + 1).write_volatile(b);
            }
        }
        self.perms += 1;
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT, 0);
        self.csr.wo(utra::combohash::SFR_OPT1, 0);
        self.csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, FUNC_SHA3);
        self.csr.wo(utra::combohash::SFR_OPT3, self.layout.opt3);
        self.csr.wo(utra::combohash::SFR_FR, 0xf);
        self.csr.wo(utra::combohash::SFR_AR, 0x5a);
    }

    /// Run the engine on 50 raw segment words with the given OPT3; returns HOUT (64 words).
    pub fn raw(&mut self, input: &[u32; 50], opt3: u32) -> [u32; 64] {
        // safety: `seg` maps the SCE segment page; MSG (128 words) and HOUT (64 words)
        // lie inside it. Volatile because the engine's DMA reads/writes them.
        unsafe {
            for (i, w) in input.iter().enumerate() {
                self.seg.add(MSG_OFF + i).write_volatile(*w);
            }
        }
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT, 0);
        self.csr.wo(utra::combohash::SFR_OPT1, 0);
        self.csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, FUNC_SHA3);
        self.csr.wo(utra::combohash::SFR_OPT3, opt3);
        self.csr.wo(utra::combohash::SFR_FR, 0xf);
        self.csr.wo(utra::combohash::SFR_AR, 0x5a);
        while self.csr.rf(utra::combohash::SFR_FR_MFSM_DONE) == 0 {}
        self.csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
        let mut out = [0u32; 64];
        unsafe {
            for (i, w) in out.iter_mut().enumerate() {
                *w = self.seg.add(HOUT_OFF + i).read_volatile();
            }
        }
        self.perms += 1;
        out
    }

    fn to_words(&self, state: &[u64; 25]) -> [u32; 50] {
        let mut w = [0u32; 50];
        for (i, lane) in state.iter().enumerate() {
            let (lo, hi) = (*lane as u32, (*lane >> 32) as u32);
            if self.layout.high_first {
                w[2 * i] = hi;
                w[2 * i + 1] = lo;
            } else {
                w[2 * i] = lo;
                w[2 * i + 1] = hi;
            }
        }
        w
    }

    fn from_words(&self, w: &[u32]) -> [u64; 25] {
        let mut s = [0u64; 25];
        for (i, lane) in s.iter_mut().enumerate() {
            let (a, b) = (w[2 * i] as u64, w[2 * i + 1] as u64);
            *lane = if self.layout.high_first { (a << 32) | b } else { (b << 32) | a };
        }
        s
    }
}

impl Permutation for HwKeccak {
    fn permute(&mut self, state: &mut [u64; 25]) {
        self.start(state);
        self.finish(state);
    }
}
