//! Keccak-f[1600] on a Baochip-1x BIO core (PicoRV32, `firmware/bio/keccak`): the core pops the 200-byte state as
//! 50 words from a FIFO, permutes, and pushes 50 words to the next FIFO. Two workers run side by side: the first
//! on FIFO0 -> FIFO1 (the wallet's code), the second on FIFO2 -> FIFO3 (the same code with the registers changed,
//! see build.rs). Each is about 7x slower than the CPU, but while it works the CPU is free.

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use utralib::utra::bio_bdma;

mod code_a {
    include!("../../bio/keccak/keccak.rs");
}
mod code_b {
    include!(concat!(env!("OUT_DIR"), "/keccak_b.rs"));
}

pub mod fast {
    include!("biofast.rs");
}

/// Which program a BIO core runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Program {
    /// the wallet's compiled C worker
    C,
    /// the hand-written assembly worker (firmware/bio/keccak-asm/gen_bio.py)
    Fast,
    /// the hand-written hash-shaped worker: keeps P, the zeros and the padding; 12 words in, 6 out per job
    Hash,
    /// the same on the fused, bit-interleaved kernel (v2): the host sends and reads interleaved words
    V2,
    /// timing programs: N x 64 of one kind of instruction
    CalibAlu,
    CalibLoad,
    CalibStore,
}

pub struct BioKeccak {
    bio: Bio,
    _tx_handle: CoreHandle,
    _rx_handle: CoreHandle,
    tx: CoreCsr,
    rx: CoreCsr,
    grant: ResourceGrant,
    pair: u8,
    pub perms: u64,
    pub freq: u64,
    /// a FIFO wait timed out: the core stopped answering (every later push/pop returns at once)
    pub failed: bool,
    /// the worker takes and gives bit-interleaved words (v2)
    il: bool,
}

/// How long a FIFO wait may take before the core counts as stuck (a permutation takes well under 1 ms).
const FIFO_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(30);

impl Drop for BioKeccak {
    fn drop(&mut self) {
        for &core in self.grant.cores.iter() {
            self.bio.de_init_core(core).ok();
        }
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

impl BioKeccak {
    /// `pair` 0: FIFO0/FIFO1; 1: FIFO2/FIFO3.
    pub fn new(pair: u8) -> Result<Self, String> {
        Self::with(pair, Program::C)
    }

    pub fn with(pair: u8, program: Program) -> Result<Self, String> {
        Self::with_p(pair, program, [0, 0])
    }

    /// `p`: lanes 0 and 1 of every block (the hash worker only).
    pub fn with_p(pair: u8, program: Program, p: [u64; 2]) -> Result<Self, String> {
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: if pair == 0 { "bench-keccak-a" } else { "bench-keccak-b" }.to_string(),
            cores: vec![CoreRequirement::Any],
            fifos: if pair == 0 { vec![Fifo::Fifo0, Fifo::Fifo1] } else { vec![Fifo::Fifo2, Fifo::Fifo3] },
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let grant = bio.claim_resources(&spec).map_err(|e| format!("claim: {e:?}"))?;
        let config = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
        let code = match (program, pair) {
            (Program::C, 0) => code_a::keccak_bio_code(),
            (Program::C, _) => code_b::keccak_bio_code_b(),
            (Program::Fast, 0) => fast::fast_keccak_a(),
            (Program::Fast, _) => fast::fast_keccak_b(),
            (Program::Hash, 0) => fast::hash_keccak_a(),
            (Program::Hash, _) => fast::hash_keccak_b(),
            (Program::V2, 0) => fast::v2_keccak_a(),
            (Program::V2, _) => fast::v2_keccak_b(),
            (Program::CalibAlu, _) => fast::calib_alu(),
            (Program::CalibLoad, _) => fast::calib_load(),
            (Program::CalibStore, _) => fast::calib_store(),
        };
        bio.init_core(grant.cores[0], code, config).map_err(|e| format!("init: {e:?}"))?;
        bio.set_core_run_state(&grant, true);
        let (f_tx, f_rx) = if pair == 0 { (Fifo::Fifo0, Fifo::Fifo1) } else { (Fifo::Fifo2, Fifo::Fifo3) };
        // safety: the handles live in this object as long as the CSRs derived from them
        let tx_handle = unsafe { bio.get_core_handle(f_tx) }.map_err(|e| format!("tx fifo: {e:?}"))?.ok_or("tx fifo handle unavailable")?;
        let rx_handle = unsafe { bio.get_core_handle(f_rx) }.map_err(|e| format!("rx fifo: {e:?}"))?.ok_or("rx fifo handle unavailable")?;
        let freq = bio.get_bio_freq();
        log::info!("BIO {program:?} {pair} on {:?}, BIO clock {} Hz", grant.cores[0], freq);
        let mut me = Self { tx: CoreCsr::from_handle(&tx_handle), rx: CoreCsr::from_handle(&rx_handle), _tx_handle: tx_handle, _rx_handle: rx_handle, bio, grant, pair, perms: 0, freq: freq as u64, failed: false, il: program == Program::V2 };
        // words a previous program left behind
        while me.rx_level() > 0 {
            let _ = me.pop();
        }
        if matches!(program, Program::Fast | Program::Hash | Program::V2) {
            // the assembly workers read the 24 round constants first
            let mut w = [0u32; 48];
            for (i, c) in quazar_keccak_fast::RC.iter().enumerate() {
                (w[2 * i], w[2 * i + 1]) = me.split(*c);
            }
            me.push_all(&w);
        }
        if matches!(program, Program::Hash | Program::V2) {
            let (a, b, c, d) = (me.split(p[0]).0, me.split(p[0]).1, me.split(p[1]).0, me.split(p[1]).1);
            me.push_all(&[a, b, c, d]);
            let lanes: [u64; 6] = core::array::from_fn(|i| (i as u64 + 3) * 0x0123_4567_89ab_cdef);
            let mut st = [0u64; 25];
            st[..2].copy_from_slice(&p);
            st[2..8].copy_from_slice(&lanes);
            st[16] = 0x80 << 56;
            quazar_keccak_fast::reference(&mut st);
            me.start_hash(&lanes);
            let got = me.finish_hash();
            if me.failed {
                return Err(format!("BIO {program:?} {pair}: no answer to the self-test"));
            }
            if got != [st[0], st[1], st[2]] {
                return Err(format!("BIO {program:?} {pair}: wrong self-test result"));
            }
        }
        if matches!(program, Program::C | Program::Fast) {
            // one known permutation before it is trusted
            let mut s: [u64; 25] = core::array::from_fn(|i| i as u64 * 0x0101_0101_0101_0101);
            let mut r = s;
            quazar_keccak_fast::reference(&mut r);
            me.start(&s);
            me.finish(&mut s);
            if me.failed {
                return Err(format!("BIO {program:?} {pair}: no answer to the self-test"));
            }
            if s != r {
                return Err(format!("BIO {program:?} {pair}: wrong self-test result"));
            }
        }
        Ok(me)
    }

    fn tx_level(&self) -> u32 {
        if self.pair == 0 {
            self.tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL0)
        } else {
            self.tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL2)
        }
    }

    fn rx_level(&self) -> u32 {
        if self.pair == 0 {
            self.rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1)
        } else {
            self.rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL3)
        }
    }

    /// Spin until `ok`, or mark the core failed after FIFO_TIMEOUT.
    fn wait(&mut self, mut ok: impl FnMut(&Self) -> bool) -> bool {
        if self.failed {
            return false;
        }
        for _ in 0..2048 {
            if ok(self) {
                return true;
            }
        }
        let start = std::time::Instant::now();
        loop {
            for _ in 0..256 {
                if ok(self) {
                    return true;
                }
            }
            if start.elapsed() > FIFO_TIMEOUT {
                log::warn!("BIO pair {}: FIFO wait timed out", self.pair);
                self.failed = true;
                return false;
            }
        }
    }

    pub fn push(&mut self, w: u32) {
        if !self.wait(|s| s.tx_level() < 8) {
            return;
        }
        if self.pair == 0 {
            self.tx.csr.wo(bio_bdma::SFR_TXF0, w);
        } else {
            self.tx.csr.wo(bio_bdma::SFR_TXF2, w);
        }
    }

    pub fn pop(&mut self) -> u32 {
        if !self.wait(|s| s.rx_level() > 0) {
            return 0;
        }
        if self.pair == 0 {
            self.rx.csr.r(bio_bdma::SFR_RXF1)
        } else {
            self.rx.csr.r(bio_bdma::SFR_RXF3)
        }
    }

    fn write_tx(&mut self, w: u32) {
        if self.pair == 0 {
            self.tx.csr.wo(bio_bdma::SFR_TXF0, w);
        } else {
            self.tx.csr.wo(bio_bdma::SFR_TXF2, w);
        }
    }

    fn read_rx(&mut self) -> u32 {
        if self.pair == 0 {
            self.rx.csr.r(bio_bdma::SFR_RXF1)
        } else {
            self.rx.csr.r(bio_bdma::SFR_RXF3)
        }
    }

    /// Push words, reading the FIFO level once per batch instead of once per word.
    pub fn push_all(&mut self, words: &[u32]) {
        let mut i = 0;
        while i < words.len() {
            let mut room = 0;
            if !self.wait(|s| {
                room = 8u32.saturating_sub(s.tx_level());
                room > 0
            }) {
                return;
            }
            for _ in 0..room.min((words.len() - i) as u32) {
                self.write_tx(words[i]);
                i += 1;
            }
        }
    }

    /// Pop words, reading the FIFO level once per batch.
    pub fn pop_all(&mut self, out: &mut [u32]) {
        let mut i = 0;
        while i < out.len() {
            let mut have = 0;
            if !self.wait(|s| {
                have = s.rx_level();
                have > 0
            }) {
                return;
            }
            for _ in 0..have.min((out.len() - i) as u32) {
                out[i] = self.read_rx();
                i += 1;
            }
        }
    }

    /// A lane as the worker's two words: (low, high), or (even bits, odd bits) for the v2 worker.
    fn split(&self, l: u64) -> (u32, u32) {
        if self.il {
            quazar_keccak_fast::interleaved::interleave(l)
        } else {
            (l as u32, (l >> 32) as u32)
        }
    }

    fn join(&self, a: u32, b: u32) -> u64 {
        if self.il {
            quazar_keccak_fast::interleaved::deinterleave(a, b)
        } else {
            a as u64 | (b as u64) << 32
        }
    }

    /// Hash worker: lanes 2..7 of a block.
    pub fn start_hash(&mut self, lanes: &[u64; 6]) {
        let mut w = [0u32; 12];
        for (i, l) in lanes.iter().enumerate() {
            (w[2 * i], w[2 * i + 1]) = self.split(*l);
        }
        self.push_all(&w);
    }

    /// Hash worker: lanes 0..3 of the result.
    pub fn finish_hash(&mut self) -> [u64; 3] {
        let mut w = [0u32; 6];
        self.pop_all(&mut w);
        self.perms += 1;
        core::array::from_fn(|i| self.join(w[2 * i], w[2 * i + 1]))
    }

    /// Whether the permuted state has started to come back.
    pub fn ready(&self) -> bool {
        self.rx_level() > 0
    }

    /// Feed a state; the core starts as soon as all 50 words are in (the FIFO is 8 deep: this streams while it drains).
    pub fn start(&mut self, state: &[u64; 25]) {
        let mut w = [0u32; 50];
        for (i, l) in state.iter().enumerate() {
            (w[2 * i], w[2 * i + 1]) = (*l as u32, (*l >> 32) as u32);
        }
        self.push_all(&w);
    }

    pub fn finish(&mut self, state: &mut [u64; 25]) {
        let mut w = [0u32; 50];
        self.pop_all(&mut w);
        for (i, lane) in state.iter_mut().enumerate() {
            *lane = w[2 * i] as u64 | (w[2 * i + 1] as u64) << 32;
        }
        self.perms += 1;
    }

    /// A hash-shaped block: the 17 absorbed lanes, zeros after them.
    pub fn start_block(&mut self, lanes: &[u64; 17]) {
        let mut st = [0u64; 25];
        st[..17].copy_from_slice(lanes);
        self.start(&st);
    }

    /// Pop the whole state but keep lanes 0..3.
    pub fn finish_block(&mut self) -> [u64; 3] {
        let mut st = [0u64; 25];
        self.finish(&mut st);
        [st[0], st[1], st[2]]
    }
}
