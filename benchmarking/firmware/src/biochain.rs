//! The four BIO cores running Keccak hash chains, one core per FIFO: the core on FIFO k reads its jobs from FIFO k and
//! writes its result back into the same FIFO (`gen/gen_bio.py`, `chain_worker`). A job is a whole chain of hash steps:
//! only the first block (lanes 2..7) and, for the later steps, lane 4 (the hash address) cross the FIFO; the core builds
//! each next block from its own result. The host sets event bit k ("your turn") with each job, and sees the result
//! arrive in the FIFO level (one register read covers all four FIFOs).

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use quazar_keccak_fast::interleaved::{deinterleave, interleave};
use std::time::{Duration, Instant};
use utralib::utra::bio_bdma;

mod code {
    include!("biofast.rs");
}

/// A FIFO wait longer than this means the core stopped answering (a job takes well under 2 ms).
const TIMEOUT: Duration = Duration::from_millis(30);
/// The words of a result: lanes 0..2, interleaved.
const RESULT_WORDS: u32 = 6;

pub struct BioChain {
    bio: Bio,
    _handles: Vec<CoreHandle>,
    csr: Vec<CoreCsr>,
    grant: ResourceGrant,
    pub failed: bool,
}

impl Drop for BioChain {
    fn drop(&mut self) {
        for &core in self.grant.cores.iter() {
            self.bio.de_init_core(core).ok();
        }
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

impl BioChain {
    pub const CORES: usize = 4;

    /// Claim the four cores and their FIFOs, load the workers, send each the round constants and `p` (lanes 0 and 1 of
    /// every block), and run one known chain on every core.
    pub fn new(p: [u64; 2]) -> Result<Self, String> {
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "benchmark-keccak".to_string(),
            cores: vec![CoreRequirement::Any; Self::CORES],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1, Fifo::Fifo2, Fifo::Fifo3],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let grant = bio.claim_resources(&spec).map_err(|e| format!("claim: {e:?}"))?;
        let config = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
        for (k, &core) in grant.cores.iter().enumerate() {
            let prog = match k {
                0 => code::chain_fifo0(),
                1 => code::chain_fifo1(),
                2 => code::chain_fifo2(),
                _ => code::chain_fifo3(),
            };
            bio.init_core(core, prog, config).map_err(|e| format!("init {core:?}: {e:?}"))?;
        }
        bio.set_core_run_state(&grant, true);
        let mut handles = Vec::new();
        let mut csr = Vec::new();
        for f in [Fifo::Fifo0, Fifo::Fifo1, Fifo::Fifo2, Fifo::Fifo3] {
            // safety: the handles live in this object as long as the CSRs derived from them
            let h = unsafe { bio.get_core_handle(f) }.map_err(|e| format!("fifo {f:?}: {e:?}"))?.ok_or("fifo handle unavailable")?;
            csr.push(CoreCsr::from_handle(&h));
            handles.push(h);
        }
        let mut me = Self { bio, _handles: handles, csr, grant, failed: false };
        // nothing left over from an earlier program
        me.csr[0].csr.wo(bio_bdma::SFR_EVENT_CLR, 0xFF_FFFF);
        for s in 0..Self::CORES {
            while me.level(s) > 0 {
                let _ = me.read(s);
            }
        }
        let mut init = [0u32; 52];
        for (i, c) in quazar_keccak_fast::RC.iter().enumerate() {
            (init[2 * i], init[2 * i + 1]) = interleave(*c);
        }
        (init[48], init[49]) = interleave(p[0]);
        (init[50], init[51]) = interleave(p[1]);
        for s in 0..Self::CORES {
            me.give(s, &init);
        }
        // one known one-step chain on every core
        let lanes: [u64; 6] = core::array::from_fn(|i| (i as u64 + 3) * 0x0123_4567_89ab_cdef);
        let mut st = [0u64; 25];
        st[..2].copy_from_slice(&p);
        st[2..8].copy_from_slice(&lanes);
        st[16] = 0x80 << 56;
        quazar_keccak_fast::reference(&mut st);
        for s in 0..Self::CORES {
            me.start_chain(s, &lanes, &[]);
        }
        for s in 0..Self::CORES {
            let t = Instant::now();
            while !me.done(me.levels(), s) {
                if t.elapsed() > TIMEOUT {
                    return Err(format!("BIO core on FIFO {s}: no answer to the self-test"));
                }
            }
            if me.finish(s) != [st[0], st[1], st[2]] || me.failed {
                return Err(format!("BIO core on FIFO {s}: wrong self-test result"));
            }
        }
        Ok(me)
    }

    /// The four FIFO levels (one register read).
    pub fn levels(&self) -> u32 {
        self.csr[0].csr.r(bio_bdma::SFR_FLEVEL)
    }

    fn level(&self, s: usize) -> u32 {
        (self.levels() >> (4 * s)) & 0xF
    }

    /// Whether core `s` has its result, from a `levels()` value.
    pub fn done(&self, levels: u32, s: usize) -> bool {
        (levels >> (4 * s)) & 0xF >= RESULT_WORDS
    }

    fn write(&mut self, s: usize, w: u32) {
        let r = [bio_bdma::SFR_TXF0, bio_bdma::SFR_TXF1, bio_bdma::SFR_TXF2, bio_bdma::SFR_TXF3][s];
        self.csr[s].csr.wo(r, w);
    }

    fn read(&mut self, s: usize) -> u32 {
        let r = [bio_bdma::SFR_RXF0, bio_bdma::SFR_RXF1, bio_bdma::SFR_RXF2, bio_bdma::SFR_RXF3][s];
        self.csr[s].csr.r(r)
    }

    /// Spin until `ok`, or mark the pool failed after TIMEOUT (the clock is a call to the timer service, about 20 us:
    /// read it only once a wait really stalls).
    fn spin(&mut self, mut ok: impl FnMut(&Self) -> bool) -> bool {
        if self.failed {
            return false;
        }
        for _ in 0..2048 {
            if ok(self) {
                return true;
            }
        }
        let t = Instant::now();
        loop {
            for _ in 0..256 {
                if ok(self) {
                    return true;
                }
            }
            if t.elapsed() > TIMEOUT {
                self.failed = true;
                return false;
            }
        }
    }

    /// Give core `s` its turn and these words, and return once it has read them all (its result comes back through
    /// the same FIFO, so the level must only count the result).
    fn give(&mut self, s: usize, words: &[u32]) {
        if !self.spin(|me| me.level(s) == 0) {
            return;
        }
        self.csr[0].csr.wo(bio_bdma::SFR_EVENT_SET, 1 << s);
        let mut i = 0;
        while i < words.len() {
            let mut room = 0;
            if !self.spin(|me| {
                room = 8u32.saturating_sub(me.level(s));
                room > 0
            }) {
                return;
            }
            for _ in 0..room.min((words.len() - i) as u32) {
                self.write(s, words[i]);
                i += 1;
            }
        }
        let _ = self.spin(|me| me.level(s) == 0);
    }

    /// A chain job of 1 + `next4.len()` steps (1..=16): lanes 2..7 of the first block, then lane 4 of each later block.
    pub fn start_chain(&mut self, s: usize, lanes: &[u64; 6], next4: &[u64]) {
        let mut w = [0u32; 1 + 12 + 30];
        let n = 1 + next4.len().min(15);
        w[0] = n as u32;
        for (i, l) in lanes.iter().enumerate() {
            (w[1 + 2 * i], w[2 + 2 * i]) = interleave(*l);
        }
        for (j, l) in next4.iter().take(15).enumerate() {
            (w[13 + 2 * j], w[14 + 2 * j]) = interleave(*l);
        }
        self.give(s, &w[..13 + 2 * (n - 1)]);
    }

    /// The result of core `s` (call once `done` says so): lanes 0..3.
    pub fn finish(&mut self, s: usize) -> [u64; 3] {
        let mut w = [0u32; 6];
        let mut i = 0;
        while i < 6 {
            let mut have = 0;
            if !self.spin(|me| {
                have = me.level(s);
                have > 0
            }) {
                break;
            }
            for _ in 0..have.min((6 - i) as u32) {
                w[i] = self.read(s);
                i += 1;
            }
        }
        core::array::from_fn(|i| deinterleave(w[2 * i], w[2 * i + 1]))
    }
}
