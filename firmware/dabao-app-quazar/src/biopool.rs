//! Keccak-f[1600] on the BIO cores: one core per FIFO, each running the wallet worker of
//! `firmware/bio/keccak-asm/gen_bio.py` (`src/biofast.rs`). The core on FIFO k reads its jobs from FIFO k and writes
//! its results back into FIFO k; the host sets event bit k ("your turn") once it has taken a result, so a core
//! never reads its own result back, and sees a result arrive in the FIFO level (one register read covers all
//! four FIFOs).
//!
//! Jobs, after the round constants and `P` (lanes 0 and 1 of every block):
//! * a chain: `k` (1..=16) steps of `P | ADRS | x` (see `quazar_c12::hash::HashChain`): lanes 2..7 of the first
//!   block, then lane 4 of the blocks after it; lanes 0..2 of the last result come back;
//! * a block (first word 0): one permutation of a block whose lanes 0 and 1 are `P` and whose lanes 10..24 are
//!   the single-block padding (zeros, `0x80` in lane 16): lanes 2..9 in, lanes 0..3 back;
//! * a new `P` (first word 0xFFFFFFFF): 4 words, no result.
//!
//! Words are bit-interleaved (even bits, odd bits) and the lanes in `LC` are kept inverted by the core (lane
//! complementing): of the lanes the host sends, only lane 8 is one of them, and the host inverts it.
//!
//! The cores are claimed for one signature at a time ([`BioPool::new`]) and handed back after it (`Drop`), so
//! the BIO self-test and the panel's display and button cores can use them otherwise.

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use quazar_keccak_fast::interleaved::{deinterleave, interleave};
use std::time::{Duration, Instant};
use utralib::utra::bio_bdma;

mod code {
    include!("biofast.rs");
}

/// The lanes the worker keeps inverted (the same mask as the generator's `LC`).
pub const LC: [usize; 7] = [8, 13, 14, 17, 19, 20, 22];
/// A FIFO wait longer than this means the core stopped answering (a job takes well under 2 ms).
const TIMEOUT: Duration = Duration::from_millis(30);
const RELOAD_P: u32 = 0xFFFF_FFFF;

/// What a busy slot is waiting for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Idle,
    /// a chain result (6 words)
    Chain,
    /// a block result (8 words)
    Block,
}

pub struct BioPool {
    bio: Bio,
    _handles: Vec<CoreHandle>,
    csr: Vec<CoreCsr>,
    grant: ResourceGrant,
    /// the FIFO of each slot
    fifos: Vec<usize>,
    want: Vec<Want>,
    /// `P` the cores hold, as lanes 0 and 1
    p: Option<[u64; 2]>,
    pub failed: bool,
}

impl Drop for BioPool {
    fn drop(&mut self) {
        // nothing of the last jobs stays behind: one zero block per core overwrites both state buffers
        if !self.failed {
            self.scrub();
        }
        for &core in self.grant.cores.iter() {
            self.bio.de_init_core(core).ok();
        }
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

fn fifo_of(k: usize) -> Fifo {
    [Fifo::Fifo0, Fifo::Fifo1, Fifo::Fifo2, Fifo::Fifo3][k]
}

impl BioPool {
    /// Claim one core per FIFO in `fifos` (e.g. all four, or FIFO0 and FIFO1 when the panel's display and
    /// buttons hold the others), load the worker, send the round constants, and check one job on each core.
    pub fn new(fifos: &[usize]) -> Result<Self, String> {
        let mut fifos = fifos.to_vec();
        fifos.sort_unstable();
        fifos.dedup();
        let fifos = &fifos[..];
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "quazar-keccak".to_string(),
            cores: vec![CoreRequirement::Any; fifos.len()],
            fifos: fifos.iter().map(|&k| fifo_of(k)).collect(),
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let grant = bio.claim_resources(&spec).map_err(|e| format!("claim: {e:?}"))?;
        let config = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
        for (&core, &k) in grant.cores.iter().zip(fifos) {
            let prog = match k {
                0 => code::keccak_fifo0(),
                1 => code::keccak_fifo1(),
                2 => code::keccak_fifo2(),
                _ => code::keccak_fifo3(),
            };
            bio.init_core(core, prog, config).map_err(|e| format!("init {core:?}: {e:?}"))?;
        }
        let mut handles = Vec::new();
        let mut csr = Vec::new();
        for k in 0..4 {
            if fifos.contains(&k) {
                // safety: the handles live in this object as long as the CSRs derived from them
                let h = unsafe { bio.get_core_handle(fifo_of(k)) }.map_err(|e| format!("fifo {k}: {e:?}"))?.ok_or("fifo handle unavailable")?;
                csr.push(CoreCsr::from_handle(&h));
                handles.push(h);
            }
        }
        let n = fifos.len();
        let mut me = Self { bio, _handles: handles, csr, grant, fifos: fifos.to_vec(), want: vec![Want::Idle; n], p: None, failed: false };
        // Nothing left from an earlier claim (e.g. one that failed midway): no turn bit set and empty FIFOs, before
        // the cores start. A core started with a stale turn bit would read the leftovers as its round constants and
        // stay out of step with the host for good.
        me.csr[0].csr.wo(bio_bdma::SFR_EVENT_CLR, 0xF);
        for s in 0..n {
            while me.level(s) > 0 {
                let _ = me.read(s);
            }
        }
        me.bio.set_core_run_state(&me.grant, true);
        // the round constants and a first P
        let mut init = [0u32; 52];
        for (i, c) in quazar_keccak_fast::RC.iter().enumerate() {
            (init[2 * i], init[2 * i + 1]) = interleave(*c);
        }
        for s in 0..n {
            me.give(s, &init);
        }
        me.p = Some([0, 0]);
        // one known block on every core
        let mut st = [0u64; 25];
        for (i, l) in st[2..10].iter_mut().enumerate() {
            *l = (i as u64 + 3).wrapping_mul(0x0123_4567_89ab_cdef);
        }
        st[16] = 0x80 << 56;
        let mut want = st;
        quazar_keccak_fast::reference(&mut want);
        for s in 0..n {
            me.start_block(s, &st);
        }
        for s in 0..n {
            let t = Instant::now();
            while !me.done(me.levels(), s) {
                if t.elapsed() > TIMEOUT {
                    return Err(format!("BIO core on FIFO {}: no answer to the self-test", me.fifos[s]));
                }
            }
            let mut got = [0u64; 25];
            me.finish(s, &mut got);
            if me.failed || got[..4] != want[..4] {
                return Err(format!("BIO core on FIFO {}: wrong self-test result", me.fifos[s]));
            }
        }
        Ok(me)
    }

    pub fn slots(&self) -> usize {
        self.fifos.len()
    }

    fn level(&self, s: usize) -> u32 {
        (self.levels() >> (4 * self.fifos[s])) & 0xF
    }

    /// The four FIFO levels (one register read).
    pub fn levels(&self) -> u32 {
        self.csr[0].csr.r(bio_bdma::SFR_FLEVEL)
    }

    /// Whether the busy slot `s` has its result, from a `levels()` value.
    pub fn done(&self, levels: u32, s: usize) -> bool {
        let have = (levels >> (4 * self.fifos[s])) & 0xF;
        match self.want[s] {
            Want::Idle => false,
            Want::Chain => have >= 6,
            Want::Block => have >= 8,
        }
    }

    fn write(&mut self, s: usize, w: u32) {
        let r = [bio_bdma::SFR_TXF0, bio_bdma::SFR_TXF1, bio_bdma::SFR_TXF2, bio_bdma::SFR_TXF3][self.fifos[s]];
        self.csr[s].csr.wo(r, w);
    }

    fn read(&mut self, s: usize) -> u32 {
        let r = [bio_bdma::SFR_RXF0, bio_bdma::SFR_RXF1, bio_bdma::SFR_RXF2, bio_bdma::SFR_RXF3][self.fifos[s]];
        self.csr[s].csr.r(r)
    }

    /// Spin until `ok`, or mark the pool failed after TIMEOUT (the clock is a call to the timer service, ~20 us:
    /// read only once a wait really stalls).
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
                log::warn!("BIO pool: a FIFO wait timed out");
                self.failed = true;
                return false;
            }
        }
    }

    /// Give slot `s` its turn and these words. The result comes back through the same FIFO, so the level may only
    /// count the result once this returns: every word but the last goes in, the host waits until the core has read
    /// them (level 0), then sends the last one. The core reads a whole job before it computes, so while it waits
    /// for that last word it cannot answer, and the level stays 0 however long this thread is descheduled. (Waiting
    /// for level 0 after the last word instead raced with the result: a thread preempted for longer than one
    /// permutation, ~107 us, saw the result arrive first, timed out, and the BIO cores were dropped.)
    fn give(&mut self, s: usize, words: &[u32]) {
        if !self.spin(|me| me.level(s) == 0) {
            return;
        }
        let bit = 1u32 << self.fifos[s];
        self.csr[0].csr.wo(bio_bdma::SFR_EVENT_SET, bit);
        let (words, last) = words.split_at(words.len() - 1);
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
        if !self.spin(|me| me.level(s) == 0) {
            return;
        }
        self.write(s, last[0]);
    }

    /// The `P` the cores hold. Call with every slot idle.
    pub fn p(&self) -> Option<[u64; 2]> {
        self.p
    }

    /// Send every core a new `P` (lanes 0 and 1). Call with every slot idle.
    pub fn set_p(&mut self, p: [u64; 2]) {
        let (a, b) = (interleave(p[0]), interleave(p[1]));
        for s in 0..self.slots() {
            self.give(s, &[RELOAD_P, a.0, a.1, b.0, b.1]);
        }
        self.p = Some(p);
    }

    /// Whether a state can go to a core as a block job: its lanes 0 and 1 are the cores' `P`, and lanes 10..24
    /// are the padding of a single block (the 0x80 in lane 16, zeros elsewhere).
    pub fn takes_block(&self, st: &[u64; 25]) -> bool {
        self.p.is_some_and(|p| st[0] == p[0] && st[1] == p[1])
            && st[10..16].iter().all(|&l| l == 0)
            && st[16] == 0x80 << 56
            && st[17..].iter().all(|&l| l == 0)
    }

    /// A block job (see [`takes_block`](Self::takes_block)).
    pub fn start_block(&mut self, s: usize, st: &[u64; 25]) {
        let mut w = [0u32; 17];
        for (i, lane) in (2..10).enumerate() {
            let v = if LC.contains(&lane) { !st[lane] } else { st[lane] };
            (w[1 + 2 * i], w[2 + 2 * i]) = interleave(v);
        }
        self.give(s, &w);
        self.want[s] = Want::Block;
    }

    /// A chain job of 1..=16 steps: lanes 2..7 of the first block, lane 4 of the later ones.
    pub fn start_chain(&mut self, s: usize, first: &[u64; 25], next4: &[u64]) {
        let k = 1 + next4.len().min(15);
        let mut w = [0u32; 1 + 12 + 30];
        w[0] = k as u32;
        for (i, lane) in (2..8).enumerate() {
            (w[1 + 2 * i], w[2 + 2 * i]) = interleave(first[lane]);
        }
        for (j, l) in next4.iter().take(15).enumerate() {
            (w[13 + 2 * j], w[14 + 2 * j]) = interleave(*l);
        }
        self.give(s, &w[..13 + 2 * (k - 1)]);
        self.want[s] = Want::Chain;
    }

    /// The result of slot `s` (once `done`): lanes 0..3 of a block (into `out[..4]`) or lanes 0..2 of a chain's
    /// last block (into `out[..3]`).
    pub fn finish(&mut self, s: usize, out: &mut [u64; 25]) {
        let n = if self.want[s] == Want::Block { 8 } else { 6 };
        let mut w = [0u32; 8];
        let mut i = 0;
        while i < n {
            let mut have = 0;
            if !self.spin(|me| {
                have = me.level(s);
                have > 0
            }) {
                break;
            }
            for _ in 0..have.min((n - i) as u32) {
                w[i] = self.read(s);
                i += 1;
            }
        }
        for k in 0..n / 2 {
            out[k] = deinterleave(w[2 * k], w[2 * k + 1]);
        }
        self.want[s] = Want::Idle;
    }

    /// One zero block per core: both state buffers (and theta's scratch) are overwritten.
    fn scrub(&mut self) {
        let p = self.p.unwrap_or([0, 0]);
        let mut st = [0u64; 25];
        st[..2].copy_from_slice(&p);
        st[16] = 0x80 << 56;
        let mut out = [0u64; 25];
        for s in 0..self.slots() {
            if self.want[s] != Want::Idle {
                // a result nobody took: read it out first
                let _ = self.spin(|me| me.done(me.levels(), s));
                self.finish(s, &mut out);
            }
            self.start_block(s, &st);
        }
        for s in 0..self.slots() {
            let _ = self.spin(|me| me.done(me.levels(), s));
            self.finish(s, &mut out);
        }
    }
}
