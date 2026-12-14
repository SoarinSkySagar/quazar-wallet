//! All four BIO cores on Keccak at once, two per FIFO pair (cores in slots 0 and 1 on FIFO0 -> FIFO1, slots 2
//! and 3 on FIFO2 -> FIFO3), running the shared hash worker of firmware/bio/keccak-asm/gen_bio.py. Two cores on one FIFO would
//! steal each other's words, so the host hands out turns with the BIO event bits: bit k (k = the core's
//! hardware number) lets core k read its next job or write its result, bit 4 + k says core k has a result.
//! The host gives one turn per FIFO direction at a time: an input turn only once the FIFO is empty (the
//! previous core has read all its words), an output turn only while it pops that result itself.

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use std::time::{Duration, Instant};
use utralib::utra::bio_bdma;

use crate::biokeccak::fast as code;

const TIMEOUT: Duration = Duration::from_millis(30);

pub struct BioQuad {
    bio: Bio,
    _handles: Vec<CoreHandle>,
    csr: Vec<CoreCsr>,
    grant: ResourceGrant,
    /// per slot: (hardware core number, FIFO pair)
    slots: Vec<(u32, usize)>,
    pub failed: bool,
    pub perms: [u64; 4],
    /// nanoseconds the host spent: waiting for an empty input FIFO, pushing a job, popping a result
    pub stats: [u64; 3],
    /// the v2 worker: bit-interleaved words
    il: bool,
    /// the chain worker: jobs start with their step count
    chain: bool,
    /// one FIFO per core (program 5): slot k uses FIFO k both ways; the result shows in the FIFO level
    own: bool,
}

impl Drop for BioQuad {
    fn drop(&mut self) {
        for &core in self.grant.cores.iter() {
            self.bio.de_init_core(core).ok();
        }
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

impl BioQuad {
    /// Claim the four cores and FIFOs, load the worker, send each core the round constants and `p` (lanes 0
    /// and 1 of every block), and check one job on every core.
    /// `prog`: 2 the v1 worker, 3 the v2 worker, 4 the v2 chain worker (k hash steps per job), 5 the chain worker
    /// with one FIFO per core, 6 the same with lane complementing.
    pub fn new(p: [u64; 2], prog: u8) -> Result<Self, String> {
        let v2 = prog >= 3;
        let own = prog >= 5;
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "bench-keccak-quad".to_string(),
            cores: vec![CoreRequirement::Any; 4],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1, Fifo::Fifo2, Fifo::Fifo3],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let grant = bio.claim_resources(&spec).map_err(|e| format!("claim: {e:?}"))?;
        let config = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
        let mut slots = Vec::new();
        for (i, &core) in grant.cores.iter().enumerate() {
            let pair = if own { i } else { i / 2 };
            let prog = match (prog, pair) {
                (6, 0) => code::chain_lc_0(),
                (6, 1) => code::chain_lc_1(),
                (6, 2) => code::chain_lc_2(),
                (6, _) => code::chain_lc_3(),
                (5, 0) => code::chain_own_0(),
                (5, 1) => code::chain_own_1(),
                (5, 2) => code::chain_own_2(),
                (5, _) => code::chain_own_3(),
                (2, 0) => code::shared_keccak_a(),
                (2, _) => code::shared_keccak_b(),
                (3, 0) => code::v2_shared_a(),
                (3, _) => code::v2_shared_b(),
                (_, 0) => code::chain_shared_a(),
                (_, _) => code::chain_shared_b(),
            };
            bio.init_core(core, prog, config).map_err(|e| format!("init {core:?}: {e:?}"))?;
            slots.push((core as u32, pair));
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
        let mut me = Self { bio, _handles: handles, csr, grant, slots, failed: false, perms: [0; 4], stats: [0; 3], il: v2, chain: prog >= 4, own };
        // nothing left over from an earlier program
        me.csr[0].csr.wo(bio_bdma::SFR_EVENT_CLR, 0xFF_FFFF);
        for pair in 0..if me.own { 4 } else { 2 } {
            while me.rx_level(pair) > 0 {
                let _ = me.read_rx(pair);
            }
        }
        let mut init = [0u32; 52];
        for (i, c) in quazar_keccak_fast::RC.iter().enumerate() {
            (init[2 * i], init[2 * i + 1]) = me.split(*c);
        }
        (init[48], init[49]) = me.split(p[0]);
        (init[50], init[51]) = me.split(p[1]);
        for s in 0..4 {
            me.give(s, &init);
        }
        // one known job on every core
        let lanes: [u64; 6] = core::array::from_fn(|i| (i as u64 + 3) * 0x0123_4567_89ab_cdef);
        let mut st = [0u64; 25];
        st[..2].copy_from_slice(&p);
        st[2..8].copy_from_slice(&lanes);
        st[16] = 0x80 << 56;
        quazar_keccak_fast::reference(&mut st);
        for s in 0..4 {
            if me.chain {
                let mut w = [0u32; 13];
                w[0] = 1;
                for (i, l) in lanes.iter().enumerate() {
                    (w[1 + 2 * i], w[2 + 2 * i]) = me.split(*l);
                }
                me.give(s, &w);
            } else {
                me.start(s, &lanes);
            }
        }
        for s in 0..4 {
            let t = Instant::now();
            while !me.done_in(me.status(), s) {
                if t.elapsed() > TIMEOUT {
                    return Err(format!("BIO core in slot {s} ({:?}): no answer to the self-test", me.grant.cores[s]));
                }
            }
            if me.finish(s) != [st[0], st[1], st[2]] || me.failed {
                return Err(format!("BIO core in slot {s}: wrong self-test result"));
            }
        }
        me.perms = [0; 4];
        log::info!("BIO quad: cores {:?}", me.grant.cores);
        Ok(me)
    }

    fn level(&self, f: usize) -> u32 {
        (self.csr[0].csr.r(bio_bdma::SFR_FLEVEL) >> (4 * f)) & 0xF
    }

    fn tx_level(&self, pair: usize) -> u32 {
        if self.own {
            return self.level(pair);
        }
        if pair == 0 {
            self.csr[0].csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL0)
        } else {
            self.csr[2].csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL2)
        }
    }

    fn rx_level(&self, pair: usize) -> u32 {
        if self.own {
            return self.level(pair);
        }
        if pair == 0 {
            self.csr[1].csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1)
        } else {
            self.csr[3].csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL3)
        }
    }

    fn write_tx(&mut self, pair: usize, w: u32) {
        if self.own {
            let r = [bio_bdma::SFR_TXF0, bio_bdma::SFR_TXF1, bio_bdma::SFR_TXF2, bio_bdma::SFR_TXF3][pair];
            self.csr[pair].csr.wo(r, w);
            return;
        }
        if pair == 0 {
            self.csr[0].csr.wo(bio_bdma::SFR_TXF0, w);
        } else {
            self.csr[2].csr.wo(bio_bdma::SFR_TXF2, w);
        }
    }

    fn read_rx(&mut self, pair: usize) -> u32 {
        if self.own {
            let r = [bio_bdma::SFR_RXF0, bio_bdma::SFR_RXF1, bio_bdma::SFR_RXF2, bio_bdma::SFR_RXF3][pair];
            return self.csr[pair].csr.r(r);
        }
        if pair == 0 {
            self.csr[1].csr.r(bio_bdma::SFR_RXF1)
        } else {
            self.csr[3].csr.r(bio_bdma::SFR_RXF3)
        }
    }

    /// Nanoseconds per access: (event status read, FIFO level read, event set write), over n each.
    pub fn probe(&mut self, n: u32) -> [u64; 3] {
        let mut out = [0u64; 3];
        let t = Instant::now();
        let mut x = 0u32;
        for _ in 0..n {
            x ^= self.events();
        }
        out[0] = t.elapsed().as_nanos() as u64 / n as u64;
        let t = Instant::now();
        for _ in 0..n {
            x ^= self.tx_level(0);
        }
        out[1] = t.elapsed().as_nanos() as u64 / n as u64;
        let t = Instant::now();
        for _ in 0..n {
            self.csr[0].csr.wo(bio_bdma::SFR_EVENT_SET, 1 << 20); // a bit no core waits on
        }
        out[2] = t.elapsed().as_nanos() as u64 / n as u64;
        self.csr[0].csr.wo(bio_bdma::SFR_EVENT_CLR, 1 << 20);
        core::hint::black_box(x);
        out
    }

    /// The event bits (one read covers every core).
    pub fn events(&self) -> u32 {
        self.csr[0].csr.r(bio_bdma::SFR_EVENT_STATUS)
    }

    /// What says which cores have a result: the FIFO levels (one FIFO per core) or the event bits.
    pub fn status(&self) -> u32 {
        if self.own {
            self.csr[0].csr.r(bio_bdma::SFR_FLEVEL)
        } else {
            self.events()
        }
    }

    /// Whether the core in `slot` has a result, from a `status()` value.
    pub fn done_in(&self, status: u32, slot: usize) -> bool {
        if self.own {
            (status >> (4 * self.slots[slot].1)) & 0xF >= 6
        } else {
            status & (1 << (4 + self.slots[slot].0)) != 0
        }
    }

    fn turn(&mut self, slot: usize) {
        let bit = if self.own { 1u32 << self.slots[slot].1 } else { 1u32 << self.slots[slot].0 };
        self.csr[0].csr.wo(bio_bdma::SFR_EVENT_SET, bit);
    }

    fn spin(&mut self, mut ok: impl FnMut(&Self) -> bool) -> bool {
        if self.failed {
            return false;
        }
        // the clock is a call to the timer service (~20 us): read it only once a wait really stalls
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

    /// Give the core in `slot` its turn and these words (once the FIFO is empty: the previous reader is done).
    fn give(&mut self, slot: usize, words: &[u32]) {
        let pair = self.slots[slot].1;
        if !self.spin(|s| s.tx_level(pair) == 0) {
            return;
        }
        self.turn(slot);
        let mut i = 0;
        while i < words.len() {
            let mut room = 0;
            if !self.spin(|s| {
                room = 8u32.saturating_sub(s.tx_level(pair));
                room > 0
            }) {
                return;
            }
            for _ in 0..room.min((words.len() - i) as u32) {
                self.write_tx(pair, words[i]);
                i += 1;
            }
        }
        if self.own {
            // the core's result comes back in this FIFO: the job must be read out of it before the level counts
            let _ = self.spin(|s| s.tx_level(pair) == 0);
        }
    }

    fn split(&self, l: u64) -> (u32, u32) {
        if self.il {
            quazar_keccak_fast::interleaved::interleave(l)
        } else {
            (l as u32, (l >> 32) as u32)
        }
    }

    /// A chain job of `k` steps (1..=16): lanes 2..7 of the first block, then lane 4 of each later block.
    pub fn start_chain(&mut self, slot: usize, lanes: &[u64; 6], next4: &[u64]) {
        let mut w = [0u32; 1 + 12 + 30];
        let k = 1 + next4.len().min(15);
        w[0] = k as u32;
        for (i, l) in lanes.iter().enumerate() {
            (w[1 + 2 * i], w[2 + 2 * i]) = self.split(*l);
        }
        for (j, l) in next4.iter().take(15).enumerate() {
            (w[13 + 2 * j], w[14 + 2 * j]) = self.split(*l);
        }
        self.give(slot, &w[..13 + 2 * (k - 1)]);
    }

    /// A job: lanes 2..7 of a block.
    pub fn start(&mut self, slot: usize, lanes: &[u64; 6]) {
        let mut w = [0u32; 12];
        for (i, l) in lanes.iter().enumerate() {
            (w[2 * i], w[2 * i + 1]) = self.split(*l);
        }
        self.give(slot, &w);
    }

    /// The result of the core in `slot` (call once `done_in` says so): lanes 0..3.
    pub fn finish(&mut self, slot: usize) -> [u64; 3] {
        let pair = self.slots[slot].1;
        if !self.own {
            self.turn(slot);
        }
        let mut w = [0u32; 6];
        let mut i = 0;
        while i < 6 {
            let mut have = 0;
            if !self.spin(|s| {
                have = s.rx_level(pair);
                have > 0
            }) {
                break;
            }
            for _ in 0..have.min((6 - i) as u32) {
                w[i] = self.read_rx(pair);
                i += 1;
            }
        }
        self.perms[slot] += 1;
        if self.il {
            core::array::from_fn(|i| quazar_keccak_fast::interleaved::deinterleave(w[2 * i], w[2 * i + 1]))
        } else {
            core::array::from_fn(|i| w[2 * i] as u64 | (w[2 * i + 1] as u64) << 32)
        }
    }
}
