//! The hashing pool: a batch of independent Keccak-f[1600] work (the states of `Permutation::permute_many_lanes`,
//! or the hash chains of `Permutation::chains`) handed out to whichever unit is free: the CPU (the assembly kernel
//! of `quazar-keccak-fast`, run in slices so it can look after the others in between), the combohash engine,
//! and the BIO cores (`biopool.rs`). A chain stays on the unit that starts it: only its first block and its
//! end move. Results are the same whichever unit does an item (every signature is verified again on the CPU
//! with the software Keccak before it leaves the device anyway).

use quazar_c12::hash::HashChain;
use quazar_c12::Permutation;
use quazar_c12::SoftKeccak;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(target_os = "xous")]
use std::time::{Duration, Instant};

/// A unit holding one job longer than this has stopped answering (a 16-step chain takes about 2 ms on a BIO core):
/// its job goes back to the queue and the unit is left out, instead of the batch waiting for it forever.
#[cfg(target_os = "xous")]
const UNIT_DEADLINE: Duration = Duration::from_millis(1000);
/// The clock is a call to the timer service (~20 us): look at it every this many loop passes, not every pass.
#[cfg(target_os = "xous")]
const CHECK_EVERY: u64 = 2048;
/// While the loop only waits for the engine or the BIO cores, hand the CPU to the other threads this often.
const WAIT_YIELD_EVERY: u64 = 64;
/// The combohash engine stopped answering: left out until the signature ends (`Keccak::release` clears it).
pub static ENGINE_DEAD: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "xous")]
use crate::biopool::BioPool;
#[cfg(target_os = "xous")]
use crate::hwkeccak::HwKeccak;

/// Round pairs the CPU runs before it looks at the other units again (4 measured best on the board).
#[cfg(target_arch = "riscv32")]
const SLICE: usize = 4;
/// Give the other threads (USB, the screen, the buttons) the CPU after this many CPU permutations.
const YIELD_EVERY: u64 = 16;

/// Diagnostics, read with STATS (0x45, answered on the USB thread): 0 batches, 1 us in batches, 2 CPU perms,
/// 3 engine perms, 4 BIO perms, 5 us claiming the BIO cores, 6 BIO pool failures, 7 single permutes (outside
/// batches), 8 pool loop passes (a heartbeat), 9 longest batch us, 10 signatures, 11 us of the last signature,
/// 12 BIO claims, 13 yields, 14 engine stalls, 15 BIO core stalls, 16 heap bytes now, 17 heap peak, 18 heap cap
pub static STATS: [AtomicU32; 20] = [const { AtomicU32::new(0) }; 20];

/// The process heap now (the device: Xous's heap is grown with IncreaseHeap and capped per process), into STATS.
pub fn heap_sample() {
    #[cfg(target_os = "xous")]
    if let Ok(r) = xous::increase_heap(0, xous::MemoryFlags::R | xous::MemoryFlags::W) {
        let n = r.len() as u32;
        STATS[16].store(n, Ordering::Relaxed);
        STATS[17].fetch_max(n, Ordering::Relaxed);
    }
}
pub fn stat(i: usize, v: u32) {
    STATS[i].fetch_add(v, Ordering::Relaxed);
}

/// The units a batch may use.
pub struct Units<'a> {
    /// the CPU's kernel: the assembly one (checked at start-up), else the software Keccak
    pub cpu: Option<CpuKernel>,
    #[cfg(target_os = "xous")]
    pub hw: Option<&'a mut HwKeccak>,
    #[cfg(target_os = "xous")]
    pub bio: Option<&'a mut BioPool>,
    #[cfg(not(target_os = "xous"))]
    pub _p: core::marker::PhantomData<&'a ()>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(not(target_arch = "riscv32"), allow(dead_code))]
pub enum CpuKernel {
    /// `quazar_keccak_fast::asm::core_slice_lc` (RISC-V only)
    Asm,
    /// RustCrypto `keccak` (`SoftKeccak`)
    Soft,
}

/// The work of one call.
pub enum Work<'w> {
    States(&'w mut [[u64; 25]], usize),
    Chains(&'w mut [HashChain]),
}

impl Work<'_> {
    fn len(&self) -> usize {
        match self {
            Work::States(s, _) => s.len(),
            Work::Chains(c) => c.len(),
        }
    }
}

#[cfg_attr(not(target_arch = "riscv32"), allow(dead_code))]
/// Lane 4 of step `j` of a chain: the prefix's bytes 32..36, then the hash address `start + j` (big-endian).
fn lane4(c: &HashChain, j: u32) -> u64 {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&c.prefix[32..36]);
    b[4..].copy_from_slice(&c.start.wrapping_add(j).to_be_bytes());
    u64::from_le_bytes(b)
}

/// The lanes the assembly kernel keeps inverted.
#[cfg(target_arch = "riscv32")]
use quazar_keccak_fast::asm::LC;

/// A job on the CPU: an interleaved state run in slices.
#[cfg(target_arch = "riscv32")]
struct CpuJob {
    item: usize,
    w: [u32; 50],
    scratch: [u32; 50],
    done: usize,
    /// chains: the step in hand, and the first block (interleaved, inverted lanes inverted) the later ones are
    /// made from
    step: u32,
    base: [u32; 50],
}

#[cfg(target_arch = "riscv32")]
fn to_cpu(st: &[u64; 25]) -> [u32; 50] {
    use quazar_keccak_fast::interleaved::interleave;
    let mut w = [0u32; 50];
    for i in 0..25 {
        let v = if LC.contains(&i) { !st[i] } else { st[i] };
        (w[i], w[25 + i]) = interleave(v);
    }
    w
}

#[cfg(target_arch = "riscv32")]
fn from_cpu(w: &[u32; 50], st: &mut [u64; 25], lanes: usize) {
    use quazar_keccak_fast::interleaved::deinterleave;
    for (i, l) in st.iter_mut().enumerate().take(lanes) {
        let v = deinterleave(w[i], w[25 + i]);
        *l = if LC.contains(&i) { !v } else { v };
    }
}

/// Run a batch. Returns false if it was cancelled midway (the results are then incomplete).
pub fn run(units: &mut Units, work: &mut Work, cancel: &AtomicBool, perms: &AtomicU32) -> bool {
    let n = work.len();
    if n == 0 {
        return true;
    }
    #[allow(unused_variables)]
    let lanes = match work {
        Work::States(_, l) => (*l).clamp(1, 25),
        Work::Chains(_) => 3,
    };
    let mut queue: VecDeque<usize> = (0..n).collect();
    let mut cancelled = false;

    // The BIO cores hold one P: the batch's, if every item has the same lanes 0 and 1 (a key's hashes do).
    #[cfg(target_os = "xous")]
    if let Some(bio) = units.bio.as_mut() {
        let p = match work {
            Work::Chains(c) => {
                let p0 = |c: &HashChain| [u64::from_le_bytes(c.prefix[..8].try_into().unwrap()), u64::from_le_bytes(c.prefix[8..16].try_into().unwrap())];
                let p = p0(&c[0]);
                c.iter().all(|x| p0(x) == p).then_some(p)
            }
            Work::States(s, l) => {
                let p = [s[0][0], s[0][1]];
                (*l <= 4 && s.iter().all(|x| x[0] == p[0] && x[1] == p[1])).then_some(p)
            }
        };
        if let Some(p) = p {
            if bio.p() != Some(p) {
                bio.set_p(p);
            }
        }
    }

    #[cfg(target_arch = "riscv32")]
    let mut cpu_job: Option<CpuJob> = None;
    #[cfg(target_os = "xous")]
    let mut eng: Option<(usize, u32)> = None; // (item, step)
    #[cfg(target_os = "xous")]
    let mut bio_busy: Vec<Option<usize>> = units.bio.as_ref().map(|b| vec![None; b.slots()]).unwrap_or_default();
    let mut iter: u64 = 0;
    let mut cpu_done: u64 = 0;
    // jobs are stamped with the time of the last clock check (a little early, so a deadline is never late)
    #[cfg(target_os = "xous")]
    let mut last_check = Instant::now();
    #[cfg(target_os = "xous")]
    let mut eng_since = last_check;
    #[cfg(target_os = "xous")]
    let mut bio_since = vec![last_check; bio_busy.len()];

    loop {
        iter += 1;
        if iter.is_multiple_of(256) {
            stat(8, 256);
        }
        if iter.is_multiple_of(64) && !cancelled && cancel.load(Ordering::Relaxed) {
            cancelled = true;
            queue.clear();
        }

        // ---- units that stopped answering
        #[cfg(target_os = "xous")]
        if iter.is_multiple_of(CHECK_EVERY) {
            let now = Instant::now();
            // This thread itself was away (other threads, other processes): the units' clocks start again, they
            // can't be blamed for time nobody was looking. Only a unit that still has no result after a deadline
            // of this loop actually running is left out.
            let away = now - last_check > UNIT_DEADLINE / 2;
            last_check = now;
            if away {
                eng_since = now;
                bio_since.iter_mut().for_each(|t| *t = now);
            }
            let eng_done = units.hw.as_ref().is_some_and(|hw| hw.is_done());
            if let Some((i, _)) = eng.filter(|_| !away && !eng_done) {
                if now - eng_since > UNIT_DEADLINE {
                    log::error!("combohash engine stopped answering: its work goes to the other units");
                    queue.push_front(i);
                    eng = None;
                    ENGINE_DEAD.store(true, Ordering::Relaxed);
                    stat(14, 1);
                }
            }
            if let Some(bio) = units.bio.as_mut() {
                let lv = bio.levels();
                for s in 0..bio_busy.len() {
                    if !away && bio_busy[s].is_some() && now - bio_since[s] > UNIT_DEADLINE && !bio.failed && !bio.done(lv, s) {
                        log::error!("BIO core in slot {s} stopped answering: the BIO cores are left out");
                        bio.failed = true;
                        stat(15, 1);
                    }
                }
            }
        }

        // ---- the engine
        #[cfg(target_os = "xous")]
        if let Some(hw) = units.hw.as_mut().filter(|_| !ENGINE_DEAD.load(Ordering::Relaxed)) {
            match eng {
                None => {
                    if let Some(i) = queue.pop_front() {
                        match work {
                            Work::States(s, _) => hw.start(&s[i]),
                            Work::Chains(c) => hw.start(&c[i].state(0)),
                        }
                        eng = Some((i, 0));
                        eng_since = last_check;
                    }
                }
                Some((i, step)) => {
                    if hw.is_done() {
                        perms.fetch_add(1, Ordering::Relaxed);
                        stat(3, 1);
                        match work {
                            Work::States(s, _) => {
                                hw.finish_lanes(&mut s[i], lanes);
                                eng = None;
                            }
                            Work::Chains(c) => {
                                if step + 1 < c[i].steps && !cancelled {
                                    hw.chain_next(lane4(&c[i], step + 1));
                                    eng = Some((i, step + 1));
                                } else {
                                    let mut t = [0u64; 25];
                                    hw.finish_lanes(&mut t, 3);
                                    c[i].x = HashChain::out(&t);
                                    eng = None;
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---- the BIO cores
        #[cfg(target_os = "xous")]
        if let Some(bio) = units.bio.as_mut() {
            if !bio.failed {
                let lv = bio.levels();
                for s in 0..bio_busy.len() {
                    if let Some(i) = bio_busy[s] {
                        if bio.done(lv, s) {
                            let mut t = [0u64; 25];
                            bio.finish(s, &mut t);
                            match work {
                                Work::States(st, _) => {
                                    st[i][..lanes.min(4)].copy_from_slice(&t[..lanes.min(4)]);
                                    perms.fetch_add(1, Ordering::Relaxed);
                                    stat(4, 1);
                                }
                                Work::Chains(c) => {
                                    c[i].x = HashChain::out(&t);
                                    perms.fetch_add(c[i].steps, Ordering::Relaxed);
                                    stat(4, c[i].steps);
                                }
                            }
                            bio_busy[s] = None;
                        }
                    }
                    if bio_busy[s].is_none() {
                        // only what a core can take: a chain under its P, or a block under its P
                        let take = queue.front().copied().filter(|&i| match work {
                            Work::States(st, _) => lanes <= 4 && bio.takes_block(&st[i]),
                            Work::Chains(c) => {
                                c[i].steps >= 1
                                    && c[i].steps <= 16
                                    && bio.p().is_some_and(|p| {
                                        p[0] == u64::from_le_bytes(c[i].prefix[..8].try_into().unwrap())
                                            && p[1] == u64::from_le_bytes(c[i].prefix[8..16].try_into().unwrap())
                                    })
                            }
                        });
                        if let Some(i) = take {
                            queue.pop_front();
                            match work {
                                Work::States(st, _) => bio.start_block(s, &st[i]),
                                Work::Chains(c) => {
                                    let mut next4 = [0u64; 15];
                                    for (j, v) in next4.iter_mut().enumerate().take(c[i].steps as usize - 1) {
                                        *v = lane4(&c[i], j as u32 + 1);
                                    }
                                    bio.start_chain(s, &c[i].state(0), &next4[..c[i].steps as usize - 1]);
                                }
                            }
                            bio_busy[s] = Some(i);
                            bio_since[s] = last_check;
                        }
                    }
                }
            }
            if bio.failed {
                // whatever the cores had goes back to the others
                for b in bio_busy.iter_mut() {
                    if let Some(i) = b.take() {
                        queue.push_front(i);
                    }
                }
            }
        }

        // ---- the CPU
        match units.cpu {
            #[cfg(target_arch = "riscv32")]
            Some(CpuKernel::Asm) => {
                if cpu_job.is_none() {
                    if let Some(i) = queue.pop_front() {
                        let (w, base) = match work {
                            Work::States(s, _) => (to_cpu(&s[i]), [0u32; 50]),
                            Work::Chains(c) => {
                                let w = to_cpu(&c[i].state(0));
                                (w, w)
                            }
                        };
                        cpu_job = Some(CpuJob { item: i, w, scratch: [0; 50], done: 0, step: 0, base });
                    }
                }
                if let Some(j) = cpu_job.as_mut() {
                    let k = SLICE.min(12 - j.done);
                    quazar_keccak_fast::asm::core_slice_lc(&mut j.w, &mut j.scratch, j.done, k);
                    j.done += k;
                    if j.done == 12 {
                        perms.fetch_add(1, Ordering::Relaxed);
                        stat(2, 1);
                        cpu_done += 1;
                        if cpu_done.is_multiple_of(YIELD_EVERY) {
                            stat(13, 1);
                            std::thread::yield_now();
                        }
                        match work {
                            Work::States(s, _) => {
                                from_cpu(&j.w, &mut s[j.item], lanes);
                                cpu_job = None;
                            }
                            Work::Chains(c) => {
                                let ch = &mut c[j.item];
                                if j.step + 1 < ch.steps && !cancelled {
                                    // the next block from this result, without converting x: lanes 0..4 and
                                    // 8..24 from the first block, lane 4 the next address, x into lanes 5..7
                                    let o = [j.w[0], j.w[25], j.w[1], j.w[26], (j.w[2] & 0xFF) | 0x100, j.w[27] & 0xFF];
                                    j.step += 1;
                                    j.w = j.base;
                                    (j.w[4], j.w[29]) = quazar_keccak_fast::interleaved::interleave(lane4(ch, j.step));
                                    (j.w[5], j.w[30], j.w[6], j.w[31], j.w[7], j.w[32]) = (o[0], o[1], o[2], o[3], o[4], o[5]);
                                    j.done = 0;
                                } else {
                                    let mut t = [0u64; 25];
                                    from_cpu(&j.w, &mut t, 3);
                                    ch.x = HashChain::out(&t);
                                    cpu_job = None;
                                }
                            }
                        }
                    }
                }
            }
            Some(_) => {
                // the software Keccak: a whole item at a time
                if let Some(i) = queue.pop_front() {
                    match work {
                        Work::States(s, _) => SoftKeccak.permute(&mut s[i]),
                        Work::Chains(c) => {
                            for j in 0..c[i].steps {
                                c[i].step(&mut SoftKeccak, j);
                            }
                            perms.fetch_add(c[i].steps.saturating_sub(1), Ordering::Relaxed);
                        }
                    }
                    perms.fetch_add(1, Ordering::Relaxed);
                    cpu_done += 1;
                    if cpu_done.is_multiple_of(YIELD_EVERY) {
                        std::thread::yield_now();
                    }
                }
            }
            None => {}
        }

        // ---- done?
        #[allow(unused_mut)]
        let mut busy = !queue.is_empty();
        #[cfg(target_arch = "riscv32")]
        {
            busy |= cpu_job.is_some();
        }
        #[cfg(target_os = "xous")]
        {
            busy |= eng.is_some() || bio_busy.iter().any(|b| b.is_some());
        }
        if !busy {
            return !cancelled;
        }
        // Nothing for the CPU to do but wait for the engine or the BIO cores: let the other threads (USB, the
        // screen, the buttons) run meanwhile. Without this, a unit that is slow to answer kept this loop spinning
        // without ever yielding, and the whole app froze on the approval or signing screen.
        #[allow(unused_mut)]
        let mut cpu_idle = queue.is_empty();
        #[cfg(target_arch = "riscv32")]
        {
            cpu_idle &= cpu_job.is_none();
        }
        if cpu_idle && iter.is_multiple_of(WAIT_YIELD_EVERY) {
            std::thread::yield_now();
        }
    }
}

/// One permutation on the CPU with `kernel`.
pub fn cpu_permute(kernel: CpuKernel, st: &mut [u64; 25]) {
    match kernel {
        #[cfg(target_arch = "riscv32")]
        CpuKernel::Asm => {
            let mut w = to_cpu(st);
            let mut scratch = [0u32; 50];
            quazar_keccak_fast::asm::core_slice_lc(&mut w, &mut scratch, 0, 12);
            from_cpu(&w, st, 25);
        }
        _ => SoftKeccak.permute(st),
    }
}

/// The assembly kernel against the software Keccak on a few states (inverted lanes and all): the CPU uses it only
/// if they agree.
pub fn cpu_kernel() -> CpuKernel {
    #[cfg(target_arch = "riscv32")]
    {
        let mut ok = true;
        for seed in 0..8u64 {
            let mut a: [u64; 25] = core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let mut b = a;
            SoftKeccak.permute(&mut a);
            let mut w = to_cpu(&b);
            let mut scratch = [0u32; 50];
            quazar_keccak_fast::asm::core_slice_lc(&mut w, &mut scratch, 0, 5);
            quazar_keccak_fast::asm::core_slice_lc(&mut w, &mut scratch, 5, 7);
            from_cpu(&w, &mut b, 25);
            ok &= a == b;
        }
        if ok {
            return CpuKernel::Asm;
        }
        log::error!("the assembly Keccak disagrees with the software one: using the software Keccak");
    }
    CpuKernel::Soft
}
