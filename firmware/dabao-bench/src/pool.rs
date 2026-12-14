//! A pool of compute units hashing at once: the CPU, the combohash engine and two BIO cores. Independent
//! chains of work are handed to whichever unit is idle; the CPU works on one itself and polls the others between
//! its own steps. Two workloads: `Raw` (a Keccak-f[1600] permutation of a whole state) and `Hash` (the shape
//! of a leanSPHINCS hash: one block, three lanes read back, so the engine and the CPU can skip most of the
//! transfer and conversion work).

use crate::biokeccak::BioKeccak;
use crate::bioquad::BioQuad;
use crate::hwkeccak::HwKeccak;
use quazar_keccak_fast::interleaved::{deinterleave, interleave};
use quazar_keccak_fast::{asm, hashshape, reference, VARIANTS};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const CHAINS: usize = 12;
pub const P: [u8; 18] = [0x5a; 18];

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub cpu: bool,
    pub engine: bool,
    pub bio: [bool; 2],
    /// true: the hash-shaped workload; false: whole-state permutations
    pub hash: bool,
    /// CPU variant: an index into `VARIANTS`; in the hash workload the last one (assembly) uses the shaped conversion
    pub cpu_variant: usize,
    /// hash workload: the engine driver writes and reads only what changes
    pub engine_partial: bool,
    /// the assembly CPU variant runs a permutation in slices of this many round pairs (1..=12), polling the other
    /// units between them
    pub quantum: usize,
    /// the BIO cores run the hash-shaped worker (12 words in, 6 out)
    pub bio_hash: bool,
    /// this many of the four BIO cores run the shared hash worker (0: not used)
    pub quad: usize,
    /// shared cores with the chain worker: hash steps per job (0: one block per job)
    pub chain: usize,
    /// hash steps per job on the CPU (assembly variant) and on the engine (partial driver): 0 or 1 one block per job
    pub cpu_chain: usize,
    pub engine_chain: usize,
    /// hash workload: the CPU runs the lane-complemented assembly kernel
    pub cpu_lc: bool,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Counts {
    pub total: u64,
    pub cpu: u64,
    pub engine: u64,
    pub bio: [u64; 2],
    pub elapsed_us: u64,
}

#[derive(Clone)]
struct Chain {
    st: [u64; 25],
    x: [u8; 18],
    steps: u64,
}

fn chains() -> Vec<Chain> {
    (0..CHAINS)
        .map(|i| Chain { st: core::array::from_fn(|k| (k as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i as u64 + 1)), x: [i as u8 + 1; 18], steps: 0 })
        .collect()
}

pub struct Units<'a> {
    pub hw: Option<&'a mut HwKeccak>,
    pub bio: [Option<&'a mut BioKeccak>; 2],
    pub quad: Option<&'a mut BioQuad>,
}

/// A permutation on the assembly core, run in slices.
struct CpuJob {
    chain: usize,
    w: [u32; 50],
    scratch: [u32; 50],
    done: usize,
    /// chain jobs: steps finished, steps in the job, the counter of the block in hand, lanes 2 and 3
    steps: u64,
    len: u64,
    ctr: u32,
    l23: [u32; 4],
}

fn start_job(cfg: &Config, tpl: &hashshape::Template, i: usize, c: &Chain) -> CpuJob {
    let w = if cfg.hash {
        tpl.block(&P, c.steps as u32, &c.x)
    } else {
        let mut w = [0u32; 50];
        for k in 0..25 {
            (w[k], w[25 + k]) = interleave(c.st[k]);
        }
        w
    };
    let l23 = hashshape::Template::lanes23(&w);
    CpuJob { chain: i, w, scratch: [0; 50], done: 0, steps: 0, len: if cfg.hash { cfg.cpu_chain.max(1) as u64 } else { 1 }, ctr: c.steps as u32, l23 }
}

fn finish_job(cfg: &Config, j: &CpuJob, c: &mut Chain) {
    if cfg.hash {
        c.x = hashshape::Template::next_x(&j.w);
    } else {
        for k in 0..25 {
            c.st[k] = deinterleave(j.w[k], j.w[25 + k]);
        }
    }
}

fn cpu_step(cfg: &Config, c: &mut Chain) {
    let f = VARIANTS[cfg.cpu_variant].f;
    if cfg.hash {
        if cfg.cpu_variant + 1 == VARIANTS.len() {
            hashshape::step_asm(&P, c.steps as u32, &mut c.x);
        } else {
            hashshape::step_with(f, &P, c.steps as u32, &mut c.x);
        }
    } else {
        f(&mut c.st);
    }
}

/// Run the pool for `budget`: the chains after the run, and the counts.
fn run(cfg: &Config, units: &mut Units, budget: Duration) -> Result<(Vec<Chain>, Counts), &'static str> {
    if cfg.engine && units.hw.is_none() {
        return Err("no engine");
    }
    for k in 0..2 {
        if cfg.bio[k] && units.bio[k].is_none() {
            return Err("no BIO core");
        }
    }
    if cfg.bio_hash && !cfg.hash {
        return Err("the hash BIO worker only runs hash-shaped blocks");
    }
    if cfg.quad > 0 && (units.quad.is_none() || !cfg.hash) {
        return Err("the shared BIO worker needs its cores and hash-shaped blocks");
    }
    // slots in use, spread over the two FIFO pairs
    let qslots: &[usize] = &[0, 2, 1, 3][..cfg.quad.min(4)];
    let mut q_busy: [Option<usize>; 4] = [None; 4];
    if !(cfg.cpu || cfg.engine || cfg.bio[0] || cfg.bio[1] || cfg.quad > 0) {
        return Err("no unit selected");
    }
    let mut ch = chains();
    let mut ready: VecDeque<usize> = (0..CHAINS).collect();
    let mut counts = Counts::default();
    let mut eng_busy: Option<usize> = None;
    let (mut eng_steps, mut eng_len) = (0u64, 1u64);
    let mut bio_busy: [Option<usize>; 2] = [None, None];
    let hash_partial = cfg.hash && cfg.engine_partial;
    if cfg.engine && hash_partial {
        let lanes = hashshape::block_lanes(&P, 0, &ch[0].x);
        units.hw.as_mut().unwrap().load_block(&lanes);
    }
    let asm_cpu = cfg.cpu && cfg.cpu_variant + 1 == VARIANTS.len();
    let lc = cfg.cpu_lc && cfg.hash;
    let tpl = if lc { hashshape::Template::new_lc(&P) } else { hashshape::Template::new(&P) };
    let mut job: Option<CpuJob> = None;
    let quantum = cfg.quantum.clamp(1, 12);
    let start = Instant::now();
    let mut iter = 0u32;
    let mut over = false;
    while !over || eng_busy.is_some() || bio_busy.iter().any(|b| b.is_some()) || q_busy.iter().any(|b| b.is_some()) {
        // hand work to the idle units
        if !over {
            if cfg.engine && eng_busy.is_none() {
                if let Some(i) = ready.pop_front() {
                    let hw = units.hw.as_mut().unwrap();
                    if cfg.hash {
                        let lanes = hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x);
                        if hash_partial {
                            hw.start_block(&lanes);
                            eng_steps = 0;
                            eng_len = cfg.engine_chain.max(1) as u64;
                        } else {
                            let mut s = [0u64; 25];
                            s[..17].copy_from_slice(&lanes);
                            hw.start(&s);
                        }
                    } else {
                        hw.start(&ch[i].st);
                    }
                    eng_busy = Some(i);
                }
            }
            for k in 0..2 {
                if cfg.bio[k] && bio_busy[k].is_none() {
                    if let Some(i) = ready.pop_front() {
                        let b = units.bio[k].as_mut().unwrap();
                        if cfg.hash && cfg.bio_hash {
                            let l = hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x);
                            b.start_hash(&[l[2], l[3], l[4], l[5], l[6], l[7]]);
                        } else if cfg.hash {
                            b.start_block(&hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x));
                        } else {
                            b.start(&ch[i].st);
                        }
                        bio_busy[k] = Some(i);
                    }
                }
            }
            if let Some(q) = units.quad.as_mut() {
                for &s in qslots {
                    if q_busy[s].is_none() {
                        if let Some(i) = ready.pop_front() {
                            let l = hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x);
                            if cfg.chain > 0 {
                                // lane 4 of the later blocks: bytes 36..40 hold the step counter, big-endian
                                let k = cfg.chain.min(16);
                                let mut next4 = [0u64; 15];
                                for (j, v) in next4.iter_mut().enumerate().take(k - 1) {
                                    let ctr = (ch[i].steps as u32).wrapping_add(1 + j as u32);
                                    *v = (l[4] & 0xFFFF_FFFF) | (ctr.swap_bytes() as u64) << 32;
                                }
                                q.start_chain(s, &[l[2], l[3], l[4], l[5], l[6], l[7]], &next4[..k - 1]);
                            } else {
                                q.start(s, &[l[2], l[3], l[4], l[5], l[6], l[7]]);
                            }
                            q_busy[s] = Some(i);
                        }
                    }
                }
            }
            // the CPU takes a chain of its own
            if cfg.cpu && asm_cpu {
                if job.is_none() {
                    if let Some(i) = ready.pop_front() {
                        job = Some(start_job(cfg, &tpl, i, &ch[i]));
                    }
                }
                if let Some(j) = job.as_mut() {
                    let n = quantum.min(12 - j.done);
                    if lc {
                        asm::core_slice_lc(&mut j.w, &mut j.scratch, j.done, n);
                    } else {
                        asm::core_slice(&mut j.w, &mut j.scratch, j.done, n);
                    }
                    j.done += n;
                    if j.done == 12 {
                        j.steps += 1;
                        counts.cpu += 1;
                        if j.steps < j.len {
                            // the next block of the chain, from this result, without converting x
                            j.ctr = j.ctr.wrapping_add(1);
                            tpl.chain_next(&mut j.w, &j.l23, hashshape::Template::lane4(j.ctr));
                            j.done = 0;
                        } else {
                            let i = j.chain;
                            finish_job(cfg, j, &mut ch[i]);
                            ch[i].steps += j.steps;
                            ready.push_back(i);
                            job = None;
                        }
                    }
                }
            } else if cfg.cpu {
                if let Some(i) = ready.pop_front() {
                    cpu_step(cfg, &mut ch[i]);
                    ch[i].steps += 1;
                    counts.cpu += 1;
                    ready.push_back(i);
                }
            }
        } else if let Some(j) = job.take() {
            // the run is over: finish the permutation in hand (its chain is not in the queue)
            let mut j = j;
            let n = 12 - j.done;
            if n > 0 {
                if lc {
                        asm::core_slice_lc(&mut j.w, &mut j.scratch, j.done, n);
                    } else {
                        asm::core_slice(&mut j.w, &mut j.scratch, j.done, n);
                    }
            }
            let i = j.chain;
            finish_job(cfg, &j, &mut ch[i]);
            ch[i].steps += j.steps + 1;
            counts.cpu += 1;
            ready.push_back(i);
        }
        // collect what has finished
        if let Some(i) = eng_busy {
            let hw = units.hw.as_mut().unwrap();
            if hw.is_done() && hash_partial && eng_steps + 1 < eng_len && !over {
                // the next block of the chain, straight from the engine's output
                eng_steps += 1;
                counts.engine += 1;
                hw.chain_next(hashshape::Template::lane4((ch[i].steps + eng_steps) as u32));
            } else if hw.is_done() {
                if cfg.hash {
                    if hash_partial {
                        ch[i].steps += eng_steps;
                        ch[i].x = hashshape::first18(&hw.finish_block());
                    } else {
                        let mut s = [0u64; 25];
                        hw.finish(&mut s);
                        ch[i].x = hashshape::first18(&[s[0], s[1], s[2]]);
                    }
                } else {
                    hw.finish_after_done(&mut ch[i].st);
                }
                ch[i].steps += 1;
                counts.engine += 1;
                eng_busy = None;
                ready.push_back(i);
            }
        }
        for k in 0..2 {
            if let Some(i) = bio_busy[k] {
                let b = units.bio[k].as_mut().unwrap();
                if b.ready() {
                    if cfg.hash && cfg.bio_hash {
                        ch[i].x = hashshape::first18(&b.finish_hash());
                    } else if cfg.hash {
                        ch[i].x = hashshape::first18(&b.finish_block());
                    } else {
                        b.finish(&mut ch[i].st);
                    }
                    ch[i].steps += 1;
                    counts.bio[k] += 1;
                    bio_busy[k] = None;
                    ready.push_back(i);
                }
            }
        }
        if let Some(q) = units.quad.as_mut() {
            if q_busy.iter().any(|b| b.is_some()) {
                let ev = q.status();
                for &s in qslots {
                    if let Some(i) = q_busy[s] {
                        if q.done_in(ev, s) {
                            let n = if cfg.chain > 0 { cfg.chain.min(16) as u64 } else { 1 };
                            ch[i].x = hashshape::first18(&q.finish(s));
                            ch[i].steps += n;
                            counts.bio[s / 2] += n;
                            q_busy[s] = None;
                            ready.push_back(i);
                        }
                    }
                }
            }
            if q.failed {
                return Err("a shared BIO core stopped answering");
            }
        }
        iter += 1;
        // the clock is a call to the timer service (~20 us): not too often
        if iter % 256 == 0 {
            let e = start.elapsed();
            if !over && e >= budget {
                over = true;
            }
            // a unit that never finishes must not hang the board
            if e >= budget + Duration::from_millis(300) {
                return Err(if eng_busy.is_some() { "the engine stopped answering" } else { "a BIO core stopped answering" });
            }
        }
        for k in 0..2 {
            if units.bio[k].as_ref().is_some_and(|b| b.failed) {
                return Err(if k == 0 { "BIO core A stopped answering" } else { "BIO core B stopped answering" });
            }
        }
    }
    counts.elapsed_us = start.elapsed().as_micros() as u64;
    counts.total = counts.cpu + counts.engine + counts.bio[0] + counts.bio[1];
    Ok((ch, counts))
}

/// Run the pool, after checking its results against the reference on a short run.
pub fn bench(cfg: &Config, units: &mut Units, budget: Duration) -> Result<(bool, Counts), &'static str> {
    let (chs, _) = run(cfg, units, Duration::from_millis(120))?;
    let init = chains();
    let mut ok = true;
    for (c, i) in chs.iter().zip(init.iter()).take(4) {
        if cfg.hash {
            ok &= c.x == hashshape::chain_reference(&P, 0, &i.x, c.steps);
        } else {
            let mut s = i.st;
            for _ in 0..c.steps {
                reference(&mut s);
            }
            ok &= c.st == s;
        }
    }
    let (_, counts) = run(cfg, units, budget)?;
    Ok((ok, counts))
}
