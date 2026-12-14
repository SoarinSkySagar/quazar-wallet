//! The 14 us configuration: the CPU, the combohash engine and the four BIO cores hash at the same time, each running
//! whole chains of hash steps of the shape of a leanSPHINCS WOTS chain (`P | ADRS | x`, one Keccak block each, the
//! first 18 bytes of the result being the next `x`). Independent chains wait in a queue; whichever unit is idle takes
//! the next one and keeps it for 16 steps, so only the first block and the end of a chain move.
//!
//! * the CPU runs the interleaved assembly kernel with lane complementing (`asm::core_slice_lc`) in slices of four
//!   round pairs, looking after the other units in between, and builds each next block in place;
//! * the engine's message segment keeps the block (the engine does not write it): a step rewrites lanes 4..7 and
//!   restarts it, so only 3 lanes are read back, once, at the end of the chain;
//! * each BIO core runs a worker that builds its own next block (`biochain.rs`).

use crate::biochain::BioChain;
use crate::hwkeccak::HwKeccak;
use quazar_keccak_fast::{asm, hashshape};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Independent chains in flight.
pub const CHAINS: usize = 12;
/// Hash steps per job (the BIO workers take 1..=16).
pub const STEPS: u64 = 16;
/// `P`: lanes 0 and 1 of every block.
pub const P: [u8; 18] = [0x5a; 18];
/// Round pairs the CPU runs before it looks at the other units again.
const SLICE: usize = 4;

#[derive(Default, Clone, Copy, Debug)]
pub struct Counts {
    pub total: u64,
    pub cpu: u64,
    pub engine: u64,
    pub bio: [u64; BioChain::CORES],
    pub elapsed_us: u64,
}

#[derive(Clone)]
struct Chain {
    x: [u8; 18],
    /// hash steps done: the address counter of the next step
    steps: u64,
}

fn chains() -> Vec<Chain> {
    (0..CHAINS).map(|i| Chain { x: [i as u8 + 1; 18], steps: 0 }).collect()
}

/// Lane 4 of step `j` of a job that starts at `c.steps`.
fn lane4(c: &Chain, j: u64) -> u64 {
    hashshape::Template::lane4((c.steps + j) as u32)
}

/// A chain job on the CPU: an interleaved state run in slices.
struct CpuJob {
    chain: usize,
    w: [u32; 50],
    scratch: [u32; 50],
    done: usize,
    step: u64,
    l23: [u32; 4],
}

/// Run the pool for `budget`: the chains after the run, and the counts.
fn run(hw: &mut HwKeccak, bio: &mut BioChain, budget: Duration) -> Result<(Vec<Chain>, Counts), &'static str> {
    let mut ch = chains();
    let mut ready: VecDeque<usize> = (0..CHAINS).collect();
    let mut counts = Counts::default();
    let tpl = hashshape::Template::new_lc(&P);
    // the engine's message segment holds a block of this shape from the start
    hw.load_block(&hashshape::block_lanes(&P, 0, &ch[0].x));
    let mut cpu: Option<CpuJob> = None;
    let mut eng: Option<(usize, u64)> = None;
    let mut busy: [Option<usize>; BioChain::CORES] = [None; BioChain::CORES];
    let start = Instant::now();
    let mut over = false;
    let mut iter = 0u64;
    while !over || cpu.is_some() || eng.is_some() || busy.iter().any(|b| b.is_some()) {
        // ---- the engine
        match eng {
            None if !over => {
                if let Some(i) = ready.pop_front() {
                    hw.start_block(&hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x));
                    eng = Some((i, 0));
                }
            }
            Some((i, step)) if hw.is_done() => {
                counts.engine += 1;
                if step + 1 < STEPS {
                    hw.chain_next(lane4(&ch[i], step + 1));
                    eng = Some((i, step + 1));
                } else {
                    ch[i].x = hashshape::first18(&hw.finish_block());
                    ch[i].steps += STEPS;
                    ready.push_back(i);
                    eng = None;
                }
            }
            _ => {}
        }
        // ---- the BIO cores
        let levels = bio.levels();
        for s in 0..BioChain::CORES {
            if let Some(i) = busy[s] {
                if bio.done(levels, s) {
                    ch[i].x = hashshape::first18(&bio.finish(s));
                    ch[i].steps += STEPS;
                    counts.bio[s] += STEPS;
                    ready.push_back(i);
                    busy[s] = None;
                }
            }
            if busy[s].is_none() && !over {
                if let Some(i) = ready.pop_front() {
                    let l = hashshape::block_lanes(&P, ch[i].steps as u32, &ch[i].x);
                    let mut next4 = [0u64; 15];
                    for (j, v) in next4.iter_mut().enumerate() {
                        *v = lane4(&ch[i], j as u64 + 1);
                    }
                    bio.start_chain(s, &[l[2], l[3], l[4], l[5], l[6], l[7]], &next4);
                    busy[s] = Some(i);
                }
            }
        }
        if bio.failed {
            return Err("a BIO core stopped answering");
        }
        // ---- the CPU
        if cpu.is_none() && !over {
            if let Some(i) = ready.pop_front() {
                let w = tpl.block(&P, ch[i].steps as u32, &ch[i].x);
                cpu = Some(CpuJob { chain: i, scratch: [0; 50], done: 0, step: 0, l23: hashshape::Template::lanes23(&w), w });
            }
        }
        if let Some(j) = cpu.as_mut() {
            let n = SLICE.min(12 - j.done);
            asm::core_slice_lc(&mut j.w, &mut j.scratch, j.done, n);
            j.done += n;
            if j.done == 12 {
                counts.cpu += 1;
                let c = &mut ch[j.chain];
                if j.step + 1 < STEPS {
                    j.step += 1;
                    tpl.chain_next(&mut j.w, &j.l23, lane4(c, j.step));
                    j.done = 0;
                } else {
                    c.x = hashshape::Template::next_x(&j.w);
                    c.steps += STEPS;
                    ready.push_back(j.chain);
                    cpu = None;
                }
            }
        }
        // the clock is a call to the timer service (about 20 us): not on every pass
        iter += 1;
        if iter % 256 == 0 {
            let e = start.elapsed();
            over = e >= budget;
            if e >= budget + Duration::from_millis(500) {
                return Err("a unit stopped answering");
            }
        }
    }
    counts.elapsed_us = start.elapsed().as_micros() as u64;
    counts.total = counts.cpu + counts.engine + counts.bio.iter().sum::<u64>();
    Ok((ch, counts))
}

/// Run the pool, after checking its results against the reference on a short run: (all chains right, the counts).
pub fn bench(hw: &mut HwKeccak, bio: &mut BioChain, budget: Duration) -> Result<(bool, Counts), &'static str> {
    let (chs, _) = run(hw, bio, Duration::from_millis(120))?;
    let init = chains();
    let ok = chs.iter().zip(init.iter()).all(|(c, i)| c.x == hashshape::chain_reference(&P, 0, &i.x, c.steps));
    let (_, counts) = run(hw, bio, budget)?;
    Ok((ok, counts))
}
