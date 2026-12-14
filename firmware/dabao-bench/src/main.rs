//! TEMPORARY benchmark firmware for the Dabao: no wallet, no approvals, no PIN. It times
//! Keccak-f[1600] on the CPU (several implementations from `quazar-keccak-fast`), on the
//! combohash engine, and on the engine and the CPU together, so each idea can be tried and read
//! in one flash and one script run (`tools/keccak_bench.py`).
//!
//! Commands (the wallet's framing, so `tools/quazar_display.py` relays them on :7620):
//!   0x01 GET_VERSION
//!   0x40 LIST      -> one line per runnable id: "id name"
//!   0x44 REBOOT    -> reply, then reset the SoC (back to the bootloader)
//!   0x41 RUN       id u8, millis u32 -> verified u8 (1 matches the reference, 0 doesn't, 2 not
//!                  checked), permutations u64, elapsed microseconds u64, checksum u64
//!
//! Ids: 0.. the CPU variants; 100 the engine alone; 101+v the engine and CPU variant v in pairs
//! (one state each, started together); 151+v the engine with two CPU permutations of variant v
//! per engine permutation; 200 calibrates the CPU clock (hundreds of millions of one-cycle
//! instructions: elapsed time gives the real MHz).

mod protocol;
mod transport;
#[cfg(target_os = "xous")]
mod biokeccak;
#[cfg(target_os = "xous")]
mod bioquad;
#[cfg(target_os = "xous")]
mod hwkeccak;
#[cfg(target_os = "xous")]
mod pool;

use protocol::{Status, MSG_TYPE};
use quazar_keccak_fast::{reference, VARIANTS};
use std::time::{Duration, Instant};

const VERSION: &str = "quazar-bench 0.1.0 (temporary: Keccak timing, no wallet)";
const CMD_LIST: u8 = 0x40;
const CMD_RUN: u8 = 0x41;
const CMD_POOL: u8 = 0x42;
const CMD_BIO_CAL: u8 = 0x43;
const CMD_PROBE: u8 = 0x45; // ns per register access: BIO (event read, level read, event write), engine (status, write, read)
const CMD_REBOOT: u8 = 0x44; // reply, then reset the SoC: it comes back in the bootloader (flash without a replug)

const ID_CPU_ONLY_CORE: u8 = 90; // the Rust interleaved core alone, no conversion (timing only)
const ID_ASM_ONLY_CORE: u8 = 91; // the assembly core alone, no conversion (timing only)
const ID_ENGINE_RAW: u8 = 99; // the engine with the words written and read as they are (no lane conversion), constant input
const ID_ENGINE: u8 = 100;
const ID_PAIR: u8 = 101;
const ID_ENGINE_2CPU: u8 = 151;
const ID_ENGINE_3CPU: u8 = 161;
const ID_CALIBRATE: u8 = 200;

/// The permutation behind an id (the CPU variants and the core-only timing).
fn cpu(v: usize) -> fn(&mut [u64; 25]) {
    if v < VARIANTS.len() {
        VARIANTS[v].f
    } else if v == VARIANTS.len() {
        quazar_keccak_fast::interleaved::core_in_place
    } else {
        quazar_keccak_fast::asm::core_in_place
    }
}

fn start_state(seed: u64) -> [u64; 25] {
    core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed)
}

fn checksum(s: &[[u64; 25]]) -> u64 {
    s.iter().flat_map(|x| x.iter()).fold(0, |a, b| a ^ b.rotate_left(7))
}

struct Bench {
    #[cfg(target_os = "xous")]
    hw: Option<hwkeccak::HwKeccak>,
    #[cfg(target_os = "xous")]
    bio: [Option<biokeccak::BioKeccak>; 2],
    #[cfg(target_os = "xous")]
    bio_prog: u8,
    #[cfg(target_os = "xous")]
    quad: Option<bioquad::BioQuad>,
}

impl Bench {
    fn new() -> Self {
        #[cfg(target_os = "xous")]
        {
            let hw = match hwkeccak::HwKeccak::new() {
                Ok(h) => Some(h),
                Err(e) => {
                    log::warn!("combohash engine unavailable: {e:?}");
                    None
                }
            };
            Self { hw, bio: [None, None], bio_prog: 0, quad: None }
        }
        #[cfg(not(target_os = "xous"))]
        Self {}
    }

    /// CMD_POOL: units (bit 0 CPU, 1 engine, 2 BIO core A, 3 BIO core B), CPU variant, workload (0 whole-state
    /// permutations, 1 hash-shaped), engine driver (1: partial writes and reads), CPU slice (round pairs), milliseconds.
    #[cfg(target_os = "xous")]
    fn pool(&mut self, p: &[u8]) -> Result<Vec<u8>, String> {
        // BIO program: 0 the compiled C, 1 the assembly whole-state worker, 2 the assembly hash worker, 3 the v2 hash
        // worker (fused, bit-interleaved); with the shared cores (quad), 3 picks v2 and anything else v1
        let (mask, variant, hash, partial, quantum, prog) = (p[0], p[1] as usize, p[2] == 1, p[3] == 1, p[4] as usize, p[5]);
        let ms = u32::from_be_bytes(p[6..10].try_into().unwrap()).clamp(100, 20_000);
        // optional: how many of the four BIO cores run the shared hash worker (they replace BIO-A/BIO-B)
        let quad = p.get(10).copied().unwrap_or(0).min(4) as usize;
        // with the chain worker (program 4): hash steps per job
        // hash steps per job on the CPU and on the engine
        let (cpu_chain, engine_chain) = (p.get(12).copied().unwrap_or(1).max(1) as usize, p.get(13).copied().unwrap_or(1).max(1) as usize);
        let chain = if prog >= 4 { p.get(11).copied().unwrap_or(8).clamp(1, 16) as usize } else { 0 };
        if quad > 0 {
            self.bio = [None, None];
            if self.quad.as_ref().is_some_and(|q| q.failed) || prog != self.bio_prog {
                self.quad = None;
            }
            if self.quad.is_none() {
                let l = quazar_keccak_fast::hashshape::block_lanes(&pool::P, 0, &[0; 18]);
                self.quad = Some(bioquad::BioQuad::new([l[0], l[1]], prog)?);
            }
            self.bio_prog = prog;
        } else if mask & 12 != 0 {
            self.quad = None;
        }
        if prog != self.bio_prog {
            // another BIO program: let the cores go and load them again below
            self.bio = [None, None];
            self.bio_prog = prog;
        }
        if variant >= VARIANTS.len() {
            return Err("no such CPU variant".into());
        }
        for k in 0..2 {
            if self.bio[k].as_ref().is_some_and(|b| b.failed) {
                self.bio[k] = None; // load it again
            }
            if mask & (4 << k) != 0 && self.bio[k].is_none() {
                let program = match prog {
                    0 => biokeccak::Program::C,
                    1 => biokeccak::Program::Fast,
                    2 => biokeccak::Program::Hash,
                    _ => biokeccak::Program::V2,
                };
                let l = quazar_keccak_fast::hashshape::block_lanes(&pool::P, 0, &[0; 18]);
                self.bio[k] = Some(biokeccak::BioKeccak::with_p(k as u8, program, [l[0], l[1]])?);
            }
        }
        let cfg = pool::Config { cpu: mask & 1 != 0, engine: mask & 2 != 0, bio: [mask & 4 != 0, mask & 8 != 0], hash, cpu_variant: variant, engine_partial: partial, quantum, bio_hash: prog >= 2, quad, chain, cpu_chain, engine_chain, cpu_lc: p.get(14).copied().unwrap_or(0) == 1 };
        let [b0, b1] = &mut self.bio;
        let mut units = pool::Units { hw: self.hw.as_mut(), bio: [b0.as_mut(), b1.as_mut()], quad: if quad > 0 { self.quad.as_mut() } else { None } };
        let (ok, c) = pool::bench(&cfg, &mut units, Duration::from_millis(ms as u64)).map_err(String::from)?;
        let mut out = vec![ok as u8];
        for v in [c.elapsed_us, c.total, c.cpu, c.engine, c.bio[0], c.bio[1]] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        // shared BIO cores: host time in their waits, pushes and pops (both runs: the check and the timed one)
        if let Some(q) = self.quad.as_mut().filter(|_| quad > 0) {
            for v in q.stats {
                out.extend_from_slice(&(v / 1000).to_be_bytes());
            }
            q.stats = [0; 3];
        }
        Ok(out)
    }

    /// CMD_BIO_CAL: kind (0 addi, 1 lw, 2 sw), N: a BIO core runs N x 64 of that instruction. Reply: elapsed
    /// microseconds u64, instructions u64, BIO clock Hz u64.
    #[cfg(target_os = "xous")]
    fn bio_cal(&mut self, kind: u8, n: u32) -> Result<Vec<u8>, String> {
        self.bio = [None, None];
        self.quad = None; // the timing program needs FIFO0/FIFO1
        let prog = match kind {
            0 => biokeccak::Program::CalibAlu,
            1 => biokeccak::Program::CalibLoad,
            _ => biokeccak::Program::CalibStore,
        };
        let mut b = biokeccak::BioKeccak::with(0, prog)?;
        let n = n.clamp(1, 10_000_000);
        let start = Instant::now();
        b.push(n);
        let echo = b.pop();
        let us = start.elapsed().as_micros() as u64;
        if echo != n {
            return Err(format!("the timing program answered {echo}, not {n}"));
        }
        let mut out = us.to_be_bytes().to_vec();
        out.extend_from_slice(&(n as u64 * 64).to_be_bytes());
        out.extend_from_slice(&b.freq.to_be_bytes());
        Ok(out)
    }

    fn list(&self) -> String {
        let mut s = String::new();
        for (i, v) in VARIANTS.iter().enumerate() {
            s += &format!("{i} CPU {}\n", v.name);
        }
        s += &format!("{ID_CPU_ONLY_CORE} CPU interleaved core (Rust) only, no conversion (timing only)\n");
        s += &format!("{ID_ASM_ONLY_CORE} CPU interleaved core (ASM) only, no conversion (timing only)\n");
        s += &format!("{ID_ENGINE_RAW} engine raw (words as they are, no lane conversion)\n");
        s += &format!("{ID_ENGINE} engine alone\n");
        for (i, v) in VARIANTS.iter().enumerate() {
            s += &format!("{} engine + CPU pairs, CPU = {}\n", ID_PAIR as usize + i, v.name);
        }
        for (i, v) in VARIANTS.iter().enumerate() {
            s += &format!("{} engine + 2 CPU perms per engine perm, CPU = {}\n", ID_ENGINE_2CPU as usize + i, v.name);
        }
        for (i, v) in VARIANTS.iter().enumerate() {
            s += &format!("{} engine + 3 CPU perms per engine perm, CPU = {}\n", ID_ENGINE_3CPU as usize + i, v.name);
        }
        s += &format!("{ID_CALIBRATE} CPU clock calibration (1-cycle instructions)\n");
        s
    }

    /// One permutation of the engine on `state` (start, wait, read).
    #[cfg(target_os = "xous")]
    fn engine(&mut self, state: &mut [u64; 25]) {
        use quazar_c12::Permutation;
        self.hw.as_mut().unwrap().permute(state);
    }

    /// Run id for about `ms` milliseconds: (verified, permutations, microseconds, checksum).
    fn run(&mut self, id: u8, ms: u32) -> Result<(u8, u64, u64, u64), &'static str> {
        let budget = Duration::from_millis(ms.clamp(100, 20_000) as u64);
        if id == ID_CALIBRATE {
            return Ok(calibrate());
        }
        #[cfg(target_os = "xous")]
        if id == ID_ENGINE_RAW {
            let hw = self.hw.as_mut().ok_or("no engine")?;
            let input = [0x0123_4567u32; 50];
            let start = Instant::now();
            let mut n = 0u64;
            let mut sum = 0u32;
            loop {
                for _ in 0..32 {
                    sum ^= hw.raw(&input, 0)[0];
                }
                n += 32;
                if start.elapsed() >= budget {
                    break;
                }
            }
            return Ok((2, n, start.elapsed().as_micros() as u64, sum as u64));
        }
        let v = |i: u8| i as usize;
        // which implementation(s)
        let (cpu_v, mode) = match id {
            i if (i as usize) < VARIANTS.len() => (v(i), 0),
            ID_CPU_ONLY_CORE => (VARIANTS.len(), 0),
            ID_ASM_ONLY_CORE => (VARIANTS.len() + 1, 0),
            ID_ENGINE => (0, 1),
            i if (ID_PAIR..ID_PAIR + VARIANTS.len() as u8).contains(&i) => (v(i - ID_PAIR), 2),
            i if (ID_ENGINE_2CPU..ID_ENGINE_2CPU + VARIANTS.len() as u8).contains(&i) => (v(i - ID_ENGINE_2CPU), 3),
            i if (ID_ENGINE_3CPU..ID_ENGINE_3CPU + VARIANTS.len() as u8).contains(&i) => (v(i - ID_ENGINE_3CPU), 4),
            _ => return Err("unknown id"),
        };
        #[cfg(not(target_os = "xous"))]
        if mode != 0 {
            return Err("no engine on the host");
        }
        let f = cpu(cpu_v);
        let verify = id != ID_CPU_ONLY_CORE && id != ID_ASM_ONLY_CORE;
        let (mut a, mut b, mut c, mut d) = (start_state(1), start_state(2), start_state(3), start_state(4));
        // the first permutations are checked against the reference, outside the timing
        let mut ok = 2;
        if verify {
            let (mut ra, mut rb, mut rc, mut rd) = (a, b, c, d);
            let (mut ta, mut tb, mut tc, mut td) = (a, b, c, d);
            for _ in 0..64 {
                reference(&mut ra);
                reference(&mut rb);
                reference(&mut rc);
                reference(&mut rd);
            }
            for _ in 0..64 {
                match mode {
                    0 => f(&mut ta),
                    #[cfg(not(target_os = "xous"))]
                    _ => unreachable!(),
                    #[cfg(target_os = "xous")]
                    1 => self.engine(&mut ta),
                    #[cfg(target_os = "xous")]
                    2 => self.pair(f, &mut ta, &mut tb),
                    #[cfg(target_os = "xous")]
                    3 => self.engine_2cpu(f, &mut ta, &mut tb, &mut tc),
                    #[cfg(target_os = "xous")]
                    _ => self.engine_3cpu(f, &mut ta, &mut tb, &mut tc, &mut td),
                }
            }
            // the engine alone advances `ta`; a pair advances `ta` (engine) and `tb` (CPU); the 1:2 mode also `tc`
            ok = match mode {
                0 | 1 => ta == ra,
                2 => ta == ra && tb == rb,
                3 => ta == ra && tb == rb && tc == rc,
                _ => ta == ra && tb == rb && tc == rc && td == rd,
            } as u8;
            a = start_state(1);
            b = start_state(2);
            c = start_state(3);
            d = start_state(4);
        }
        // the timed run
        let start = Instant::now();
        let mut n: u64 = 0;
        loop {
            for _ in 0..32 {
                match mode {
                    0 => f(&mut a),
                    #[cfg(not(target_os = "xous"))]
                    _ => unreachable!(),
                    #[cfg(target_os = "xous")]
                    1 => self.engine(&mut a),
                    #[cfg(target_os = "xous")]
                    2 => self.pair(f, &mut a, &mut b),
                    #[cfg(target_os = "xous")]
                    3 => self.engine_2cpu(f, &mut a, &mut b, &mut c),
                    #[cfg(target_os = "xous")]
                    _ => self.engine_3cpu(f, &mut a, &mut b, &mut c, &mut d),
                }
            }
            n += 32 * [1, 1, 2, 3, 4][mode];
            if start.elapsed() >= budget {
                break;
            }
        }
        let us = start.elapsed().as_micros() as u64;
        Ok((ok, n, us, checksum(&[a, b, c, d])))
    }

    /// The engine on `a` while the CPU permutes `b`.
    #[cfg(target_os = "xous")]
    fn pair(&mut self, f: fn(&mut [u64; 25]), a: &mut [u64; 25], b: &mut [u64; 25]) {
        let hw = self.hw.as_mut().unwrap();
        hw.start(a);
        f(b);
        hw.finish(a);
    }

    /// The engine on `a` while the CPU permutes `b`, `c` and `d`.
    #[cfg(target_os = "xous")]
    fn engine_3cpu(&mut self, f: fn(&mut [u64; 25]), a: &mut [u64; 25], b: &mut [u64; 25], c: &mut [u64; 25], d: &mut [u64; 25]) {
        let hw = self.hw.as_mut().unwrap();
        hw.start(a);
        f(b);
        f(c);
        f(d);
        hw.finish(a);
    }

    /// The engine on `a` while the CPU permutes `b` and then `c`.
    #[cfg(target_os = "xous")]
    fn engine_2cpu(&mut self, f: fn(&mut [u64; 25]), a: &mut [u64; 25], b: &mut [u64; 25], c: &mut [u64; 25]) {
        let hw = self.hw.as_mut().unwrap();
        hw.start(a);
        f(b);
        f(c);
        hw.finish(a);
    }
}

/// Hundreds of millions of one-cycle instructions on a single dependency chain: the elapsed time
/// gives the CPU clock (instructions / seconds). Returns (2, instructions, microseconds, 0).
fn calibrate() -> (u8, u64, u64, u64) {
    const REPEAT: u32 = 2_000_000; // x 64 instructions
    let start = Instant::now();
    let mut x: u32 = 1;
    #[cfg(target_arch = "riscv32")]
    for _ in 0..REPEAT {
        // 64 dependent addi: one per cycle on a single-issue core with bypassing
        unsafe {
            core::arch::asm!(
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1", "addi {0}, {0}, 1",
                inout(reg) x,
            );
        }
    }
    #[cfg(not(target_arch = "riscv32"))]
    for _ in 0..REPEAT {
        for _ in 0..64 {
            x = core::hint::black_box(x.wrapping_add(1));
        }
    }
    (2, REPEAT as u64 * 64, start.elapsed().as_micros() as u64, x as u64)
}

impl transport::Handler for Bench {
    fn handle(&mut self, body: &[u8]) -> Vec<u8> {
        if body.len() < 2 || body[0] != MSG_TYPE {
            return protocol::error(Status::BadRequest, "not a Quazar message");
        }
        match body[1] {
            protocol::CMD_GET_VERSION => protocol::response(Status::Ok, VERSION.as_bytes()),
            CMD_LIST => protocol::response(Status::Ok, self.list().as_bytes()),
            CMD_RUN if body.len() == 2 + 5 => {
                let ms = u32::from_be_bytes(body[3..7].try_into().unwrap());
                match self.run(body[2], ms) {
                    Ok((ok, n, us, sum)) => {
                        let mut p = vec![ok];
                        p.extend_from_slice(&n.to_be_bytes());
                        p.extend_from_slice(&us.to_be_bytes());
                        p.extend_from_slice(&sum.to_be_bytes());
                        protocol::response(Status::Ok, &p)
                    }
                    Err(e) => protocol::error(Status::BadRequest, e),
                }
            }
            #[cfg(target_os = "xous")]
            CMD_POOL if (2 + 10..=2 + 15).contains(&body.len()) => match self.pool(&body[2..]) {
                Ok(p) => protocol::response(Status::Ok, &p),
                Err(e) => protocol::error(Status::BadRequest, &e),
            },
            #[cfg(target_os = "xous")]
            CMD_BIO_CAL if body.len() == 2 + 5 => match self.bio_cal(body[2], u32::from_be_bytes(body[3..7].try_into().unwrap())) {
                Ok(p) => protocol::response(Status::Ok, &p),
                Err(e) => protocol::error(Status::BadRequest, &e),
            },
            #[cfg(target_os = "xous")]
            CMD_PROBE => {
                self.bio = [None, None];
                if self.quad.is_none() {
                    let l = quazar_keccak_fast::hashshape::block_lanes(&pool::P, 0, &[0; 18]);
                    match bioquad::BioQuad::new([l[0], l[1]], 2) {
                        Ok(q) => self.quad = Some(q),
                        Err(e) => return protocol::error(Status::BadRequest, &e),
                    }
                }
                let mut v = self.quad.as_mut().unwrap().probe(20_000).to_vec();
                v.extend(self.hw.as_mut().map(|h| h.probe(20_000)).unwrap_or([0; 3]));
                let mut p = Vec::new();
                for x in v {
                    p.extend_from_slice(&x.to_be_bytes());
                }
                protocol::response(Status::Ok, &p)
            }
            #[cfg(target_os = "xous")]
            CMD_REBOOT => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(300));
                    let xns = xous_names::XousNames::new().unwrap();
                    match susres::Susres::new_without_hook(&xns) {
                        Ok(s) => {
                            if let Err(e) = s.reboot(true) {
                                log::error!("reboot: {e:?}");
                            }
                        }
                        Err(e) => log::error!("susres: {e:?}"),
                    }
                });
                protocol::response(Status::Ok, b"rebooting")
            }
            _ => protocol::error(Status::UnknownCommand, "unknown command"),
        }
    }
}

fn main() -> ! {
    #[cfg(target_os = "xous")]
    {
        log_server::init_wait().unwrap();
        log::set_max_level(log::LevelFilter::Info);
    }
    log::info!("{VERSION}");
    // the benchmark runs on its own thread with a roomy stack; the transport only relays
    transport::serve(Bench::new())
}
