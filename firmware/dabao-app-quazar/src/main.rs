//! Quazar on the dabao, first stage ("hello C12").
//!
//! Proves post-quantum signing on the Baochip-1x: a SPHINCS- C12 signer (`quazar-signer`
//! over `quazar-c12`, software Keccak) answering a host over USB HID, or over TCP in the
//! emulator. See `protocol.rs` for the commands.
//!
//! **Development build:** the key comes from the public BIP-39 test phrase below, the
//! signature counter lives in RAM (resets on reboot), and SIGN_TEST signs any host-supplied
//! hash without approval. Devnet use only. Seed generation (TRNG + keystore), persistent
//! counters, frame-tx decoding and on-device approval are later milestones (PLAN.md M2-M4).

#[cfg(target_os = "xous")]
mod biokeccak;
#[cfg(target_os = "xous")]
mod hwkeccak;
mod protocol;
mod storage;
mod transport;

use protocol::{Status, MSG_TYPE};
use quazar_c12::{params::SIG_LEN, Permutation, SoftKeccak};
use quazar_signer::{mnemonic_from_entropy, Error, FrameTxSigHash, KeyPath, Policy, Seed, Signer};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Keccak-f[1600] permutations since the current job started (read by the transport thread).
static PERMS: AtomicU32 = AtomicU32::new(0);
/// Current job (see protocol.rs), 0 when idle.
static JOB: AtomicU8 = AtomicU8::new(0);
/// Log progress to the serial console every this many permutations.
const LOG_EVERY: u32 = 5_000;

pub const VERSION: &str = concat!("quazar ", env!("CARGO_PKG_VERSION"));

#[cfg(target_os = "xous")]
type Counters = storage::OwcCounters;
#[cfg(not(target_os = "xous"))]
type Counters = storage::HostFile;

/// Keccak-f[1600] backend switchable at runtime: software (CPU) or the combohash engine.
pub struct Keccak {
    #[cfg(target_os = "xous")]
    hw: Option<hwkeccak::HwKeccak>,
    #[cfg(target_os = "xous")]
    bio: Option<biokeccak::BioKeccak>,
    pub use_hw: bool,
    /// Use the BIO core instead of the combohash engine (when `use_hw`).
    pub use_bio: bool,
    /// With `use_hw`: overlap the engine and the CPU on paired hashes.
    pub parallel: bool,
}

impl Keccak {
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
            let bio = match biokeccak::BioKeccak::new() {
                Ok(b) => Some(b),
                Err(e) => {
                    log::warn!("BIO keccak worker unavailable: {e}");
                    None
                }
            };
            Self { hw, bio, use_hw: false, use_bio: false, parallel: false }
        }
        #[cfg(not(target_os = "xous"))]
        Self { use_hw: false, use_bio: false, parallel: false }
    }
    fn has_hw(&self) -> bool {
        #[cfg(target_os = "xous")]
        return self.hw.is_some();
        #[cfg(not(target_os = "xous"))]
        false
    }
    fn has_bio(&self) -> bool {
        #[cfg(target_os = "xous")]
        return self.bio.is_some();
        #[cfg(not(target_os = "xous"))]
        false
    }
}

impl Permutation for Keccak {
    fn permute(&mut self, state: &mut [u64; 25]) {
        let n = PERMS.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOG_EVERY == 0 {
            log::info!("job {}: {n} keccak permutations ({})", JOB.load(Ordering::Relaxed), if self.use_hw { "hw" } else { "sw" });
        }
        #[cfg(target_os = "xous")]
        if self.use_hw {
            if self.use_bio {
                if let Some(bio) = self.bio.as_mut() {
                    return bio.permute(state);
                }
            } else if let Some(hw) = self.hw.as_mut() {
                return hw.permute(state);
            }
        }
        SoftKeccak.permute(state)
    }

    /// CPU and combohash engine in parallel: the engine permutes `a` while the CPU permutes `b`.
    fn permute2(&mut self, a: &mut [u64; 25], b: &mut [u64; 25]) {
        let n = PERMS.fetch_add(2, Ordering::Relaxed) + 2;
        if n % LOG_EVERY < 2 {
            log::info!("job {}: {n} keccak permutations (pairs)", JOB.load(Ordering::Relaxed));
        }
        #[cfg(target_os = "xous")]
        if self.use_hw && self.parallel && self.use_bio {
            if let Some(bio) = self.bio.as_mut() {
                bio.start(a);
                SoftKeccak.permute(b);
                bio.finish(a);
                return;
            }
        }
        #[cfg(target_os = "xous")]
        if self.use_hw && self.parallel && !self.use_bio {
            if let Some(hw) = self.hw.as_mut() {
                hw.start(a);
                SoftKeccak.permute(b);
                hw.finish(a);
                return;
            }
        }
        // sequential fallback (software, or hardware without overlap)
        PERMS.fetch_sub(2, Ordering::Relaxed);
        self.permute(a);
        self.permute(b);
    }
}

struct App {
    signer: Signer<Keccak, Counters>,
    sig: Box<[u8; SIG_LEN]>,
    origin: storage::SeedOrigin,
}

impl App {
    fn path(payload: &[u8]) -> Option<KeyPath> {
        protocol::key_path(payload).map(|(a, g)| KeyPath::new(a, g))
    }

    fn get_public_key(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some(path) = Self::path(payload) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32");
        };
        let t = Instant::now();
        let pk = self.signer.public_key(path);
        log::info!("public key {:?} derived in {} ms", path, t.elapsed().as_millis());
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&pk.seed_word());
        out.extend_from_slice(&pk.root_word());
        protocol::response(Status::Ok, &out)
    }

    fn sign_test(&mut self, payload: &[u8]) -> Vec<u8> {
        let (Some(path), true) = (Self::path(payload), payload.len() == 40 || payload.len() == 41) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32, hash (32) [, engine u8]");
        };
        let hash: [u8; 32] = payload[8..40].try_into().unwrap();
        let engine = payload.get(40).copied().unwrap_or(0);
        let use_hw = engine >= 1;
        let use_bio = engine == 3 || engine == 4;
        let k = self.signer.perm_mut();
        if (use_hw && !use_bio && !k.has_hw()) || (use_bio && !k.has_bio()) {
            return protocol::error(Status::NoHardware, "requested Keccak hardware not available (emulator?)");
        }
        k.use_hw = use_hw;
        k.use_bio = use_bio;
        k.parallel = engine == 2 || engine == 4;
        // derive (and cache) the key first so the timing covers signing only
        self.signer.public_key(path);
        log::info!("signing {:?} ...", path);
        let t = Instant::now();
        let r = self.signer.sign_frame_tx(path, FrameTxSigHash::from_host_unverified(hash), &mut self.sig);
        let ms = t.elapsed().as_millis() as u32;
        self.signer.perm_mut().use_hw = false;
        self.signer.perm_mut().use_bio = false;
        self.signer.perm_mut().parallel = false;
        match r {
            Ok(s) => {
                log::info!(
                    "signed in {ms} ms ({} keccak): counter {}, verify hashes {}",
                    ["software", "combohash", "combohash+cpu", "bio", "bio+cpu"][engine.min(4) as usize],
                    s.counter,
                    s.verify_hashes
                );
                let mut out = Vec::with_capacity(12 + SIG_LEN);
                out.extend_from_slice(&s.counter.to_be_bytes());
                out.extend_from_slice(&s.verify_hashes.to_be_bytes());
                out.extend_from_slice(&ms.to_be_bytes());
                out.extend_from_slice(&self.sig[..]);
                protocol::response(Status::Ok, &out)
            }
            Err(Error::BudgetExhausted) => protocol::error(Status::BudgetExhausted, "signature budget exhausted"),
            Err(Error::Store(e)) => {
                log::warn!("signature counter: {e:?}");
                protocol::error(Status::StoreFailed, &format!("signature counter: {e:?} (key not signed)"))
            }
            Err(e) => {
                log::warn!("signing failed: {e:?}");
                protocol::error(Status::SigningFailed, "signing failed")
            }
        }
    }

    fn get_status(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some(path) = Self::path(payload) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32");
        };
        match self.signer.status(path) {
            Ok(s) => {
                let mut out = Vec::with_capacity(9);
                out.extend_from_slice(&s.used.to_be_bytes());
                out.extend_from_slice(&s.remaining.to_be_bytes());
                out.push(s.rotate_recommended as u8);
                protocol::response(Status::Ok, &out)
            }
            Err(_) => protocol::error(Status::StoreFailed, "counter store"),
        }
    }
}

impl App {
    fn info(&mut self) -> Vec<u8> {
        let counters = if cfg!(target_os = "xous") {
            format!("hardware one-way counters {}..={}", storage::OWC_BASE, storage::OWC_BASE + 31)
        } else {
            "host file (emulator, not one-way)".into()
        };
        let text = format!(
            "{VERSION}\nseed: {} (TRNG entropy in keystore slots {}..={})\ncounters: {counters}\nbudget: {} signatures per key\ncombohash engine: {}\nBIO keccak worker: {}",
            match self.origin {
                storage::SeedOrigin::Created => "created on this boot",
                storage::SeedOrigin::Loaded => "loaded from the keystore",
            },
            storage::SEED_SLOT,
            storage::SEED_SLOT + 1,
            self.signer.policy().budget,
            if self.signer.perm_mut().has_hw() { "available" } else { "not available" },
            if self.signer.perm_mut().has_bio() { "running on a BIO core" } else { "not available" },
        );
        protocol::response(Status::Ok, text.as_bytes())
    }

    /// Raw engine run for layout discovery.
    #[allow(unused_variables)]
    fn keccak_probe(&mut self, payload: &[u8]) -> Vec<u8> {
        if payload.len() != 4 + 200 {
            return protocol::error(Status::BadRequest, "expected opt3 u32, 50 x u32");
        }
        #[cfg(target_os = "xous")]
        if let Some(hw) = self.signer.perm_mut().hw.as_mut() {
            let opt3 = u32::from_be_bytes(payload[0..4].try_into().unwrap());
            let mut input = [0u32; 50];
            for (i, w) in input.iter_mut().enumerate() {
                *w = u32::from_le_bytes(payload[4 + 4 * i..8 + 4 * i].try_into().unwrap());
            }
            let out = hw.raw(&input, opt3);
            let mut b = Vec::with_capacity(256);
            for w in out {
                b.extend_from_slice(&w.to_le_bytes());
            }
            return protocol::response(Status::Ok, &b);
        }
        protocol::error(Status::NoHardware, "no combohash engine (emulator?)")
    }

    /// Time `count` permutations on one engine and check one hardware result against software.
    fn keccak_bench(&mut self, payload: &[u8]) -> Vec<u8> {
        if payload.len() != 5 {
            return protocol::error(Status::BadRequest, "expected engine u8, count u32");
        }
        let use_hw = payload[0] >= 1;
        let use_bio = payload[0] == 2;
        let count = u32::from_be_bytes(payload[1..5].try_into().unwrap());
        let k = self.signer.perm_mut();
        if (use_hw && !use_bio && !k.has_hw()) || (use_bio && !k.has_bio()) {
            return protocol::error(Status::NoHardware, "requested Keccak hardware not available (emulator?)");
        }
        k.use_bio = use_bio;
        // correctness: a non-trivial state through the selected engine vs software
        let mut a = [0u64; 25];
        for (i, l) in a.iter_mut().enumerate() {
            *l = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x0123_4567_89AB_CDEF;
        }
        let mut b = a;
        k.use_hw = use_hw;
        k.permute(&mut a);
        SoftKeccak.permute(&mut b);
        let matches = a == b;
        let mut s = [0u64; 25];
        let t = Instant::now();
        for _ in 0..count {
            k.permute(&mut s);
        }
        let us = t.elapsed().as_micros() as u32;
        k.use_hw = false;
        k.use_bio = false;
        log::info!(
            "keccak bench: {} x {} in {us} us, matches software: {matches}",
            count,
            if use_bio { "BIO core" } else if use_hw { "combohash" } else { "software" }
        );
        let mut out = us.to_be_bytes().to_vec();
        out.push(matches as u8);
        protocol::response(Status::Ok, &out)
    }
}

impl transport::Handler for App {
    fn handle(&mut self, body: &[u8]) -> Vec<u8> {
        if body.len() < 2 || body[0] != MSG_TYPE {
            return protocol::error(Status::BadRequest, "not a Quazar message");
        }
        let payload = &body[2..];
        match body[1] {
            protocol::CMD_GET_VERSION => protocol::response(Status::Ok, VERSION.as_bytes()),
            protocol::CMD_GET_PUBLIC_KEY => self.get_public_key(payload),
            protocol::CMD_SIGN_TEST => self.sign_test(payload),
            protocol::CMD_GET_STATUS => self.get_status(payload),
            protocol::CMD_GET_INFO => self.info(),
            protocol::CMD_KECCAK_PROBE => self.keccak_probe(payload),
            protocol::CMD_KECCAK_BENCH => self.keccak_bench(payload),
            _ => protocol::error(Status::UnknownCommand, "unknown command"),
        }
    }
}

fn job_of(cmd: u8) -> u8 {
    match cmd {
        protocol::CMD_GET_PUBLIC_KEY => 1,
        protocol::CMD_SIGN_TEST => 2,
        protocol::CMD_GET_STATUS => 3,
        protocol::CMD_KECCAK_PROBE => 4,
        protocol::CMD_KECCAK_BENCH => 5,
        protocol::CMD_GET_INFO => 7,
        _ => 9,
    }
}

/// Transport-side front end: forwards requests to the worker thread and answers progress
/// while a job runs, so a slow job is visible (and distinguishable from a hang).
struct Dispatcher {
    to_worker: mpsc::Sender<Vec<u8>>,
    from_worker: mpsc::Receiver<Vec<u8>>,
    busy: bool,
    /// The running job is the boot key derivation, whose reply nobody waits for.
    boot_job: bool,
    started: Instant,
}

impl Dispatcher {
    fn progress(&self, status: Status) -> Vec<u8> {
        let mut p = vec![JOB.load(Ordering::Relaxed)];
        p.extend_from_slice(&PERMS.load(Ordering::Relaxed).to_be_bytes());
        p.extend_from_slice(&(self.started.elapsed().as_millis() as u32).to_be_bytes());
        protocol::response(status, &p)
    }

    fn wait(&mut self, timeout: Duration) -> Vec<u8> {
        match self.from_worker.recv_timeout(timeout) {
            Ok(reply) => {
                self.busy = false;
                self.boot_job = false;
                reply
            }
            Err(_) => self.progress(Status::Pending),
        }
    }
}

impl transport::Handler for Dispatcher {
    fn handle(&mut self, body: &[u8]) -> Vec<u8> {
        if body.len() < 2 || body[0] != MSG_TYPE {
            return protocol::error(Status::BadRequest, "not a Quazar message");
        }
        // version always answers at once: a liveness check even while a job runs
        if body[1] == protocol::CMD_GET_VERSION {
            return protocol::response(Status::Ok, VERSION.as_bytes());
        }
        if self.boot_job && self.from_worker.try_recv().is_ok() {
            self.busy = false;
            self.boot_job = false;
        }
        if body[1] == protocol::CMD_RESULT {
            return if self.busy { self.wait(Duration::from_millis(50)) } else { protocol::error(Status::BadRequest, "no job pending") };
        }
        if self.busy {
            return self.progress(Status::Busy);
        }
        PERMS.store(0, Ordering::Relaxed);
        JOB.store(job_of(body[1]), Ordering::Relaxed);
        self.started = Instant::now();
        self.busy = true;
        if self.to_worker.send(body.to_vec()).is_err() {
            self.busy = false;
            return protocol::error(Status::SigningFailed, "worker thread gone");
        }
        self.wait(Duration::from_millis(200))
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("{VERSION}, PID {}", xous::process::id());

    let (to_worker, worker_rx) = mpsc::channel::<Vec<u8>>();
    let (worker_tx, from_worker) = mpsc::channel::<Vec<u8>>();
    // The worker derives the account 0 key first (job 6), so boot progress is visible too.
    JOB.store(6, Ordering::Relaxed);
    std::thread::Builder::new()
        .name("quazar-worker".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            // Seed: TRNG entropy kept in keystore app slots (host file in the emulator).
            #[cfg(target_os = "xous")]
            let (mut slots, counters) = (storage::Keystore::open(), storage::OwcCounters(storage::Keystore::open()));
            #[cfg(not(target_os = "xous"))]
            let (mut slots, counters) = (storage::HostFile::open(), storage::HostFile::open());
            let (entropy, origin) = storage::load_or_create_entropy(&mut slots).expect("seed storage");
            match origin {
                storage::SeedOrigin::Created => log::info!("new wallet: seed created from the chip TRNG and stored"),
                storage::SeedOrigin::Loaded => log::info!("wallet seed loaded from the keystore"),
            }
            let seed = Seed::from_bytes(mnemonic_from_entropy(&entropy).to_seed_normalized(""));
            drop(entropy);
            let policy = Policy {
                budget: storage::DEVICE_BUDGET,
                warn_at: storage::DEVICE_BUDGET / 4 * 3,
                ..Policy::default()
            };
            let mut app = App {
                signer: Signer::new(Keccak::new(), seed, counters, policy),
                sig: Box::new([0u8; SIG_LEN]),
                origin,
            };
            let t = Instant::now();
            let pk = app.signer.public_key(KeyPath::new(0, 0));
            log::info!(
                "account 0 key: pkSeed 0x{} pkRoot 0x{} ({} ms, {} permutations)",
                hex(&pk.seed),
                hex(&pk.root),
                t.elapsed().as_millis(),
                PERMS.load(Ordering::Relaxed)
            );
            worker_tx.send(protocol::response(Status::Ok, b"boot key ready")).ok();
            for body in worker_rx {
                let reply = transport::Handler::handle(&mut app, &body);
                JOB.store(0, Ordering::Relaxed);
                if worker_tx.send(reply).is_err() {
                    break;
                }
            }
        })
        .expect("worker thread");
    // the boot key derivation counts as a pending job until its reply is collected
    transport::serve(Dispatcher { to_worker, from_worker, busy: true, boot_job: true, started: Instant::now() })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
