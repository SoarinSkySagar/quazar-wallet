//! Quazar on the dabao.
//!
//! Proves post-quantum signing on the Baochip-1x: a leanSPHINCS signer (`quazar-signer`
//! over `quazar-lean-sphincs`) answering a host over USB HID, or over TCP in the
//! emulator. See `protocol.rs` for the commands.
//!
//! **Development build:** the key comes from the public BIP-39 test phrase below, the
//! signature counter lives in RAM (resets on reboot), and SIGN_TEST signs any host-supplied
//! hash without approval. Devnet use only. Seed generation (TRNG + keystore), persistent
//! counters, frame-tx decoding and on-device approval are later milestones (PLAN.md M2-M4).

#[cfg(target_os = "xous")]
mod biopool;
#[cfg(target_os = "xous")]
mod biowire;
#[cfg(target_os = "xous")]
mod bioio;
#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
mod bioproto;
#[cfg(target_os = "xous")]
mod hwkeccak;
mod pool;
mod calls;
mod clear;
mod flows;
mod keypolicy;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod prog;
#[cfg(all(target_os = "xous", feature = "panel"))]
mod panel;
mod frametx;
mod protocol;
mod screen;
mod security;
mod storage;
mod transport;
mod tripwire;
mod ui;

use flows::Io;
use protocol::{Status, MSG_TYPE};
use screen::{Row, Tone};
use storage::Slots;
use quazar_c12::{Permutation, SoftKeccak};
use quazar_signer::{derive_sk_seed, mnemonic_from_entropy, Error, FrameTxSigHash, KeyPath, Policy, Seed, Signer, SIG_LEN};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Keccak-f[1600] permutations since the current job started (read by the transport thread).
pub(crate) static PERMS: AtomicU32 = AtomicU32::new(0);
/// Current job (see protocol.rs), 0 when idle.
static JOB: AtomicU8 = AtomicU8::new(0);
/// Set to stop signing that runs behind an approval screen (rejected, timed out, wrong PIN).
static CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Log progress to the serial console every this many permutations.
const LOG_EVERY: u32 = 5_000;

pub const VERSION: &str = concat!("quazar ", env!("CARGO_PKG_VERSION"));

/// Seed slots, PIN record and PIN counter.
#[cfg(target_os = "xous")]
type Store = storage::Keystore;
#[cfg(not(target_os = "xous"))]
type Store = storage::HostFile;

/// Keccak-f[1600] backend, switchable at runtime: the CPU, the combohash engine, the BIO cores, or all of them as a
/// pool (`pool.rs`): batches of independent work (`permute_many_lanes`, `chains`) go to whichever unit is free.
pub struct Keccak {
    #[cfg(target_os = "xous")]
    hw: Option<hwkeccak::HwKeccak>,
    /// the BIO cores, claimed for one signature at a time (`release`)
    #[cfg(target_os = "xous")]
    bio: Option<biopool::BioPool>,
    /// the BIO cores couldn't be claimed or stopped answering: not tried again until `release`
    bio_off: bool,
    /// the CPU's kernel (the assembly one if it passed its check at start-up)
    cpu: pool::CpuKernel,
    /// the engine takes work
    pub use_hw: bool,
    /// the BIO cores take work (batches only)
    pub use_bio: bool,
    /// the CPU takes work too when the engine or the BIO cores are on
    pub parallel: bool,
}

/// The FIFOs (one BIO core each) the pool may use: three (FIFO3 and its core stay free), or two when the panel's
/// BIO display and buttons hold FIFO2 and FIFO3.
#[cfg(target_os = "xous")]
const BIO_FIFOS: &[usize] = if cfg!(all(feature = "panel", not(feature = "panel-udma"))) { &[0, 1] } else { &[0, 1, 2] };

impl Keccak {
    fn new() -> Self {
        let cpu = pool::cpu_kernel();
        log::info!("CPU Keccak kernel: {cpu:?}");
        #[cfg(target_os = "xous")]
        {
            let hw = match hwkeccak::HwKeccak::new() {
                Ok(h) => Some(h),
                Err(e) => {
                    log::warn!("combohash engine unavailable: {e:?}");
                    None
                }
            };
            Self { hw, bio: None, bio_off: false, cpu, use_hw: false, use_bio: false, parallel: false }
        }
        #[cfg(not(target_os = "xous"))]
        Self { bio_off: false, cpu, use_hw: false, use_bio: false, parallel: false }
    }
    fn has_hw(&self) -> bool {
        #[cfg(target_os = "xous")]
        return self.hw.is_some();
        #[cfg(not(target_os = "xous"))]
        false
    }
    fn has_bio(&self) -> bool {
        cfg!(target_os = "xous")
    }

    /// Set the units from the engine byte of a signing request: 0 the CPU, 1 the engine, 2 everything (CPU,
    /// engine, BIO cores), 3 and 4 the BIO cores and the CPU.
    fn select(&mut self, engine: u8) {
        self.use_hw = engine == 1 || engine == 2;
        self.use_bio = engine >= 2;
        self.parallel = engine >= 2;
    }

    /// Back to the CPU alone, and the BIO cores handed back (scrubbed).
    fn release(&mut self) {
        self.use_hw = false;
        self.use_bio = false;
        self.parallel = false;
        #[cfg(target_os = "xous")]
        {
            self.bio = None;
        }
        self.bio_off = false;
        pool::ENGINE_DEAD.store(false, Ordering::Relaxed);
    }

    fn cpu_takes_work(&self) -> bool {
        !(self.use_hw || self.use_bio) || self.parallel
    }

    /// A batch through the pool.
    fn batch(&mut self, mut work: pool::Work) {
        #[cfg(target_os = "xous")]
        if self.use_bio && self.bio.is_none() && !self.bio_off {
            let t0 = Instant::now();
            let r = biopool::BioPool::new(BIO_FIFOS);
            pool::stat(5, t0.elapsed().as_micros() as u32);
            pool::stat(12, 1);
            match r {
                Ok(b) => self.bio = Some(b),
                Err(e) => {
                    log::warn!("BIO cores unavailable for hashing: {e}");
                    self.bio_off = true;
                }
            }
        }
        let cpu = self.cpu_takes_work().then_some(self.cpu);
        let mut units = pool::Units {
            cpu,
            #[cfg(target_os = "xous")]
            hw: if self.use_hw { self.hw.as_mut() } else { None },
            #[cfg(target_os = "xous")]
            bio: if self.use_bio { self.bio.as_mut() } else { None },
            #[cfg(not(target_os = "xous"))]
            _p: core::marker::PhantomData,
        };
        #[cfg(target_os = "xous")]
        if units.cpu.is_none() && units.hw.is_none() && units.bio.is_none() {
            units.cpu = Some(self.cpu);
        }
        let before = PERMS.load(Ordering::Relaxed);
        let t0 = Instant::now();
        pool::run(&mut units, &mut work, &CANCEL, &PERMS);
        let us = t0.elapsed().as_micros() as u32;
        pool::stat(0, 1);
        pool::stat(1, us);
        pool::heap_sample();
        pool::STATS[9].fetch_max(us, Ordering::Relaxed);
        let after = PERMS.load(Ordering::Relaxed);
        if after / LOG_EVERY != before / LOG_EVERY {
            log::info!("job {}: {after} keccak permutations", JOB.load(Ordering::Relaxed));
        }
        #[cfg(target_os = "xous")]
        if self.bio.as_ref().is_some_and(|b| b.failed) {
            pool::stat(6, 1);
            log::warn!("BIO cores stopped answering: the rest of this job runs without them");
            self.bio = None;
            self.bio_off = true;
        }
    }
}

/// While signing runs behind the approval and PIN screens, give the other threads (USB, the
/// screen, the buttons) the CPU this often, so presses are answered at once instead of after
/// the signer's time slice.
const YIELD_EVERY: u32 = 16;

impl Permutation for Keccak {
    fn permute(&mut self, state: &mut [u64; 25]) {
        let n = PERMS.fetch_add(1, Ordering::Relaxed) + 1;
        pool::stat(7, 1);
        if n % YIELD_EVERY == 0 {
            std::thread::yield_now();
        }
        if n % LOG_EVERY == 0 {
            log::info!("job {}: {n} keccak permutations ({})", JOB.load(Ordering::Relaxed), if self.use_hw { "hw" } else { "sw" });
        }
        #[cfg(target_os = "xous")]
        if self.use_hw && !self.parallel {
            if let Some(hw) = self.hw.as_mut() {
                return hw.permute(state);
            }
        }
        pool::cpu_permute(self.cpu, state)
    }

    /// CPU and combohash engine in parallel: the engine permutes `a` while the CPU permutes `b`.
    fn permute2(&mut self, a: &mut [u64; 25], b: &mut [u64; 25]) {
        #[cfg(target_os = "xous")]
        if self.use_hw && self.parallel {
            if let Some(hw) = self.hw.as_mut() {
                PERMS.fetch_add(2, Ordering::Relaxed);
                hw.start(a);
                pool::cpu_permute(self.cpu, b);
                hw.finish(a);
                return;
            }
        }
        self.permute(a);
        self.permute(b);
    }

    fn permute_many(&mut self, states: &mut [[u64; 25]]) {
        self.permute_many_lanes(states, 25);
    }

    fn permute_many_lanes(&mut self, states: &mut [[u64; 25]], lanes: usize) {
        if states.len() == 1 {
            return self.permute(&mut states[0]);
        }
        self.batch(pool::Work::States(states, lanes));
    }

    fn chains(&mut self, jobs: &mut [quazar_c12::hash::HashChain]) {
        self.batch(pool::Work::Chains(jobs));
    }

    fn cancelled(&self) -> bool {
        CANCEL.load(Ordering::Relaxed)
    }
}

enum SignWhat {
    Tx(FrameTxSigHash),
    Personal { chain_id: u64, account: [u8; 20], message: Vec<u8> },
    Typed { chain_id: u64, account: [u8; 20], domain: [u8; 32], structh: [u8; 32] },
}

struct App {
    /// Until the first `prebuild` after a start: a key built then shows on the boot screen.
    booting: bool,
    signer: Signer<Keccak>,
    sig: Box<[u8; SIG_LEN]>,
    origin: storage::SeedOrigin,
    security: security::State,
    store: Store,
    /// The keystore's key wrapping (device only).
    #[cfg(target_os = "xous")]
    chip_key: storage::Keystore,
    /// The seed's entropy (for showing the 24 words and for passphrase wallets).
    entropy: zeroize::Zeroizing<[u8; 32]>,
    /// The device holds a wallet. False on a brand new or erased device: everything that needs
    /// the seed is refused until NEW_WALLET or RESTORE.
    wallet_set: bool,
    /// The account the idle screen shows.
    idle_path: KeyPath,
    /// What the app last sent for the home screen (account, balance, address, check).
    home: Option<(u32, screen::Home)>,
    /// The token the app picked for the home screen's balance, and the account it is for.
    asset: Option<(u32, screen::AssetView)>,
    /// The release root of the clear-signing descriptors (SET_CLEAR_ROOT), once its signature
    /// by the release key built into this firmware checked out. Kept in RAM only.
    clear_root: Option<[u8; 32]>,
    /// The tripwire: armed and tripped, remembered across restarts (tripwire.rs).
    tw: tripwire::State,
    /// The wire's pins, set up when first needed.
    wire: Option<Box<dyn tripwire::Wire>>,
    /// A BIO core watches the wire (`biowire.rs`); else the CPU tests it (`wire`).
    #[cfg(target_os = "xous")]
    wire_on_bio: bool,
    /// Why the BIO core couldn't take the wire (TRIPWIRE status shows it).
    wire_note: String,
}

/// The release key's public key (leanSPHINCS, 36 bytes): the signer of the descriptors this device reads.
const CLEAR_PK: &[u8] = include_bytes!("clear_pk.bin");

/// Keccak-f[1600] permutations of one signing pass (~77k: the FORS trees, two lower hypertree
/// trees, and the randomizer and WOTS+C counter searches), for the signing screen's bar.
const SIGN_PERMS: u32 = 77_000;

/// Calls in one signed transaction (each is shown on its own page before the approval).
const MAX_BATCH: usize = 8;

/// The BIO core latched a wrong bit (always false without one).
fn biowire_tripped() -> bool {
    #[cfg(target_os = "xous")]
    return biowire::TRIPPED.load(Ordering::Relaxed);
    #[cfg(not(target_os = "xous"))]
    false
}

/// How often an idle device tests its tripwire.
const TRIPWIRE_EVERY: Duration = Duration::from_secs(3);

/// A long text message is read in pages of this many lines, up to this many pages.
const MESSAGE_PAGE_LINES: usize = 7;
const MESSAGE_PAGES: usize = 10;

/// A clear-signed call's lines as review pages: the lines wrapped to the screen, a page of
/// [`MESSAGE_PAGE_LINES`] each, the heading numbered when there are several pages.
fn clear_review_pages(heading: &str, lines: &[(Option<Tone>, String)]) -> Vec<(String, Vec<(Option<Tone>, String)>)> {
    let wrapped: Vec<(Option<Tone>, String)> =
        lines.iter().flat_map(|(t, l)| screen::wrap_lines(l).into_iter().map(move |w| (*t, w))).collect();
    let n = wrapped.len().div_ceil(MESSAGE_PAGE_LINES).max(1);
    wrapped
        .chunks(MESSAGE_PAGE_LINES)
        .enumerate()
        .map(|(i, c)| (if n > 1 { format!("{heading} ({}/{n})", i + 1) } else { heading.to_string() }, c.to_vec()))
        .collect()
}

impl App {
    /// The public key of `path`, building its key first if needed (a key generation: the
    /// 1,024-leaf top tree, ~565k permutations), with a working screen meanwhile.
    fn key(&mut self, path: KeyPath) -> quazar_signer::PublicKey {
        if let Some(pk) = self.signer.known_public_key(path) {
            return pk;
        }
        // accounts and keys are numbered from 1, as in the companion
        let which = if path.generation == 0 {
            format!("Account {}", path.account + 1)
        } else {
            format!("Account {}, key {}", path.account + 1, path.generation + 1)
        };
        ui::ui().show_working(
            "KEY",
            vec![format!("Preparing {which}"), "Once per account, per start".into()],
            quazar_lean_sphincs::KEYGEN_PERMUTATIONS,
        );
        let pk = self.signer.public_key(path);
        ui::ui().end_working();
        self.save_pk(path);
        pk
    }

    /// Build `path`'s key with the hashing pool (`engine` >= 2: CPU, engine and BIO cores; about 3x faster than the
    /// CPU alone) when its public key is already known (`Signer::prepare_checked` compares the result with it). A
    /// key whose public key isn't known yet, or a result that differs, is left to `Signer::prepare` on the CPU.
    fn prepare_fast(signer: &mut Signer<Keccak>, path: KeyPath, engine: u8) -> Result<(), Error> {
        if engine < 2 || signer.is_ready(path) || signer.known_public_key(path).is_none() || !signer.perm_mut().has_hw() {
            return Ok(());
        }
        signer.perm_mut().select(2);
        let r = signer.prepare_checked(path);
        signer.perm_mut().release();
        match r {
            Ok(true) => Ok(()),
            Ok(false) => {
                log::error!("key of {path:?} built with the hashing pool differs from the stored public key: building it on the CPU");
                pool::stat(19, 1);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Between requests: build the current account's key (`idle_path`) ahead of its first signature, so that
    /// signature doesn't wait for it. Only with a known public key to check against; a request that arrives
    /// meanwhile waits (the host sees PENDING / BUSY), and a signature would have built the key anyway.
    fn prebuild(&mut self) {
        let booting = std::mem::take(&mut self.booting);
        let path = self.idle_path;
        if !self.wallet_set || self.tw.tripped || self.signer.is_ready(path) || self.signer.known_public_key(path).is_none() {
            return;
        }
        if !self.signer.perm_mut().has_hw() {
            return;
        }
        JOB.store(6, Ordering::Relaxed);
        let t = Instant::now();
        let start = PERMS.load(Ordering::Relaxed);
        let which = format!("Account {}", path.account + 1);
        // the first one after a start stays on the boot screen ("Booting", with its progress); later ones (another
        // account chosen in the app) get the KEY screen
        if booting {
            ui::ui().show_boot_progress(start, quazar_lean_sphincs::KEYGEN_PERMUTATIONS);
        } else {
            ui::ui().show_working_since("KEY", vec![format!("Preparing {which}"), "Once per account, per start".into()], start, quazar_lean_sphincs::KEYGEN_PERMUTATIONS);
        }
        let r = Self::prepare_fast(&mut self.signer, path, 2);
        ui::ui().end_working();
        self.refresh_idle(path);
        JOB.store(0, Ordering::Relaxed);
        log::info!("{which}'s key built ahead in {} ms ({:?}, ready: {})", t.elapsed().as_millis(), r, self.signer.is_ready(path));
    }

    /// Take the stored public keys of every account back (two hashes each, no key generation).
    /// Records of another seed fail their tag and are ignored.
    fn load_pk_cache(&mut self) {
        let mut n = 0;
        for a in 0..storage::MAX_ACCOUNTS {
            if let Some(rec) = self.store.read(storage::PK_CACHE_SLOT + a as usize) {
                n += usize::from(self.signer.remember_public_key_record(KeyPath::new(a, 0), &rec));
            }
        }
        log::info!("public keys from the chip's storage: {n} of {}", storage::MAX_ACCOUNTS);
    }

    /// Keep `path`'s public key across restarts (generation 0 only: the account's address comes
    /// from it). A passphrase wallet is not kept: it lives in RAM until the next start.
    fn save_pk(&mut self, path: KeyPath) {
        if path.generation != 0 || path.account >= storage::MAX_ACCOUNTS || self.security.passphrase {
            return;
        }
        let Some(rec) = self.signer.public_key_record(path) else { return };
        let slot = storage::PK_CACHE_SLOT + path.account as usize;
        if self.store.read(slot) != Some(rec) && !self.store.write(slot, &rec) {
            log::warn!("could not store the public key of account {}", path.account + 1);
        }
    }

    fn path(payload: &[u8]) -> Option<KeyPath> {
        protocol::key_path(payload).map(|(a, g)| KeyPath::new(a, g))
    }

    fn get_public_key(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some(path) = Self::path(payload) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32");
        };
        let t = Instant::now();
        let pk = self.key(path);
        log::info!("public key {:?} derived in {} ms", path, t.elapsed().as_millis());
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&pk.seed_word());
        out.extend_from_slice(&pk.root_word());
        protocol::response(Status::Ok, &out)
    }

    /// Engine byte: 0 the CPU, 1 the combohash engine, 2 everything (CPU, engine, BIO cores), 3 and 4 the BIO
    /// cores and the CPU.
    fn check_engine(&mut self, engine: u8) -> Result<(), Vec<u8>> {
        let (use_hw, use_bio) = (engine == 1, engine >= 3);
        let k = self.signer.perm_mut();
        if (use_hw && !k.has_hw()) || (use_bio && !k.has_bio()) {
            return Err(protocol::error(Status::NoHardware, "requested Keccak hardware not available (emulator?)"));
        }
        Ok(())
    }

    /// Show `screen`, wait for Approve, then sign `what` with `engine`.
    /// Returns (signature metadata, signing time in ms); the signature is in `self.sig`.
    fn approve_and_sign(
        &mut self,
        path: KeyPath,
        engine: u8,
        screen: screen::Approval,
        what: SignWhat,
    ) -> Result<(quazar_signer::Signed, u32), Vec<u8>> {
        self.approve_pages_and_sign(path, engine, Vec::new(), screen, what)
    }

    /// Like `approve_and_sign`, with one review page per call first (a batch): each page needs a
    /// press on NEXT, a press on REJECT on any of them rejects everything; then the usual approval.
    fn approve_pages_and_sign(
        &mut self,
        path: KeyPath,
        engine: u8,
        pages: Vec<(String, Vec<(Option<Tone>, String)>)>,
        screen: screen::Approval,
        what: SignWhat,
    ) -> Result<(quazar_signer::Signed, u32), Vec<u8>> {
        // use the requested Keccak hardware when present, otherwise the CPU (e.g. emulator)
        let engine = if self.check_engine(engine).is_ok() { engine } else { 0 };
        // the signing PIN: refused up front without one, or when locked
        if ui::Ui::enabled() {
            if let Some(e) = self.pin_refusal() {
                return Err(e);
            }
        }
        if !ui::Ui::enabled() {
            return Err(protocol::error(Status::NoApprovalUi, "no display in this build: refusing to sign"));
        }
        // Sign while the approval and PIN screens are up: the signature is computed in the
        // background and released only after Approve and the right PIN; a reject, a timeout or
        // a wrong PIN cancels it (nothing leaves the device). Deterministic signing means the
        // work is the same whether it starts now or after the PIN.
        JOB.store(8, Ordering::Relaxed);
        log::info!("waiting for approval (signing meanwhile): {}", screen.heading);
        CANCEL.store(false, Ordering::Relaxed);
        let how = ["the CPU", "the Keccak engine", "Keccak engine + CPU", "a BIO core", "BIO core + CPU"][engine.min(4) as usize];
        let start = PERMS.load(Ordering::Relaxed);
        let expect = if self.signer.is_ready(path) { 0 } else { quazar_lean_sphincs::KEYGEN_PERMUTATIONS }
            + SIGN_PERMS
            + quazar_lean_sphincs::VERIFY_PERMUTATIONS;
        let (signer, sig, store) = (&mut self.signer, &mut self.sig, &mut self.store);
        let (decision, pin, r, ms) = std::thread::scope(|sc| {
            let person = sc.spawn(move || {
                let mut early = None;
                for (heading, lines) in pages {
                    match flows::review_page(&mut flows::DeviceIo, &heading, lines) {
                        Some(true) => {}
                        Some(false) => {
                            ui::ui().show_result(Tone::Bad, "REJECTED", vec!["Nothing was signed".into()]);
                            early = Some(ui::Decision::Reject);
                            break;
                        }
                        None => {
                            ui::ui().show_result(Tone::Warn, "TIMED OUT", vec!["Nothing was signed".into()]);
                            early = Some(ui::Decision::Timeout);
                            break;
                        }
                    }
                }
                let decision = match early {
                    Some(d) => d,
                    None => ui::ui().ask(screen::Screen::Approval(screen), ui::APPROVAL_TIMEOUT),
                };
                let pin = (decision == ui::Decision::Approve)
                    .then(|| flows::check_pin(&mut flows::DeviceIo, store, "Your PIN, to sign"));
                if pin == Some(flows::PinOk::Right) {
                    // the bar continues from the work already done behind the screens
                    ui::ui().show_working_since("SIGNING", vec!["leanSPHINCS on the chip".into(), how.into()], start, expect);
                } else {
                    CANCEL.store(true, Ordering::Relaxed);
                }
                (decision, pin)
            });
            // the key is built on the CPU, before switching to a hash engine: the public key
            // the signature is checked against never comes from the engine
            let t = Instant::now();
            let r = App::prepare_fast(signer, path, engine).and_then(|()| signer.prepare(path)).and_then(|()| {
                signer.perm_mut().select(engine);
                let r = match what {
                    SignWhat::Tx(h) => signer.sign_frame_tx(path, h, sig),
                    SignWhat::Personal { chain_id, account, message } => {
                        signer.sign_personal_message(path, chain_id, account, &message, sig)
                    }
                    SignWhat::Typed { chain_id, account, domain, structh } => {
                        signer.sign_typed_data(path, chain_id, account, &domain, &structh, sig)
                    }
                };
                signer.perm_mut().release();
                r
            });
            let ms = t.elapsed().as_millis() as u32;
            pool::stat(10, 1);
            pool::STATS[11].store(t.elapsed().as_micros() as u32, Ordering::Relaxed);
            let (decision, pin) = person.join().expect("approval thread");
            (decision, pin, r, ms)
        });
        CANCEL.store(false, Ordering::Relaxed);
        JOB.store(2, Ordering::Relaxed);
        match decision {
            ui::Decision::Approve => match pin {
                Some(flows::PinOk::Right) => {
                    // the wire is tested once more right before a signature leaves
                    if !self.tripwire_check() {
                        self.sig.fill(0);
                        return Err(Self::tripped_reply());
                    }
                    log::info!("approved on the device, PIN right")
                }
                Some(p) => {
                    self.sig.fill(0);
                    return Err(Self::pin_failure(p));
                }
                None => unreachable!("a PIN is asked after every approval"),
            },
            // the screen already shows REJECTED / TIMED OUT; the background work was dropped
            ui::Decision::Reject => {
                self.sig.fill(0);
                return Err(protocol::error(Status::Rejected, "rejected on the device"));
            }
            ui::Decision::Timeout => {
                self.sig.fill(0);
                return Err(protocol::error(Status::Rejected, "no decision within 60 s: rejected"));
            }
            ui::Decision::Unavailable => {
                self.sig.fill(0);
                return Err(protocol::error(Status::NoApprovalUi, "no display in this build: refusing to sign"));
            }
        }
        match r {
            Ok(s) => {
                ui::ui().show_result(
                    Tone::Good,
                    "SIGNED",
                    vec![
                        if ms < 1000 { format!("{ms} ms on the chip") } else { format!("{:.1} s on the chip", ms as f32 / 1000.0) },
                        "Checked before release".into(),
                    ],
                );
                self.refresh_idle(path);
                log::info!(
                    "signed in {ms} ms ({} keccak): verify hashes {}",
                    ["software", "combohash", "combohash+cpu", "bio", "bio+cpu"][engine.min(4) as usize],
                    s.verify_hashes
                );
                Ok((s, ms))
            }
            Err(Error::Fault) => {
                // the signature disagreed with itself or with the CPU check: wiped, not sent
                ui::ui().show_result(Tone::Bad, "FAULT", vec!["Signature withheld".into(), "Hash check failed".into()]);
                log::error!("fault detected while signing: signature wiped");
                Err(protocol::error(Status::SigningFailed, "fault detected while signing: the signature was withheld"))
            }
            Err(Error::Cancelled) => {
                // only a reject cancels, and that returned above
                ui::ui().show_result(Tone::Bad, "FAILED", vec!["Signing was cancelled".into()]);
                Err(protocol::error(Status::SigningFailed, "signing was cancelled"))
            }
        }
    }

    /// Development command (benchmarks, engine checks): sign a host-chosen 32-byte value.
    /// The signature covers `keccak256(0x19 "quazar test hash" 0x00 || hash)`, never the value
    /// itself, so it can't be a valid transaction (0x06 preimage) or message (0x19 0x51)
    /// signature, whatever the host sends. The reply carries that digest.
    fn sign_test(&mut self, payload: &[u8]) -> Vec<u8> {
        let (Some(path), true) = (Self::path(payload), payload.len() == 40 || payload.len() == 41) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32, hash (32) [, engine u8]");
        };
        let hash: [u8; 32] = payload[8..40].try_into().unwrap();
        let engine = payload.get(40).copied().unwrap_or(0);
        let code = format!("{:02X}{:02X}-{:02X}{:02X}", hash[0], hash[1], hash[2], hash[3]);
        let mut pre = b"\x19quazar test hash\x00".to_vec();
        pre.extend_from_slice(&hash);
        let digest = quazar_c12::hash::keccak256(&mut SoftKeccak, &pre);
        let screen = screen::Approval {
            tag: "TEST",
            heading: "Sign a test hash",
            big: Some((code, "")),
            rows: vec![
                Row::Warn("Test only: not valid on chain".into()),
                Row::Hex("Hash", hash.to_vec()),
            ],
        };
        match self.approve_and_sign(path, engine, screen, SignWhat::Tx(FrameTxSigHash::from_host_unverified(digest))) {
            Ok((s, ms)) => {
                let mut out = Vec::with_capacity(40 + SIG_LEN);
                                out.extend_from_slice(&s.verify_hashes.to_be_bytes());
                out.extend_from_slice(&ms.to_be_bytes());
                out.extend_from_slice(&digest);
                out.extend_from_slice(&self.sig[..]);
                protocol::response(Status::Ok, &out)
            }
            Err(reply) => reply,
        }
    }

    /// SIGN_TX: the device hashes and decodes the frame transaction itself, shows it, and
    /// signs the sig hash it computed.
    fn sign_tx(&mut self, payload: &[u8]) -> Vec<u8> {
        let (Some(path), true) = (Self::path(payload), payload.len() > 9) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32, engine u8, unsigned tx");
        };
        // engine byte bit 7: token hints follow (u16 length, then calls::parse_hints); bit 6: a
        // clear-signing bundle follows them (u16 length, then clear::Bundle: descriptors with proofs)
        let (engine, mut rest) = (payload[8] & 0x3f, &payload[9..]);
        let mut hints = Vec::new();
        if payload[8] & 0x80 != 0 {
            let Some(n) = rest.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else {
                return protocol::error(Status::BadRequest, "token hints: missing length");
            };
            match rest.get(2..2 + n).and_then(calls::parse_hints) {
                Some(h) => hints = h,
                None => return protocol::error(Status::BadRequest, "token hints: malformed"),
            }
            rest = &rest[2 + n..];
        }
        let mut bundle = clear::Bundle::default();
        if payload[8] & 0x40 != 0 {
            let Some(n) = rest.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else {
                return protocol::error(Status::BadRequest, "clear signing bundle: missing length");
            };
            let Some(root) = self.clear_root else {
                return protocol::error(Status::BadRequest, "clear signing bundle without a signed release root (SET_CLEAR_ROOT first)");
            };
            match rest.get(2..2 + n).and_then(|b| clear::Bundle::parse(b, &root)) {
                Some(b) => bundle = b,
                None => return protocol::error(Status::BadRequest, "clear signing bundle: malformed or not from the signed release"),
            }
            rest = &rest[2 + n..];
        }
        let preimage = rest;
        let tx = match frametx::decode(preimage) {
            Ok(t) => t,
            Err(e) => return protocol::error(Status::BadRequest, &format!("can't decode the frame tx: {e:?}")),
        };
        // our signature entry: ARBITRARY (0) with the C12 length elided
        if !tx.signatures.iter().any(|&(scheme, len)| scheme == 0 && len == SIG_LEN as u64) {
            return protocol::error(Status::BadRequest, "no ARBITRARY signature slot of 5,646 bytes for the leanSPHINCS signature");
        }
        let hash = quazar_c12::hash::keccak256(&mut SoftKeccak, preimage);
        let calls: Vec<&frametx::Frame> =
            tx.frames.iter().filter(|f| f.mode != frametx::MODE_VERIFY).collect();
        let total: u128 = calls.iter().map(|f| f.value).sum();
        let first = calls.first();
        // a sponsorship approval only through SIGN_SPONSOR, which shows what it pays for
        if keypolicy::approves_sponsorship(&calls) {
            return protocol::error(Status::BadRequest, "sponsorship approvals are signed with SIGN_SPONSOR only");
        }
        // a batch: every call gets its own review page, up to MAX_BATCH calls
        if calls.len() > MAX_BATCH {
            return protocol::error(Status::BadRequest, &format!("at most {MAX_BATCH} calls in one transaction"));
        }
        let batch = calls.len() > 1;
        // key rotation: only to this account's own next key on this device, and only in the
        // exact form checked here (anything else that calls rotateKey is refused)
        let rotation = keypolicy::rotation_target(&tx, &calls);
        if rotation.is_none() && keypolicy::rotates_key(&calls) {
            return protocol::error(Status::BadRequest, "rotateKey must be the only call, exactly rotateKey(next key): refused");
        }
        if let Some((seed, root)) = rotation {
            if path.generation + 1 >= storage::MAX_GENERATIONS {
                return protocol::error(Status::BadRequest, "this is the account's last key: there is no next key to switch to");
            }
            let next = self.key(KeyPath::new(path.account, path.generation + 1));
            if next.seed_word() != seed || next.root_word() != root {
                return protocol::error(Status::BadRequest, "rotateKey to a key that is not this account's next key on this device: refused");
            }
        }
        // each call in the words of its signed descriptor, where the bundle has one that fits
        let clear_pages: Vec<Option<clear::Rendered>> = calls.iter().map(|f| clear::render(&bundle, tx.chain_id, tx.sender, f)).collect();
        let mut rows = Vec::new();
        let mut big_value = true;
        let (tag, heading) = match first {
            Some(_) if batch => {
                rows.push(Row::Kv("Calls", calls.len().to_string()));
                big_value = total > 0;
                ("BATCH", "Approve all calls")
            }
            Some(f) if f.target.is_some() && f.data_len == 0 => {
                rows.push(Row::Addr("To", f.target.unwrap()));
                ("SEND", "Send")
            }
            Some(f) if f.target.is_none() => {
                rows.push(Row::Kv("Code", format!("{} bytes", f.data_len)));
                ("DEPLOY", "BLIND: deploy a contract")
            }
            // a call with a signed descriptor: its words, each on a review page before this screen
            Some(f) if clear_pages.first().is_some_and(|p| p.is_some()) => {
                let r = clear::render(&bundle, tx.chain_id, tx.sender, f).unwrap();
                big_value = total > 0;
                rows.push(Row::Kv("Action", r.intent.clone()));
                ("CLEAR", "Approve")
            }
            // a contract call: decoded where the device knows it, marked BLIND where not
            Some(f) => {
                let v = calls::describe(f, &hints);
                big_value = v.big_value || total > 0;
                rows.extend(v.rows);
                (v.tag, v.heading)
            }
            None => ("TX", "Approve only"),
        };
        // which of the seed's accounts signs (the companion names them Account 1..8)
        rows.push(Row::Kv("From", format!("Account {}", path.account + 1)));
        match frametx::sponsor_of(&tx) {
            // gas sponsorship: someone else's account pays
            Some(s) => {
                rows.push(Row::Kv("Gas paid by", frametx::short_addr(&s)));
                rows.push(Row::Kv("Fee (sponsor pays)", format!("{} ETH", frametx::eth(tx.max_fee))));
            }
            None => rows.push(Row::Kv("Max network fee", format!("{} ETH", frametx::eth(tx.max_fee)))),
        }
        rows.push(Row::Kv("Chain / nonce", format!("{} / {}", tx.chain_id, tx.nonce_seq)));
        let screen = screen::Approval { tag, heading, big: big_value.then(|| (frametx::eth(total), "ETH")), rows };
        let screen = if rotation.is_some() {
            let gens = storage::MAX_GENERATIONS;
            screen::Approval {
                tag: "ROTATE",
                heading: "Switch to the next key",
                big: None,
                rows: vec![
                    Row::Kv("Account", format!("Account {}", path.account + 1)),
                    Row::Kv("Current key", format!("Key {} of {gens}", path.generation + 1)),
                    Row::Kv("New key", format!("Key {} of {gens}", path.generation + 2)),
                    Row::Kv("Checked", "key from this device".into()),
                    Row::Kv("Max network fee", format!("{} ETH", frametx::eth(tx.max_fee))),
                    Row::Kv("Chain / nonce", format!("{} / {}", tx.chain_id, tx.nonce_seq)),
                ],
            }
        } else {
            screen
        };
        let pages: Vec<(String, Vec<(Option<Tone>, String)>)> =
            if rotation.is_some() {
                Vec::new()
            } else if batch {
                calls
                    .iter()
                    .zip(&clear_pages)
                    .enumerate()
                    .flat_map(|(i, (f, r))| match r {
                        Some(r) => clear_review_pages(&format!("Call {} of {}: {}", i + 1, calls.len(), r.intent), &r.lines),
                        None => {
                            let (h, lines) = calls::page(f, &hints);
                            vec![(format!("Call {} of {}: {h}", i + 1, calls.len()), lines)]
                        }
                    })
                    .collect()
            } else {
                match clear_pages.first() {
                    Some(Some(r)) => clear_review_pages(&r.intent, &r.lines),
                    _ => Vec::new(),
                }
            };
        match self.approve_pages_and_sign(path, engine, pages, screen, SignWhat::Tx(FrameTxSigHash::from_host_unverified(hash))) {
            Ok((s, ms)) => {
                let mut out = Vec::with_capacity(40 + SIG_LEN);
                                out.extend_from_slice(&s.verify_hashes.to_be_bytes());
                out.extend_from_slice(&ms.to_be_bytes());
                out.extend_from_slice(&hash);
                out.extend_from_slice(&self.sig[..]);
                protocol::response(Status::Ok, &out)
            }
            Err(reply) => reply,
        }
    }

    /// SIGN_SPONSOR: pay the gas of another account's frame transaction. The host sends that
    /// sponsored tx and this account's approval tx. The device decodes both, checks the
    /// sponsored tx has a pay frame for the approval tx's sender and that the approval's only
    /// call is `recordSponsor(sig hash of the sponsored tx)` on the sponsored tx's sender,
    /// shows whose transaction it pays for and the most it can cost, and signs the approval.
    fn sign_sponsor(&mut self, payload: &[u8]) -> Vec<u8> {
        let (Some(path), true) = (Self::path(payload), payload.len() > 13) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32, engine u8, len u32, sponsored tx, approval tx");
        };
        let engine = payload[8];
        let n = u32::from_be_bytes(payload[9..13].try_into().unwrap()) as usize;
        if payload.len() < 13 + n {
            return protocol::error(Status::BadRequest, "sponsored tx length past the payload");
        }
        let (sponsored, approval) = (&payload[13..13 + n], &payload[13 + n..]);
        let (s, a) = match (frametx::decode(sponsored), frametx::decode(approval)) {
            (Ok(s), Ok(a)) => (s, a),
            _ => return protocol::error(Status::BadRequest, "can't decode the frame transactions"),
        };
        let s_hash = quazar_c12::hash::keccak256(&mut SoftKeccak, sponsored);
        let a_calls: Vec<&frametx::Frame> = a.frames.iter().filter(|f| f.mode != frametx::MODE_VERIFY).collect();
        if keypolicy::approval_target(&a_calls, s.sender) != Some(s_hash) {
            return protocol::error(Status::BadRequest, "the approval tx does not approve exactly this sponsored tx");
        }
        if frametx::sponsor_of(&s) != Some(a.sender) || s.sender == a.sender || s.chain_id != a.chain_id {
            return protocol::error(Status::BadRequest, "the sponsored tx has no pay frame for this account");
        }
        if !a.signatures.iter().any(|&(scheme, len)| scheme == 0 && len == SIG_LEN as u64) {
            return protocol::error(Status::BadRequest, "no ARBITRARY signature slot of 5,646 bytes for the leanSPHINCS signature");
        }
        let a_hash = quazar_c12::hash::keccak256(&mut SoftKeccak, approval);
        let calls: Vec<&frametx::Frame> = s.frames.iter().filter(|f| f.mode != frametx::MODE_VERIFY).collect();
        let total: u128 = calls.iter().map(|f| f.value).sum();
        let what = match calls.first() {
            Some(f) if calls.len() == 1 && f.data_len == 0 => format!("send {} ETH", frametx::eth(total)),
            Some(_) if calls.len() == 1 => "a contract call".to_string(),
            Some(_) => format!("{} calls", calls.len()),
            None => "no calls".to_string(),
        };
        // the most this costs the sponsor: their tx's fee plus this approval's fee
        let screen = screen::Approval {
            tag: "SPONSOR",
            heading: "Pay gas for another account",
            big: Some((frametx::eth(s.max_fee + a.max_fee), "ETH")),
            rows: vec![
                Row::Addr("For", s.sender),
                Row::Kv("Their tx", what),
                Row::Kv("Paid by", format!("Account {}", path.account + 1)),
                Row::Kv("Chain / nonce", format!("{} / {}", s.chain_id, s.nonce_seq)),
            ],
        };
        match self.approve_and_sign(path, engine, screen, SignWhat::Tx(FrameTxSigHash::from_host_unverified(a_hash))) {
            Ok((st, ms)) => {
                let mut out = Vec::with_capacity(40 + SIG_LEN);
                                out.extend_from_slice(&st.verify_hashes.to_be_bytes());
                out.extend_from_slice(&ms.to_be_bytes());
                out.extend_from_slice(&a_hash);
                out.extend_from_slice(&self.sig[..]);
                protocol::response(Status::Ok, &out)
            }
            Err(reply) => reply,
        }
    }

    /// SIGN_MESSAGE: personal_sign (kind 0) or EIP-712 (kind 1), for ERC-1271 checks by the
    /// account at `account` on `chain_id`.
    fn sign_message(&mut self, payload: &[u8]) -> Vec<u8> {
        let (Some(path), true) = (Self::path(payload), payload.len() >= 8 + 1 + 8 + 20 + 1) else {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32, engine u8, chain u64, account 20, kind u8, data");
        };
        let engine = payload[8];
        let chain_id = u64::from_be_bytes(payload[9..17].try_into().unwrap());
        let account: [u8; 20] = payload[17..37].try_into().unwrap();
        let kind = payload[37];
        let data = &payload[38..];
        let who = Row::Kv("From", format!("Account {}", path.account + 1));
        let addr = Row::Kv("Address", frametx::short_addr(&account));
        let chain = Row::Kv("Chain", chain_id.to_string());
        let mut pages: Vec<(String, Vec<(Option<Tone>, String)>)> = Vec::new();
        let (screen, what) = match kind {
            0 => {
                // the whole message must be on the screen, or the screen says it isn't; a long
                // text (a sign-in message) is read page by page before the approval
                let (body, heading) = match core::str::from_utf8(data) {
                    Ok(t) if t.chars().all(|c| !c.is_control() || c == '\n') => {
                        let flat = t.replace('\n', " ");
                        let lines = screen::wrap_lines(&flat);
                        let whole = screen::text_fits(&flat);
                        if !whole && lines.len() <= MESSAGE_PAGES * MESSAGE_PAGE_LINES {
                            let chunks: Vec<&[String]> = lines.chunks(MESSAGE_PAGE_LINES).collect();
                            pages = chunks
                                .iter()
                                .enumerate()
                                .map(|(i, c)| (format!("Message part {} of {}", i + 1, chunks.len()), vec![(None, c.join(" "))]))
                                .collect();
                            (Row::Kv("Length", format!("{} characters", flat.chars().count())), "Sign the message you read")
                        } else {
                            (Row::Text(flat), if whole { "Sign a message" } else { "BLIND: only the start shown" })
                        }
                    }
                    _ => (
                        Row::Hex("Raw bytes", data[..data.len().min(32)].to_vec()),
                        if data.len() <= 32 { "Sign binary data" } else { "BLIND: binary, start shown" },
                    ),
                };
                let screen = screen::Approval { tag: "MESSAGE", heading, big: None, rows: vec![body, who, addr, chain] };
                (screen, SignWhat::Personal { chain_id, account, message: data.to_vec() })
            }
            1 if data.len() == 64 => {
                let domain: [u8; 32] = data[..32].try_into().unwrap();
                let structh: [u8; 32] = data[32..].try_into().unwrap();
                let screen = screen::Approval {
                    tag: "TYPED DATA",
                    // the device gets only the two EIP-712 hashes, not the fields
                    heading: "BLIND: EIP-712, hashes only",
                    big: None,
                    rows: vec![Row::Hex("Domain hash", domain.to_vec()), Row::Hex("Message hash", structh.to_vec()), who, addr, chain],
                };
                (screen, SignWhat::Typed { chain_id, account, domain, structh })
            }
            _ => return protocol::error(Status::BadRequest, "kind 0 (personal) or 1 (typed: domain 32 + struct 32)"),
        };
        match self.approve_pages_and_sign(path, engine, pages, screen, what) {
            Ok((s, ms)) => {
                let mut out = Vec::with_capacity(36 + SIG_LEN);
                out.extend_from_slice(&ms.to_be_bytes());
                out.extend_from_slice(&s.digest);
                out.extend_from_slice(&self.sig[..]);
                protocol::response(Status::Ok, &out)
            }
            Err(reply) => reply,
        }
    }
}

impl App {
    /// SET_HOME: the app's view of an account (balance, address) for the home screen. The
    /// address is checked against this device's own key when the key is known: CREATE2 by the
    /// factory, salt `keccak(pkSeed, pkRoot, 0)`, init code + `abi.encode(verifier, pkSeed,
    /// pkRoot)` (QuazarFactory.getAddress).
    fn set_home(&mut self, p: &[u8]) -> Vec<u8> {
        if p.len() < 80 {
            return protocol::error(Status::BadRequest, "expected account u32, balance u128, address, factory, verifier, init code");
        }
        let account = u32::from_be_bytes(p[0..4].try_into().unwrap());
        if account >= storage::MAX_ACCOUNTS {
            return protocol::error(Status::BadRequest, "no such account");
        }
        let balance = u128::from_be_bytes(p[4..20].try_into().unwrap());
        let address: [u8; 20] = p[20..40].try_into().unwrap();
        let (factory, verifier, init) = (&p[40..60], &p[60..80], &p[80..]);
        let address_ok = self.signer.known_public_key(KeyPath::new(account, 0)).filter(|_| !init.is_empty()).map(|pk| {
            let (seed, root) = (pk.seed_word(), pk.root_word());
            let mut args = [0u8; 96];
            args[12..32].copy_from_slice(verifier);
            args[32..64].copy_from_slice(&seed);
            args[64..96].copy_from_slice(&root);
            let k = |parts: &[&[u8]]| {
                let mut perm = SoftKeccak;
                let mut h = quazar_c12::hash::Keccak256::new(&mut perm);
                for x in parts {
                    h.update(x);
                }
                h.finalize()
            };
            let code_hash = k(&[init, &args]);
            let salt = k(&[&seed, &root, &[0u8; 32]]);
            let a = k(&[&[0xff], factory, &salt, &code_hash]);
            a[12..] == address
        });
        if address_ok == Some(false) {
            log::warn!("SET_HOME: the app's address for account {} is not this device's", account + 1);
        }
        self.home = Some((account, screen::Home { balance: Some(balance), address: Some(address), address_ok, app_seen: true, asset: None }));
        self.show_account(account);
        protocol::response(Status::Ok, &[address_ok.map_or(2, |ok| ok as u8)])
    }

    /// SET_CLEAR_ROOT: empty payload answers the root in force (32 zero bytes: none). Otherwise
    /// root (32) and the release key's signature (5,646 bytes): the root is taken only if the
    /// signature verifies under the key built into this firmware.
    fn set_clear_root(&mut self, p: &[u8]) -> Vec<u8> {
        if p.is_empty() {
            return protocol::response(Status::Ok, &self.clear_root.unwrap_or([0; 32]));
        }
        let Some(root) = p.get(..32).and_then(|r| <[u8; 32]>::try_from(r).ok()) else {
            return protocol::error(Status::BadRequest, "expected root (32), signature");
        };
        if !clear::verify_release(CLEAR_PK, &root, &p[32..]) {
            return protocol::error(Status::BadRequest, "the descriptor release is not signed by this firmware's release key");
        }
        self.clear_root = Some(root);
        protocol::response(Status::Ok, &root)
    }

    /// SET_ASSET: which token the home screen shows in place of the ETH balance (kept apart from
    /// SET_HOME, which the app sends on every refresh). An empty symbol goes back to ETH.
    fn set_asset(&mut self, p: &[u8]) -> Vec<u8> {
        if p.len() < 21 {
            return protocol::error(Status::BadRequest, "expected account u32, decimals u8, amount u128, symbol");
        }
        let account = u32::from_be_bytes(p[0..4].try_into().unwrap());
        if account >= storage::MAX_ACCOUNTS {
            return protocol::error(Status::BadRequest, "no such account");
        }
        let (decimals, amount) = (p[4], u128::from_be_bytes(p[5..21].try_into().unwrap()));
        let symbol = &p[21..];
        if symbol.is_empty() {
            if matches!(&self.asset, Some((a, _)) if *a == account) {
                self.asset = None;
            }
        } else {
            let ok = symbol.len() <= 11 && symbol.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c)) && decimals <= 36;
            if !ok {
                return protocol::error(Status::BadRequest, "a symbol of 1..=11 characters (letters, digits . _ -) and at most 36 decimals");
            }
            let symbol = String::from_utf8_lossy(symbol).into_owned();
            self.asset = Some((account, screen::AssetView { symbol, decimals, amount }));
        }
        self.show_account(account);
        protocol::response(Status::Ok, &[])
    }

    /// The app shows `account` now (SET_HOME / SET_ASSET). If that's another account whose key isn't built yet, the
    /// device builds it first, on its own KEY screen, and shows the account after: its first signature is then as
    /// quick as any other.
    fn show_account(&mut self, account: u32) {
        let path = KeyPath::new(account, self.idle_path.generation);
        if path != self.idle_path {
            self.idle_path = path;
            self.prebuild();
        }
        self.refresh_idle(path);
    }

    fn refresh_idle(&mut self, path: KeyPath) {
        self.idle_path = path;
        self.security.pin_tries = storage::pin_tries_left(&mut self.store);
        self.security.pin_set = storage::pin_is_set(&mut self.store);
        if self.tw.tripped {
            ui::ui().set_idle(screen::Screen::Result {
                tone: Tone::Bad,
                word: "LOCKED".into(),
                lines: vec![
                    "Tripwire tripped".into(),
                    "The wire was cut or".into(),
                    "changed. Reset the PIN".into(),
                    "with your 24 words".into(),
                ],
            });
            return;
        }
        if !self.wallet_set {
            ui::ui().set_idle(screen::Screen::Result {
                tone: Tone::Warn,
                word: "SET UP".into(),
                lines: vec!["No wallet yet".into(), "Open the Quazar app on".into(), "your computer: create".into(), "a new wallet or restore".into()],
            });
            return;
        }
        let mut home = match &self.home {
            Some((a, h)) if *a == path.account => h.clone(),
            Some(_) => screen::Home { app_seen: true, ..Default::default() },
            None => screen::Home::default(),
        };
        home.asset = self.asset.as_ref().filter(|(a, _)| *a == path.account).map(|(_, v)| v.clone());
        ui::ui().set_idle(screen::Screen::Idle {
            account: path.account,
            home,
            trust: self.security.trust(),
            passphrase: self.security.passphrase,
        });
    }

    // ------------------------------------------------------------ PIN, recovery words, wipe

    /// Use `entropy` as the wallet seed (no passphrase) from now on.
    fn use_entropy(&mut self, entropy: zeroize::Zeroizing<[u8; 32]>, origin: storage::SeedOrigin) {
        self.signer.replace_seed(Seed::from_bytes(mnemonic_from_entropy(&entropy).to_seed_normalized("")));
        self.load_pk_cache();
        self.entropy = entropy;
        self.origin = origin;
        self.security.passphrase = false;
        self.wallet_set = true;
        self.security.wallet = true;
    }

    /// Store `entropy` as the seed (wrapped on the device) and switch to it.
    fn install_entropy(&mut self, entropy: zeroize::Zeroizing<[u8; 32]>, origin: storage::SeedOrigin) -> bool {
        #[cfg(target_os = "xous")]
        let wrap: Option<&mut dyn storage::SeedWrap> = Some(&mut self.chip_key);
        #[cfg(not(target_os = "xous"))]
        let wrap: Option<&mut dyn storage::SeedWrap> = None;
        match storage::replace_entropy(&mut self.store, wrap, &entropy) {
            Some(protection) => {
                self.security.seed = protection;
                self.use_entropy(entropy, origin);
                true
            }
            None => {
                log::error!("could not store the new seed");
                false
            }
        }
    }

    /// NEW_WALLET: a seed from the TRNG; its 24 words are shown on the device, nowhere else.
    fn create_wallet(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        if self.wallet_set {
            return protocol::error(Status::BadRequest, "this device already has a wallet: erase it first (Settings)");
        }
        let mut io = flows::DeviceIo;
        let entropy = storage::fresh_entropy();
        let words = mnemonic_from_entropy(&entropy);
        let reply = if !flows::show_phrase(&mut io, &words) {
            Self::cancelled()
        } else if self.install_entropy(entropy, storage::SeedOrigin::Created) {
            let _ = self.key(KeyPath::new(0, 0));
            io.result(Tone::Good, "WALLET READY", vec!["Your words are on paper".into(), "Now choose a PIN".into()]);
            protocol::response(Status::Ok, b"created")
        } else {
            io.result(Tone::Bad, "FAILED", vec!["Couldn't store the new seed".into()]);
            protocol::error(Status::StoreFailed, "could not store the new seed")
        };
        self.refresh_idle(KeyPath::new(0, 0));
        reply
    }

    /// Back to a brand new device: no seed, no PIN, no cached keys.
    fn erase_wallet(&mut self) {
        storage::wipe_wallet(&mut self.store);
        self.entropy = zeroize::Zeroizing::new([0u8; 32]);
        self.signer.replace_seed(Seed::from_bytes(mnemonic_from_entropy(&self.entropy).to_seed_normalized("")));
        self.wallet_set = false;
        self.security.wallet = false;
        self.security.passphrase = false;
        self.home = None;
        self.asset = None;
    }

    /// SET_PIN: choose the signing PIN, or change it (the current one first).
    fn set_pin(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        let new = if storage::pin_is_set(&mut self.store) {
            match flows::change_pin(&mut io, &mut self.store) {
                None => return Self::cancelled(),
                Some(None) => return protocol::error(Status::Rejected, "wrong PIN: unchanged"),
                Some(Some(p)) => p,
            }
        } else {
            match flows::choose_pin(&mut io, "Choose a signing PIN") {
                None => return Self::cancelled(),
                Some(p) => p,
            }
        };
        self.store_pin(&mut io, new)
    }

    /// RESET_PIN: forgot the PIN: this wallet's 24 words on the device, then a new PIN.
    fn reset_pin(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        match flows::forgot_pin(&mut io, &self.entropy) {
            None => Self::cancelled(),
            Some(None) => protocol::error(Status::Rejected, "those words are another wallet's: PIN unchanged"),
            Some(Some(p)) => {
                // the words are right: the tripwire's lock lifts only for a wire that tests right
                let mut tw = self.tw;
                let outcome = tripwire::reset(&mut tw, || self.wire_ok());
                if outcome == tripwire::Reset::StillLocked {
                    io.result(Tone::Bad, "STILL LOCKED", vec!["The tripwire reads wrong".into(), "Put the wire back and restart".into()]);
                    return protocol::error(Status::Tripped, "the tripwire wire still tests wrong: the device stays locked");
                }
                if outcome != tripwire::Reset::Nothing {
                    self.tw = tw;
                    self.tw.save(&mut self.store);
                }
                self.store_pin(&mut io, p)
            }
        }
    }

    // ------------------------------------------------------------ the tripwire

    fn tripped_reply() -> Vec<u8> {
        protocol::error(Status::Tripped, "tripwire tripped: the device is locked until the PIN is reset with your 24 recovery words (and the wire reads right)")
    }

    /// The BIO core watching the wire (`biowire.rs`) is running: it, not the CPU test, decides.
    #[cfg(target_os = "xous")]
    fn bio_wire(&self) -> bool {
        self.wire_on_bio
    }
    #[cfg(not(target_os = "xous"))]
    fn bio_wire(&self) -> bool {
        false
    }

    /// The wire reads right now: the BIO core has seen no wrong bit since this start and keeps reporting, or (no BIO
    /// core) a CPU test passes.
    fn wire_ok(&mut self) -> bool {
        #[cfg(target_os = "xous")]
        if self.bio_wire() {
            return !biowire::TRIPPED.load(Ordering::Relaxed) && biowire::alive();
        }
        self.wire_test().is_ok()
    }

    /// One test of the wire from the CPU (a fresh random pattern from the TRNG): builds without a BIO core for it.
    fn wire_test(&mut self) -> Result<(), tripwire::Fault> {
        let wire = self.wire.get_or_insert_with(|| {
            #[cfg(target_os = "xous")]
            let w: Box<dyn tripwire::Wire> = Box::new(tripwire::IoxWire::new());
            #[cfg(not(target_os = "xous"))]
            let w: Box<dyn tripwire::Wire> = Box::new(tripwire::SimWire::new());
            w
        });
        tripwire::test(&mut **wire, &mut |b| getrandom::getrandom(b).is_ok())
    }

    /// The tripwire is always on: a wire that reads wrong (once is enough) trips the device. `true`: carry on. A
    /// device with no wallet has nothing to lock: it refuses until the wire reads right, without a lock to lift.
    fn tripwire_check(&mut self) -> bool {
        if self.tw.tripped {
            return false;
        }
        let fault = if self.wire_ok() {
            None
        } else if self.bio_wire() {
            Some(if biowire_tripped() { "the BIO core saw the signal come back wrong" } else { "the BIO core watching the wire stopped" })
        } else {
            Some("the CPU's test pattern came back wrong")
        };
        match fault {
            None => true,
            Some(_) if !self.wallet_set => false,
            Some(fault) => {
                log::error!("tripwire tripped: {fault}");
                self.sig.fill(0);
                if !tripwire::trip(&mut self.store, &mut self.tw) {
                    log::error!("could not store the tripwire state");
                }
                self.refresh_idle(self.idle_path);
                false
            }
        }
    }

    /// TRIPWIRE: 0 status (always armed: 1, tripped, the wire reads right, the BIO core watches it). It is always on:
    /// there is nothing to arm or disarm.
    fn tripwire_cmd(&mut self, p: &[u8]) -> Vec<u8> {
        let status = |app: &mut Self| {
            let ok = app.wire_ok() as u8;
            let mut p = vec![1, app.tw.tripped as u8, ok, app.bio_wire() as u8];
            p.extend_from_slice(app.wire_note.as_bytes());
            protocol::response(Status::Ok, &p)
        };
        match p.first() {
            Some(0) | None => status(self),
            Some(_) => protocol::error(Status::BadRequest, "the tripwire is always on: nothing to arm or disarm"),
        }
    }

    fn store_pin(&mut self, io: &mut dyn flows::Io, pin: u8) -> Vec<u8> {
        let reply = if storage::set_pin(&mut self.store, pin) {
            io.result(Tone::Good, "PIN SET", vec!["Asked for every signature".into(), format!("{} wrong in a row lock signing", storage::PIN_TRIES)]);
            protocol::response(Status::Ok, b"PIN set")
        } else {
            io.result(Tone::Bad, "FAILED", vec!["Couldn't store the PIN".into()]);
            protocol::error(Status::StoreFailed, "could not store the PIN")
        };
        self.refresh_idle(self.idle_path);
        reply
    }

    fn no_display() -> Option<Vec<u8>> {
        (!ui::Ui::enabled()).then(|| protocol::error(Status::NoApprovalUi, "no display in this build"))
    }

    fn cancelled() -> Vec<u8> {
        protocol::error(Status::Rejected, "cancelled on the device")
    }

    /// SHOW_PHRASE: the PIN again, then the 24 words on the device's screen.
    fn show_phrase(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        if let Some(e) = self.pin_refusal() {
            return e;
        }
        let reply = match flows::check_pin(&mut io, &mut self.store, "Your PIN, to show the recovery words") {
            flows::PinOk::Right => {
                let m = mnemonic_from_entropy(&self.entropy);
                if flows::show_phrase(&mut io, &m) { protocol::response(Status::Ok, b"shown") } else { Self::cancelled() }
            }
            r => Self::pin_failure(r),
        };
        self.refresh_idle(self.idle_path);
        reply
    }

    /// SHOW_KEY: the PIN, then an account key's private seed on the device's screen.
    fn show_key(&mut self, p: &[u8]) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        if p.len() != 8 {
            return protocol::error(Status::BadRequest, "expected account u32, generation u32");
        }
        let (account, generation) = (u32::from_be_bytes(p[0..4].try_into().unwrap()), u32::from_be_bytes(p[4..8].try_into().unwrap()));
        if account >= storage::MAX_ACCOUNTS || generation >= storage::MAX_GENERATIONS {
            return protocol::error(Status::BadRequest, "no such key");
        }
        if self.security.passphrase {
            return protocol::error(Status::BadRequest, "not available while a passphrase wallet is in use");
        }
        if let Some(e) = self.pin_refusal() {
            return e;
        }
        let mut io = flows::DeviceIo;
        let reply = match flows::check_pin(&mut io, &mut self.store, "Your PIN, to show the private key") {
            flows::PinOk::Right => {
                let seed = Seed::from_bytes(mnemonic_from_entropy(&self.entropy).to_seed_normalized(""));
                let key = zeroize::Zeroizing::new(derive_sk_seed(&seed, KeyPath::new(account, generation)));
                if flows::show_key(&mut io, account, generation, &key) { protocol::response(Status::Ok, b"shown") } else { Self::cancelled() }
            }
            r => Self::pin_failure(r),
        };
        self.refresh_idle(self.idle_path);
        reply
    }

    /// RESTORE: 24 words entered on the device replace the seed.
    fn restore(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        let reply = match flows::restore(&mut io) {
            Some(m) => {
                let (bytes, len) = m.to_entropy_array();
                if len != 32 {
                    protocol::error(Status::BadRequest, "only 24-word phrases")
                } else {
                    let mut e = zeroize::Zeroizing::new([0u8; 32]);
                    e.copy_from_slice(&bytes[..32]);
                    if self.install_entropy(e, storage::SeedOrigin::Restored) {
                        let _ = self.key(KeyPath::new(0, 0));
                        io.result(Tone::Good, "RESTORED", vec!["Your wallet is back".into()]);
                        protocol::response(Status::Ok, b"restored")
                    } else {
                        io.result(Tone::Bad, "FAILED", vec!["Couldn't store the seed".into()]);
                        protocol::error(Status::StoreFailed, "could not store the restored seed")
                    }
                }
            }
            None => Self::cancelled(),
        };
        self.refresh_idle(KeyPath::new(0, 0));
        reply
    }

    /// WIPE: erase the wallet, make a new one and a new PIN.
    fn wipe(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        let reply = if flows::confirm_wipe(&mut io) {
            self.erase_wallet();
            // no wallet, nothing locked: a trip is forgotten (a device without a wallet still refuses everything
            // until the wire reads right; the BIO core's latch clears at the next start)
            if self.tw.tripped {
                self.tw.tripped = false;
                if !self.tw.save(&mut self.store) {
                    log::error!("could not store the tripwire state");
                }
            }
            io.result(Tone::Good, "ERASED", vec!["No wallet on this device".into(), "Set it up again in the app".into()]);
            protocol::response(Status::Ok, b"wiped")
        } else {
            Self::cancelled()
        };
        self.refresh_idle(KeyPath::new(0, 0));
        reply
    }

    /// Refuse before anything is shown: no PIN yet, or signing locked.
    fn pin_refusal(&mut self) -> Option<Vec<u8>> {
        if !storage::pin_is_set(&mut self.store) {
            return Some(protocol::error(Status::NoPin, "no signing PIN yet: set one first (the companion's setup, or SET_PIN)"));
        }
        (storage::pin_tries_left(&mut self.store) == 0)
            .then(|| protocol::error(Status::PinLocked, "PIN locked after 5 wrong tries: reset it with your 24 recovery words"))
    }

    fn pin_failure(r: flows::PinOk) -> Vec<u8> {
        match r {
            flows::PinOk::Wrong(n) => protocol::error(Status::Rejected, &format!("wrong PIN ({n} tries left): nothing was signed")),
            flows::PinOk::Locked => {
                protocol::error(Status::PinLocked, "PIN locked after 5 wrong tries: reset it with your 24 recovery words")
            }
            _ => protocol::error(Status::Rejected, "no PIN entered: nothing was signed"),
        }
    }

    /// PASSPHRASE: switch to the wallet of the 24 words plus a passphrase (until restart).
    fn passphrase(&mut self) -> Vec<u8> {
        if let Some(e) = Self::no_display() {
            return e;
        }
        let mut io = flows::DeviceIo;
        let reply = match flows::passphrase(&mut io) {
            Some(p) => {
                let seed = mnemonic_from_entropy(&self.entropy).to_seed_normalized(&p);
                self.signer.replace_seed(Seed::from_bytes(seed));
                self.security.passphrase = !p.is_empty();
                self.load_pk_cache(); // the standard wallet's keys come back; a passphrase wallet's records fail the tag
                drop(zeroize::Zeroizing::new(p));
                io.result(
                    Tone::Good,
                    if self.security.passphrase { "PASSPHRASE" } else { "STANDARD" },
                    vec![if self.security.passphrase { "Passphrase wallet in use".into() } else { "Standard wallet in use".into() }],
                );
                protocol::response(Status::Ok, &[self.security.passphrase as u8])
            }
            None => Self::cancelled(),
        };
        self.refresh_idle(KeyPath::new(0, 0));
        reply
    }

    fn info(&mut self) -> Vec<u8> {
        fn approval_text() -> String {
            #[cfg(all(target_os = "xous", feature = "panel"))]
            return format!("the panel and buttons on the board (panel: {})", panel::status());
            #[allow(unreachable_code)]
            if ui::Ui::enabled() {
                "virtual display (vdisplay; dev only, the laptop draws the screen)".into()
            } else {
                "none: signing is refused".into()
            }
        }
        let state = if cfg!(target_os = "xous") {
            format!("keystore slots, PIN attempts in one-way counter {}", storage::PIN_OWC)
        } else {
            "host file (emulator, not secret, not one-way)".into()
        };
        let text = format!(
            "{VERSION}\nseed: {} (TRNG entropy, keystore slots {}..={})\nstate: {state}\nscheme: leanSPHINCS, stateless (no signature counters)\ncombohash engine: {}\nBIO keccak: {}\napproval: {}\nfault checks: each signature verified by the signing engine, then again on the CPU (software Keccak); not signed twice\n{}",
            match self.origin {
                storage::SeedOrigin::Created => "created on this boot",
                storage::SeedOrigin::Loaded => "loaded from the keystore",
                storage::SeedOrigin::Replaced => "NEW: the stored seed no longer unwraps on this chip",
                storage::SeedOrigin::Restored => "restored from 24 words on this device",
            },
            storage::SEED_SLOT,
            storage::WRAP_SLOT + 1,
            if self.signer.perm_mut().has_hw() { "available" } else { "not available" },
            if self.signer.perm_mut().has_bio() { "up to four BIO cores in the signing pool (claimed per signature)" } else { "not available" },
            approval_text(),
            self.security.describe(),
        );
        protocol::response(Status::Ok, text.as_bytes())
    }

    /// BIO_SELFTEST: the BIO display and button engines against the BIO test cores.
    fn bio_selftest() -> Vec<u8> {
        #[cfg(all(target_os = "xous", feature = "bio-selftest", not(feature = "panel")))]
        {
            let (ok, report) = bioio::selftest();
            log::info!("BIO self-test:\n{report}");
            return protocol::response(if ok { Status::Ok } else { Status::SigningFailed }, report.as_bytes());
        }
        #[allow(unreachable_code)]
        protocol::error(Status::NoHardware, "BIO self-test: on the board only, built with --features bio-selftest, and not in a panel build (the panel owns the pins)")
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

    /// Time `count` permutations and check the results against the software Keccak. Engine byte: 0 the CPU, 1 the
    /// combohash engine (one at a time), 2 the pool (batches of 64 independent states on the CPU, the engine and
    /// the BIO cores).
    fn keccak_bench(&mut self, payload: &[u8]) -> Vec<u8> {
        if payload.len() != 5 {
            return protocol::error(Status::BadRequest, "expected engine u8, count u32");
        }
        let engine = payload[0];
        let count = u32::from_be_bytes(payload[1..5].try_into().unwrap()).max(64);
        let k = self.signer.perm_mut();
        if engine == 1 && !k.has_hw() {
            return protocol::error(Status::NoHardware, "requested Keccak hardware not available (emulator?)");
        }
        if engine == 3 {
            return Self::keccak_bench_shaped(k, count);
        }
        k.select(engine);
        // correctness: non-trivial states through the selected units vs software
        let mut batch: Vec<[u64; 25]> = (0..64u64).map(|j| core::array::from_fn(|i| (i as u64 + j).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x0123_4567_89AB_CDEF)).collect();
        let mut want = batch.clone();
        for w in want.iter_mut() {
            SoftKeccak.permute(w);
        }
        if engine == 2 {
            k.permute_many(&mut batch);
        } else {
            for st in batch.iter_mut() {
                k.permute(st);
            }
        }
        let matches = batch == want;
        let t = Instant::now();
        let mut done = 0;
        while done < count {
            if engine == 2 {
                k.permute_many(&mut batch);
            } else {
                for st in batch.iter_mut() {
                    k.permute(st);
                }
            }
            done += batch.len() as u32;
        }
        let us = t.elapsed().as_micros() as u32;
        k.release();
        log::info!(
            "keccak bench: {done} x {} in {us} us, matches software: {matches}",
            match engine {
                0 => "CPU",
                1 => "combohash",
                _ => "pool",
            }
        );
        let mut out = us.to_be_bytes().to_vec();
        out.push(matches as u8);
        protocol::response(Status::Ok, &out)
    }
}

impl App {
    /// KECCAK_BENCH engine 3: the pool on work shaped like a signature's (no key involved): batches of 64
    /// tree-node blocks `P | ADRS | L | R` and of 36 WOTS chains of 15 steps under one `P`, each checked against the
    /// software Keccak.
    fn keccak_bench_shaped(k: &mut Keccak, count: u32) -> Vec<u8> {
        use quazar_c12::hash::{single_block_state, HashChain};
        let p: [u8; 18] = core::array::from_fn(|i| 0xA0 ^ i as u8);
        let blocks = |round: u32| -> Vec<[u64; 25]> {
            (0..64u32)
                .map(|j| {
                    let mut b = [0u8; 76];
                    b[..18].copy_from_slice(&p);
                    b[18..40].copy_from_slice(&[(round as u8) ^ 0x22; 22]);
                    b[36..40].copy_from_slice(&j.to_be_bytes());
                    for (i, x) in b[40..].iter_mut().enumerate() {
                        *x = (i as u32 * 7 + j + round) as u8;
                    }
                    single_block_state(&b)
                })
                .collect()
        };
        let chains = |round: u32| -> Vec<HashChain> {
            (0..36u32)
                .map(|i| {
                    let mut prefix = [0u8; 40];
                    prefix[..18].copy_from_slice(&p);
                    prefix[18] = 1;
                    prefix[32..36].copy_from_slice(&i.to_be_bytes());
                    HashChain { prefix, start: 0, steps: 15, x: core::array::from_fn(|b| (b as u32 + i + round) as u8) }
                })
                .collect()
        };
        k.select(2);
        // checks
        let mut b = blocks(0);
        let mut want_b = b.clone();
        for w in want_b.iter_mut() {
            SoftKeccak.permute(w);
        }
        k.permute_many_lanes(&mut b, 3);
        let mut c = chains(0);
        let mut want_c = c.clone();
        for j in want_c.iter_mut() {
            for s in 0..j.steps {
                j.step(&mut SoftKeccak, s);
            }
        }
        k.chains(&mut c);
        let matches = b.iter().zip(&want_b).all(|(x, y)| x[..3] == y[..3]) && c.iter().zip(&want_c).all(|(x, y)| x.x == y.x);
        // timing: half blocks, half chain steps
        let t = Instant::now();
        let mut done = 0u32;
        let mut round = 1;
        while done < count {
            let mut b = blocks(round);
            k.permute_many_lanes(&mut b, 3);
            let mut c = chains(round);
            k.chains(&mut c);
            done += 64 + 36 * 15;
            round += 1;
        }
        let us = t.elapsed().as_micros() as u32;
        k.release();
        log::info!("keccak bench (signing-shaped pool): {done} permutations in {us} us, matches software: {matches}");
        let mut out = us.to_be_bytes().to_vec();
        out.push(matches as u8);
        out.extend_from_slice(&done.to_be_bytes());
        protocol::response(Status::Ok, &out)
    }
}

impl transport::Handler for App {
    fn handle(&mut self, body: &[u8]) -> Vec<u8> {
        if body.len() < 2 || body[0] != MSG_TYPE {
            return protocol::error(Status::BadRequest, "not a Quazar message");
        }
        let payload = &body[2..];
        // a tripped device answers only what lets the owner see why and reset it (the 24 words), or erase it (two
        // confirmations on the device: the seed is destroyed, so nothing is gained by it); every other command
        // tests the wire first
        let open = matches!(
            body[1],
            protocol::CMD_GET_VERSION
                | protocol::CMD_GET_INFO
                | protocol::CMD_GET_SECURITY
                | protocol::CMD_TRIPWIRE
                | protocol::CMD_RESET_PIN
                | protocol::CMD_WIPE
        );
        if !open {
            if self.tw.tripped || !self.tripwire_check() {
                return Self::tripped_reply();
            }
        }
        let needs_wallet = !matches!(
            body[1],
            protocol::CMD_GET_VERSION
                | protocol::CMD_GET_INFO
                | protocol::CMD_GET_SECURITY
                | protocol::CMD_RESTORE
                | protocol::CMD_NEW_WALLET
                | protocol::CMD_KECCAK_PROBE
                | protocol::CMD_KECCAK_BENCH
                | protocol::CMD_BIO_SELFTEST
                | protocol::CMD_TRIPWIRE
        );
        if needs_wallet && !self.wallet_set {
            return protocol::error(Status::NoWallet, "no wallet on this device yet: create or restore one first");
        }
        match body[1] {
            protocol::CMD_GET_VERSION => protocol::response(Status::Ok, VERSION.as_bytes()),
            protocol::CMD_GET_PUBLIC_KEY => self.get_public_key(payload),
            protocol::CMD_SIGN_TEST => self.sign_test(payload),
            protocol::CMD_SIGN_TX => self.sign_tx(payload),
            protocol::CMD_SIGN_MESSAGE => self.sign_message(payload),
            protocol::CMD_SIGN_SPONSOR => self.sign_sponsor(payload),
            protocol::CMD_GET_INFO => self.info(),
            protocol::CMD_GET_SECURITY => {
                self.security.pin_tries = storage::pin_tries_left(&mut self.store);
                self.security.pin_set = storage::pin_is_set(&mut self.store);
                protocol::response(Status::Ok, &self.security.encode())
            }
            protocol::CMD_SHOW_PHRASE => self.show_phrase(),
            protocol::CMD_SHOW_KEY => self.show_key(payload),
            protocol::CMD_RESTORE => self.restore(),
            protocol::CMD_NEW_WALLET => self.create_wallet(),
            protocol::CMD_WIPE => self.wipe(),
            protocol::CMD_PASSPHRASE => self.passphrase(),
            protocol::CMD_SET_PIN => self.set_pin(),
            protocol::CMD_RESET_PIN => self.reset_pin(),
            protocol::CMD_KECCAK_PROBE => self.keccak_probe(payload),
            protocol::CMD_KECCAK_BENCH => self.keccak_bench(payload),
            protocol::CMD_BIO_SELFTEST => Self::bio_selftest(),
            protocol::CMD_SET_HOME => self.set_home(payload),
            protocol::CMD_SET_ASSET => self.set_asset(payload),
            protocol::CMD_SET_CLEAR_ROOT => self.set_clear_root(payload),
            protocol::CMD_TRIPWIRE => self.tripwire_cmd(payload),
            _ => protocol::error(Status::UnknownCommand, "unknown command"),
        }
    }
}

fn job_of(cmd: u8) -> u8 {
    match cmd {
        protocol::CMD_GET_PUBLIC_KEY => 1,
        protocol::CMD_SIGN_TEST | protocol::CMD_SIGN_TX | protocol::CMD_SIGN_MESSAGE | protocol::CMD_SIGN_SPONSOR => 2,
        protocol::CMD_KECCAK_PROBE => 4,
        protocol::CMD_KECCAK_BENCH => 5,
        protocol::CMD_BIO_SELFTEST => 12,
        protocol::CMD_SET_HOME | protocol::CMD_SET_ASSET | protocol::CMD_SET_CLEAR_ROOT | protocol::CMD_TRIPWIRE => 3,
        protocol::CMD_GET_INFO | protocol::CMD_GET_SECURITY => 7,
        protocol::CMD_SHOW_PHRASE
        | protocol::CMD_SHOW_KEY
        | protocol::CMD_RESTORE
        | protocol::CMD_NEW_WALLET
        | protocol::CMD_WIPE
        | protocol::CMD_PASSPHRASE
        | protocol::CMD_SET_PIN
        | protocol::CMD_RESET_PIN => 11,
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
        // development: reset the chip (answered here, on the USB thread, so it works while the worker is busy); with
        // boot wait on the board comes back in the bootloader and can be flashed without a replug (tools/flash.sh)
        if body[1] == protocol::CMD_REBOOT {
            #[cfg(all(target_os = "xous", feature = "board-dabao"))]
            {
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
                return protocol::response(Status::Ok, b"rebooting");
            }
            #[cfg(not(all(target_os = "xous", feature = "board-dabao")))]
            return protocol::error(Status::UnknownCommand, "no reboot here");
        }
        // development: the pool's counters (pool::STATS), JOB and PERMS
        if body[1] == protocol::CMD_STATS {
            pool::heap_sample();
            let mut p = vec![JOB.load(Ordering::Relaxed)];
            p.extend_from_slice(&PERMS.load(Ordering::Relaxed).to_be_bytes());
            for st in pool::STATS.iter() {
                p.extend_from_slice(&st.load(Ordering::Relaxed).to_be_bytes());
            }
            return protocol::response(Status::Ok, &p);
        }
        // the screen is read and the buttons pressed while a job waits for a decision
        if body[1] == protocol::CMD_DISPLAY_POLL {
            let p = &body[2..];
            let since = (p.len() >= 4).then(|| u32::from_be_bytes(p[0..4].try_into().unwrap()));
            return protocol::response(Status::Ok, &encode_snapshot(ui::ui().poll(since)));
        }
        if body[1] == protocol::CMD_DISPLAY_INPUT {
            let p = &body[2..];
            if p.len() != 5 || !ui::Ui::enabled() {
                return protocol::error(Status::BadRequest, "expected screen id u32, decision u8");
            }
            let id = u32::from_be_bytes(p[0..4].try_into().unwrap());
            return match ui::ui().input(id, p[4] == 1) {
                Some(snap) => protocol::response(Status::Ok, &encode_snapshot(snap)),
                None => protocol::error(Status::BadRequest, "that screen is no longer shown"),
            };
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

/// Heap cap asked for at start. Xous caps a process heap at 512 KiB; two cached signing keys (~37 KiB each), the
/// screen frames and the pool's batch buffers together went over it while a second account's key was built, and the
/// app aborted (USB up, nothing answering).
#[cfg(target_os = "xous")]
const HEAP_CAP: usize = 1024 * 1024;

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("{VERSION}, PID {}", xous::process::id());
    // index 1: the heap maximum; asking with `current` 0 changes nothing and returns it
    #[cfg(target_os = "xous")]
    {
        let cap = |cur: usize, new: usize| match xous::rsyscall(xous::SysCall::AdjustProcessLimit(1, cur, new)) {
            Ok(xous::Result::Scalar2(_, v)) => Some(v),
            _ => None,
        };
        if let Some(cur) = cap(0, 0) {
            let now = if cur < HEAP_CAP { cap(cur, HEAP_CAP).unwrap_or(cur) } else { cur };
            log::info!("heap cap {cur} -> {now} bytes");
            pool::STATS[18].store(now as u32, Ordering::Relaxed);
        }
    }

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
            let mut slots = storage::Keystore::open();
            #[cfg(not(target_os = "xous"))]
            let mut slots = storage::HostFile::open();
            // the device keeps the seed wrapped under the chip's master key (storage.rs)
            #[cfg(target_os = "xous")]
            let mut chip_key = storage::Keystore::open();
            #[cfg(target_os = "xous")]
            let wrap: Option<&mut dyn storage::SeedWrap> = Some(&mut chip_key);
            #[cfg(not(target_os = "xous"))]
            let wrap: Option<&mut dyn storage::SeedWrap> = None;
            // a brand new (or erased) device has no seed: it waits for NEW_WALLET or RESTORE
            // instead of making one by itself
            let wallet_set = storage::has_seed(&mut slots);
            let (entropy, origin, protection) = if wallet_set {
                storage::load_or_create_entropy(&mut slots, wrap).expect("seed storage")
            } else {
                let protection = if wrap.is_some() {
                    security::SeedProtection::Wrapped
                } else if cfg!(target_os = "xous") {
                    security::SeedProtection::Raw
                } else {
                    security::SeedProtection::HostFile
                };
                (zeroize::Zeroizing::new([0u8; 32]), storage::SeedOrigin::Created, protection)
            };
            match origin {
                storage::SeedOrigin::Created => log::info!("new wallet: seed created from the chip TRNG and stored"),
                storage::SeedOrigin::Loaded => log::info!("wallet seed loaded from the keystore"),
                storage::SeedOrigin::Replaced => {
                    log::error!("the stored seed no longer unwraps on this chip: a NEW wallet was created")
                }
                storage::SeedOrigin::Restored => {}
            }
            let seed = Seed::from_bytes(mnemonic_from_entropy(&entropy).to_seed_normalized(""));
            let policy = Policy::default();
            #[cfg(target_os = "xous")]
            let mut security = security::read(&slots, protection);
            #[cfg(not(target_os = "xous"))]
            let mut security = security::read(protection);
            security.wallet = wallet_set;
            match security.trust() {
                security::Trust::Secure => log::info!("chip: secure boot"),
                t => log::warn!("chip: {t:?}: {}", security.describe().replace('\n', "; ")),
            }
            let mut app = App {
                signer: Signer::new(Keccak::new(), seed, policy),
                sig: Box::new([0u8; SIG_LEN]),
                origin,
                security,
                store: slots,
                #[cfg(target_os = "xous")]
                chip_key,
                entropy,
                wallet_set,
                idle_path: KeyPath::new(0, 0),
                home: None,
                asset: None,
                clear_root: None,
                tw: tripwire::State::default(),
                wire: None,
                #[cfg(target_os = "xous")]
                wire_on_bio: false,
                wire_note: String::new(),
                booting: true,
            };
            app.tw = tripwire::State::load(&mut app.store);
            JOB.store(6, Ordering::Relaxed);
            let t = Instant::now();
            // the public keys are kept on the chip: a restart doesn't rebuild a key just to know
            // its address. Only a first start (or a new seed) has to build account 1's key now;
            // signing builds the key it needs behind the approval screens.
            if app.wallet_set {
                app.load_pk_cache();
                let pk = app.key(KeyPath::new(0, 0));
                log::info!(
                    "account 0 key: pkSeed 0x{} pkRoot 0x{} ({} ms, {} permutations)",
                    hex(&pk.seed),
                    hex(&pk.root),
                    t.elapsed().as_millis(),
                    PERMS.load(Ordering::Relaxed)
                );
            } else {
                log::info!("no wallet on this device yet: waiting for NEW_WALLET or RESTORE");
            }
            // the tripwire is always on: a BIO core watches the wire from now on (or the CPU tests it, in a build
            // with no free BIO core); a device tripped before stays locked
            #[cfg(target_os = "xous")]
            match biowire::start() {
                Ok(()) => {
                    app.wire_on_bio = true;
                    log::info!("tripwire: a BIO core watches PC11 -> PC10");
                }
                Err(e) => {
                    log::warn!("tripwire: no BIO core for the wire ({e}): the CPU tests it");
                    app.wire_note = e;
                }
            }
            if !app.tw.tripped {
                app.tripwire_check();
            }
            app.refresh_idle(KeyPath::new(0, 0));
            worker_tx.send(protocol::response(Status::Ok, b"boot key ready")).ok();
            loop {
                // the current account's key, ahead of its first signature (does nothing once it is built)
                app.prebuild();
                // while nothing is asked, the wire is tested every few seconds
                match worker_rx.recv_timeout(TRIPWIRE_EVERY) {
                    Ok(body) => {
                        let reply = transport::Handler::handle(&mut app, &body);
                        JOB.store(0, Ordering::Relaxed);
                        if worker_tx.send(reply).is_err() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        app.tripwire_check();
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .expect("worker thread");
    // PROG approves an approval screen too (Dabao only; the display buttons work as before)
    #[cfg(all(target_os = "xous", feature = "board-dabao"))]
    if ui::Ui::enabled() {
        prog::spawn();
    }
    // the screen and buttons on the board
    #[cfg(all(target_os = "xous", feature = "panel"))]
    panel::spawn();
    // the boot key derivation counts as a pending job until its reply is collected
    transport::serve(Dispatcher { to_worker, from_worker, busy: true, boot_job: true, started: Instant::now() })
}

/// seq u32, screen id u32, kind u8, seconds left u8, vdisplay u8, has_frame u8, then with a
/// frame: width u16, height u16, rows y0 u16, y1 u16, palette 16 x RGB, RLE pixels of y0..y1
fn encode_snapshot(s: ui::Snapshot) -> Vec<u8> {
    let mut p = Vec::with_capacity(12 + s.frame.as_ref().map_or(0, Vec::len));
    p.extend_from_slice(&s.seq.to_be_bytes());
    p.extend_from_slice(&s.id.to_be_bytes());
    p.push(s.kind);
    p.push(s.left);
    p.push(ui::Ui::enabled() as u8);
    match s.frame {
        Some(f) => {
            p.push(1);
            p.extend_from_slice(&f);
        }
        None => p.push(0),
    }
    p
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
