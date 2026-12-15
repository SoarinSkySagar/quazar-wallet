//! The tripwire on a BIO core (custom I/O): the core drives a **random, ever-changing** signal on PC11 (BIO 27,
//! header pin 4) and checks, bit after bit, that it arrives on PC10 (BIO 26, header pin 5) through the wire that
//! joins them. About a million bits a second, without the CPU: a cut, a pin held high or low, a short or a signal
//! that comes back different trips it within microseconds, whatever the main CPU is doing (a signature keeps it
//! busy for seconds).
//!
//! The worker (assembly below, written by hand around the BIO decoder's errata: no `lui`/`auipc`/`jal`, no
//! immediate or shift amount whose low five bits are 20; `python3 xous-core/libs/bio-lib/erratum_check.py
//! firmware/dabao-app-quazar/src/biowire.rs` checks it):
//! * takes a 32-bit seed from the host (the chip's TRNG) out of FIFO3, then forever:
//! * steps a xorshift32 generator, drives its low bit on PC11, waits for the line to settle, reads PC10;
//! * a bit that came back different **latches** the trip flag (bit 31 of every report from then on: the core never
//!   clears it, so a wire put back changes nothing);
//! * every 2^20 bits (about half a second) it pushes a report to FIFO3: the flag and a 31-bit count (eight fit in
//!   the FIFO, so the host may look away for seconds before the core waits for it).
//!
//! The host thread ([`start`]) reads the reports. A report with the flag sets [`TRIPPED`]; reports that stop
//! coming mean the core is gone ([`alive`] turns false), and the app falls back to testing the wire from the CPU.
//! PC10 has its pull-up on, so a cut wire reads a steady high instead of floating next to PC11.

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_api::{IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort};
use bao1x_hal::bio::{Bio, CoreCsr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use utralib::utra::bio_bdma;

/// BIO numbers of the pins: BIO n is pad PC(n-16) for n >= 16 (baochip/dabao docs/pinout/pins.csv).
const SEND_BIO: u8 = 27; // PC11, header pin 4
const RECV_BIO: u8 = 26; // PC10, header pin 5
/// A report is due every 2^20 bits (about half a second); none for this long means the core stopped.
const SILENT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(40);

/// The core saw the signal come back wrong (latched until a restart; the app saves it and locks).
pub static TRIPPED: AtomicBool = AtomicBool::new(false);
/// Reports received (each one 2^20 bits checked).
pub static REPORTS: AtomicU32 = AtomicU32::new(0);
/// The core is running and reporting.
static ALIVE: AtomicBool = AtomicBool::new(false);
/// Milliseconds since start of the last report (for `alive`).
static LAST_MS: AtomicU32 = AtomicU32::new(0);
static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

mod code {
    use bao1x_api::bio_code;

    bio_code!(tripwire_bio_code, BM_TRIPWIRE_BIO_START, BM_TRIPWIRE_BIO_END,
        ".option norvc",
        // a0 = PC11 (BIO 27, out), a1 = PC10 (BIO 26, in)
        "addi a0, zero, 1",
        "slli a0, a0, 27",
        "addi a1, zero, 1",
        "slli a1, a1, 26",
        "or a2, a0, a1",
        "addi x26, a2, 0", // GPIO mask: both pins
        "addi x24, a0, 0", // PC11 an output
        "addi x25, a1, 0", // PC10 an input
        "addi x21, zero, 0", // PC11 low until the seed
        // the seed (TRNG, from the host); xorshift32 must not start from 0
        "addi s0, x19, 0",
        "bne s0, zero, 1f",
        "addi s0, zero, 1",
        "1:",
        "addi s1, zero, 0", // the latched trip flag (bit 31)
        "addi a3, zero, 0", // report count
        "addi a4, zero, 0", // bits since the last report
        "addi a5, zero, 1",
        "slli a5, a5, 10", // bits per report: 2^20 (two shifts: a shift by 20 is the decoder erratum)
        "slli a5, a5, 10",
        "2:",
        // xorshift32: x ^= x << 13; x ^= x >> 17; x ^= x << 5
        "slli t0, s0, 13",
        "xor s0, s0, t0",
        "srli t0, s0, 17",
        "xor s0, s0, t0",
        "slli t0, s0, 5",
        "xor s0, s0, t0",
        "andi t1, s0, 1",
        "slli t2, t1, 27",
        "addi x21, t2, 0", // PC11 = the bit
        // let the line settle
        "addi t0, zero, 48",
        "3:",
        "addi t0, t0, -1",
        "bne t0, zero, 3b",
        "addi t0, x21, 0", // the pins
        "and t0, t0, a1", // PC10
        "slli t2, t1, 26", // what it must read
        "beq t0, t2, 4f",
        "addi s1, zero, 1", // wrong: latch (never cleared)
        "slli s1, s1, 31",
        "4:",
        "addi a4, a4, 1",
        "bne a4, a5, 2b",
        // a report: the flag | 31-bit count
        "addi a4, zero, 0",
        "addi a3, a3, 1",
        "slli t0, a3, 1",
        "srli t0, t0, 1",
        "or t0, t0, s1",
        "addi x19, t0, 0",
        "beq zero, zero, 2b"
    );
}

/// The BIO core is running and its reports keep coming.
pub fn alive() -> bool {
    let Some(t0) = STARTED.get() else { return false };
    ALIVE.load(Ordering::Relaxed) && (t0.elapsed().as_millis() as u32).saturating_sub(LAST_MS.load(Ordering::Relaxed)) < SILENT.as_millis() as u32
}

/// Claim a BIO core, FIFO3 and the two pins, start the worker with a TRNG seed, and keep reading its reports in a
/// thread of its own (it holds the core for as long as the device runs). Returns once the first report came back.
pub fn start() -> Result<(), String> {
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
    std::thread::Builder::new()
        .name("tripwire-bio".into())
        .stack_size(32 * 1024)
        .spawn(move || {
            let mut bio = Bio::new();
            let spec = ResourceSpec {
                claimer: "quazar-tripwire".to_string(),
                cores: vec![CoreRequirement::Any],
                fifos: vec![Fifo::Fifo3],
                static_pins: vec![SEND_BIO, RECV_BIO],
                dynamic_pin_count: 0,
            };
            let grant = match bio.claim_resources(&spec) {
                Ok(g) => g,
                Err(e) => {
                    tx.send(Err(format!("claim: {e:?}"))).ok();
                    return;
                }
            };
            // the pads: PC11 a 2 mA output, PC10 an input with its pull-up (a cut wire reads high, not floating)
            let iox = IoxHal::new();
            iox.setup_pin(IoxPort::PC, 11, Some(IoxDir::Output), Some(IoxFunction::Gpio), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive2mA));
            iox.setup_pin(IoxPort::PC, 10, Some(IoxDir::Input), Some(IoxFunction::Gpio), Some(IoxEnable::Enable), Some(IoxEnable::Enable), None, None);
            if let Err(e) = bio.init_core(grant.cores[0], code::tripwire_bio_code(), CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) }) {
                tx.send(Err(format!("init: {e:?}"))).ok();
                return;
            }
            // safety: the handle lives in this thread for as long as the CSR made from it
            let h3 = match unsafe { bio.get_core_handle(Fifo::Fifo3) } {
                Ok(Some(h)) => h,
                other => {
                    tx.send(Err(format!("fifo3: {:?}", other.err()))).ok();
                    return;
                }
            };
            let mut f3 = CoreCsr::from_handle(&h3);
            let level = |f: &CoreCsr| f.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL3);
            while level(&f3) != 0 {
                f3.csr.r(bio_bdma::SFR_RXF3);
            }
            // start the core (it sets its pin directions and drives PC11 low), then hand it the pins
            bio.set_core_run_state(&grant, true);
            std::thread::sleep(Duration::from_millis(1));
            if let Err(e) = bio.setup_io_config(IoConfig { mode: IoConfigMode::SetOnly, mapped: 1 << SEND_BIO | 1 << RECV_BIO, ..Default::default() }) {
                tx.send(Err(format!("io: {e:?}"))).ok();
                return;
            }
            let mut seed = [0u8; 4];
            getrandom::getrandom(&mut seed).ok();
            f3.csr.wo(bio_bdma::SFR_TXF3, u32::from_le_bytes(seed) | 1);
            let t0 = *STARTED.get_or_init(Instant::now);
            let mut told = false;
            let mut last = Instant::now();
            loop {
                while level(&f3) != 0 {
                    let w = f3.csr.r(bio_bdma::SFR_RXF3);
                    REPORTS.fetch_add(1, Ordering::Relaxed);
                    LAST_MS.store(t0.elapsed().as_millis() as u32, Ordering::Relaxed);
                    ALIVE.store(true, Ordering::Relaxed);
                    last = Instant::now();
                    if w >> 31 == 1 && !TRIPPED.swap(true, Ordering::Relaxed) {
                        log::error!("tripwire: the BIO core saw the signal come back wrong");
                        // a signature in progress stops at once; the app saves the trip and locks
                        crate::CANCEL.store(true, Ordering::Relaxed);
                    }
                    if !told {
                        told = true;
                        tx.send(Ok(())).ok();
                    }
                }
                if !told && last.elapsed() > SILENT {
                    tx.send(Err("no report from the core".into())).ok();
                    return;
                }
                if told && last.elapsed() > SILENT && ALIVE.swap(false, Ordering::Relaxed) {
                    log::error!("tripwire: the BIO core stopped reporting: the CPU tests the wire instead");
                }
                std::thread::sleep(POLL);
            }
        })
        .map_err(|e| format!("thread: {e}"))?;
    rx.recv_timeout(SILENT + Duration::from_secs(1)).map_err(|_| "no answer from the tripwire thread".to_string())?
}
