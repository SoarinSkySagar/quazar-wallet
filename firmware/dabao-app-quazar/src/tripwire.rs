//! A tripwire: a wire from one pin to another that the device keeps testing.
//!
//! One pin (the sender) is driven with a **random** bit pattern from the chip's TRNG, a fresh one
//! for every test, and the other pin (the receiver) must read the very same pattern back. A wire
//! that is cut, a pin that is held or shorted, a loose connection, or a line that floats all give
//! a different pattern: with 64 random bits the chance that a broken wire still reads right is
//! 2^-64. Run the wire through the enclosure (or around the board) and opening it breaks it.
//!
//! Once armed, a failed test **trips** the device: it locks the same way five wrong PINs do (the
//! PIN attempts are burned on their one-way counter), shows a locked screen, and refuses every
//! command but the version, the security report, the tripwire status and the PIN reset. The reset
//! (the 24 recovery words, then a new PIN) unlocks it, and only while the wire tests right; with
//! the wire still broken the words can instead disarm the tripwire.
//!
//! The pins are PC11 (the sender, header pin 4) and PC10 (the receiver, header pin 5) of the
//! Dabao: unused by the panel and the buttons. **Untested on hardware** until a wire is fitted;
//! the logic and the lock are tested against a scripted wire and in the emulator.

use crate::storage::{self, Owc, Slots};

/// Random bits exchanged in one test.
pub const TEST_BITS: usize = 64;

/// A pair of pins joined by the wire being watched.
pub trait Wire {
    /// Drive the sender to `level`, give the line time to settle, and read the receiver.
    fn exchange(&mut self, level: bool) -> bool;
    /// Where the sender and the receiver are (for the screen and the docs).
    fn describe(&self) -> &'static str;
}

/// Why a test failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The receiver read another value than was sent, at this bit of the pattern.
    Mismatch(usize),
    /// No random pattern could be made (the TRNG failed): nothing was tested.
    NoRandom,
}

/// One test: a fresh random pattern goes out on the sender and has to come back on the receiver.
pub fn test(wire: &mut dyn Wire, random: &mut dyn FnMut(&mut [u8]) -> bool) -> Result<(), Fault> {
    let mut pattern = [0u8; TEST_BITS / 8];
    if !random(&mut pattern) {
        return Err(Fault::NoRandom);
    }
    // every bit is sent and read even after a mismatch, so a fault costs the same time as a pass
    let mut first_bad = None;
    for i in 0..TEST_BITS {
        let sent = pattern[i / 8] >> (i % 8) & 1 == 1;
        if wire.exchange(sent) != sent && first_bad.is_none() {
            first_bad = Some(i);
        }
    }
    first_bad.map_or(Ok(()), |i| Err(Fault::Mismatch(i)))
}

// ------------------------------------------------------------------------------ the saved state

/// Keystore slot of the tripwire record: after the eight public-key records.
pub const SLOT: usize = storage::PK_CACHE_SLOT + 8;
/// The tripwire is inert in this build (it is opt-in and nothing arms it).
const DEMO_OFF: bool = true;
const MAGIC: &[u8; 8] = b"QZTRIP01";

/// What the device remembers across restarts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The tripwire is armed: it is tested, and a failed test locks the device.
    pub armed: bool,
    /// A test failed and the device has not been reset since.
    pub tripped: bool,
}

impl State {
    pub fn load(s: &mut impl Slots) -> State {
        // Demo build: the tripwire is switched off whatever an earlier firmware stored (a record left armed or tripped).
        if DEMO_OFF && !cfg!(test) {
            let _ = s;
            return State::default();
        }
        match s.read(SLOT) {
            Some(r) if &r[..8] == MAGIC => State { armed: r[8] == 1, tripped: r[9] == 1 },
            _ => State::default(),
        }
    }

    pub fn save(&self, s: &mut impl Slots) -> bool {
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(MAGIC);
        r[8] = self.armed as u8;
        r[9] = self.tripped as u8;
        s.write(SLOT, &r) && s.read(SLOT) == Some(r)
    }

    /// 0 off, 1 armed, 2 tripped (the security report's byte).
    pub fn code(&self) -> u8 {
        if self.tripped {
            2
        } else {
            self.armed as u8
        }
    }
}

/// Trip: remember it and lock the PIN the way five wrong tries do (their one-way counter is
/// advanced until no tries are left), so the lock survives a restart and only the PIN reset
/// lifts it. Returns whether the state was saved.
pub fn trip<S: Slots + Owc>(s: &mut S, state: &mut State) -> bool {
    state.tripped = true;
    let saved = state.save(s);
    if storage::pin_is_set(s) {
        storage::burn_pin_tries(s);
    }
    saved
}

/// What the PIN reset (the 24 recovery words, right) does about the tripwire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reset {
    /// Not armed and not tripped: nothing to do.
    Nothing,
    /// The wire tests right: the lock is lifted.
    Unlocked,
    /// The wire is still broken, and the owner chose to disarm the tripwire: lifted, and off.
    Disarmed,
    /// The wire is still broken: the device stays locked.
    StillLocked,
}

/// The rule of the PIN reset: only a wire that tests right lifts the lock; with the wire still
/// broken the owner (who just proved it with the words) can instead disarm the tripwire.
pub fn reset(state: &mut State, wire_ok: impl FnOnce() -> bool, disarm: impl FnOnce() -> bool) -> Reset {
    if !state.armed && !state.tripped {
        return Reset::Nothing;
    }
    if wire_ok() {
        state.tripped = false;
        Reset::Unlocked
    } else if disarm() {
        *state = State::default();
        Reset::Disarmed
    } else {
        Reset::StillLocked
    }
}

// ------------------------------------------------------------------------------------ the pins

#[cfg(target_os = "xous")]
pub use hardware::IoxWire;
#[cfg(not(target_os = "xous"))]
pub use sim::SimWire;

#[cfg(target_os = "xous")]
mod hardware {
    use super::Wire;
    use bao1x_api::{IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort, IoxValue};

    const PORT: IoxPort = IoxPort::PC;
    /// PC11, header pin 4.
    const SENDER: u8 = 11;
    /// PC10, header pin 5.
    const RECEIVER: u8 = 10;
    /// Settling time of the line, as busy-wait iterations (the pins are a few centimetres of wire apart).
    const SETTLE: u32 = 400;

    pub struct IoxWire {
        iox: IoxHal,
    }

    impl IoxWire {
        pub fn new() -> Self {
            let iox = IoxHal::new();
            // the sender drives; the receiver reads with its pull-ups off, so an open wire floats
            iox.setup_pin(PORT, SENDER, Some(IoxDir::Output), Some(IoxFunction::Gpio), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive2mA));
            iox.setup_pin(PORT, RECEIVER, Some(IoxDir::Input), Some(IoxFunction::Gpio), Some(IoxEnable::Disable), Some(IoxEnable::Disable), None, None);
            IoxWire { iox }
        }
    }

    impl Wire for IoxWire {
        fn exchange(&mut self, level: bool) -> bool {
            self.iox.set_gpio_pin_value(PORT, SENDER, if level { IoxValue::High } else { IoxValue::Low });
            for _ in 0..SETTLE {
                core::hint::spin_loop();
            }
            matches!(self.iox.get_gpio_pin_value(PORT, RECEIVER), IoxValue::High)
        }

        fn describe(&self) -> &'static str {
            "PC11 (pin 4) to PC10 (pin 5)"
        }
    }
}

#[cfg(not(target_os = "xous"))]
mod sim {
    use super::Wire;
    use std::path::PathBuf;

    /// The emulator's wire: the receiver reads what the sender sent, until a file `<state>.tripwire-cut`
    /// exists (the test cuts the wire by creating it): then the receiver reads noise.
    pub struct SimWire {
        cut_file: PathBuf,
    }

    impl SimWire {
        pub fn new() -> Self {
            let state = std::env::var_os("QUAZAR_STATE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("quazar-state.bin"));
            let mut name = state.into_os_string();
            name.push(".tripwire-cut");
            SimWire { cut_file: PathBuf::from(name) }
        }
    }

    impl Wire for SimWire {
        fn exchange(&mut self, level: bool) -> bool {
            if self.cut_file.exists() {
                let mut b = [0u8; 1];
                getrandom::getrandom(&mut b).ok();
                b[0] & 1 == 1
            } else {
                level
            }
        }

        fn describe(&self) -> &'static str {
            "the emulator's wire"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A wire that does what a script says.
    enum Mode {
        Intact,
        StuckLow,
        StuckHigh,
        /// Reads the previous bit (a delayed or replayed line).
        Delayed,
        /// Reads what was sent, inverted, from this bit on.
        FlipsAt(usize),
    }

    struct Scripted {
        mode: Mode,
        n: usize,
        last: bool,
        sent: Vec<bool>,
    }

    impl Scripted {
        fn new(mode: Mode) -> Self {
            Scripted { mode, n: 0, last: false, sent: Vec::new() }
        }
    }

    impl Wire for Scripted {
        fn exchange(&mut self, level: bool) -> bool {
            self.sent.push(level);
            let i = self.n;
            self.n += 1;
            let prev = std::mem::replace(&mut self.last, level);
            match self.mode {
                Mode::Intact => level,
                Mode::StuckLow => false,
                Mode::StuckHigh => true,
                Mode::Delayed => prev,
                Mode::FlipsAt(k) => level ^ (i >= k),
            }
        }
        fn describe(&self) -> &'static str {
            "scripted"
        }
    }

    /// A deterministic "random" source that gives a different pattern on every call.
    fn counting() -> impl FnMut(&mut [u8]) -> bool {
        let mut n = 0u64;
        move |b: &mut [u8]| {
            n += 1;
            let mut x = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
            for byte in b.iter_mut() {
                x ^= x >> 29;
                x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                *byte = (x >> 32) as u8;
            }
            true
        }
    }

    #[test]
    fn an_intact_wire_passes_and_every_test_sends_a_new_pattern() {
        let mut rng = counting();
        let mut seen = Vec::new();
        for _ in 0..8 {
            let mut w = Scripted::new(Mode::Intact);
            assert_eq!(test(&mut w, &mut rng), Ok(()));
            assert_eq!(w.sent.len(), TEST_BITS);
            seen.push(w.sent);
        }
        for i in 0..seen.len() {
            for j in i + 1..seen.len() {
                assert_ne!(seen[i], seen[j], "the pattern is never the same twice");
            }
        }
    }

    #[test]
    fn a_broken_wire_fails() {
        let mut rng = counting();
        for mode in [Mode::StuckLow, Mode::StuckHigh, Mode::Delayed, Mode::FlipsAt(40), Mode::FlipsAt(63)] {
            let mut w = Scripted::new(mode);
            assert!(matches!(test(&mut w, &mut rng), Err(Fault::Mismatch(_))));
            assert_eq!(w.sent.len(), TEST_BITS, "every bit is still sent");
        }
    }

    #[test]
    fn no_random_means_no_pass() {
        let mut w = Scripted::new(Mode::Intact);
        assert_eq!(test(&mut w, &mut |_| false), Err(Fault::NoRandom));
        assert!(w.sent.is_empty(), "nothing was sent");
    }

    /// Slots and a one-way counter in memory.
    #[derive(Default)]
    struct Mem {
        slots: HashMap<usize, [u8; 32]>,
        counters: HashMap<usize, u32>,
    }

    impl Slots for Mem {
        fn read(&mut self, i: usize) -> Option<[u8; 32]> {
            self.slots.get(&i).copied()
        }
        fn write(&mut self, i: usize, d: &[u8; 32]) -> bool {
            self.slots.insert(i, *d);
            true
        }
    }

    impl Owc for Mem {
        fn owc_get(&mut self, i: usize) -> Result<u32, storage::CounterError> {
            Ok(*self.counters.get(&i).unwrap_or(&0))
        }
        fn owc_inc(&mut self, i: usize) -> Result<(), storage::CounterError> {
            *self.counters.entry(i).or_insert(0) += 1;
            Ok(())
        }
    }

    #[test]
    fn tripping_locks_the_pin_like_five_wrong_tries_and_survives_a_restart() {
        let mut m = Mem::default();
        assert!(storage::set_pin(&mut m, 0b1011_0010));
        assert_eq!(storage::pin_tries_left(&mut m), storage::PIN_TRIES);
        let mut state = State { armed: true, tripped: false };
        assert!(trip(&mut m, &mut state));
        assert!(state.tripped);
        assert_eq!(storage::pin_tries_left(&mut m), 0, "the PIN is locked");
        assert_eq!(storage::check_pin(&mut m, 0b1011_0010), storage::PinCheck::Locked, "even the right PIN");
        // after a restart the state is read back
        let again = State::load(&mut m);
        assert_eq!(again, State { armed: true, tripped: true });
        assert_eq!(again.code(), 2);
        // the PIN reset (new PIN, new snapshot) lifts the PIN lock
        assert!(storage::set_pin(&mut m, 0b0110_0110));
        assert_eq!(storage::pin_tries_left(&mut m), storage::PIN_TRIES);
    }

    #[test]
    fn the_reset_lifts_the_lock_only_for_a_wire_that_tests_right() {
        let tripped = State { armed: true, tripped: true };
        let mut s = tripped;
        assert_eq!(reset(&mut s, || true, || panic!("not asked")), Reset::Unlocked);
        assert_eq!(s, State { armed: true, tripped: false });
        let mut s = tripped;
        assert_eq!(reset(&mut s, || false, || false), Reset::StillLocked);
        assert_eq!(s, tripped, "still locked");
        let mut s = tripped;
        assert_eq!(reset(&mut s, || false, || true), Reset::Disarmed);
        assert_eq!(s, State::default());
        let mut off = State::default();
        assert_eq!(reset(&mut off, || panic!("not tested"), || panic!("not asked")), Reset::Nothing);
    }

    #[test]
    fn the_saved_state_reads_back_and_a_blank_slot_is_off() {
        let mut m = Mem::default();
        assert_eq!(State::load(&mut m), State::default());
        let s = State { armed: true, tripped: false };
        assert!(s.save(&mut m));
        assert_eq!(State::load(&mut m), s);
        assert_eq!(s.code(), 1);
        assert_eq!(State::default().code(), 0);
    }
}
