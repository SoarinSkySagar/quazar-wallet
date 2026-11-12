//! Persistent wallet state on the Baochip-1x:
//!
//! * **Seed**: 32 bytes of BIP-39 entropy (a 24-word phrase) created on first boot from the
//!   chip TRNG (the TRNG service via `getrandom`, plus the kernel's hardware entropy pool via
//!   server IDs, mixed with SHA-256). Stored in keystore application slots `SEED_SLOT` (the
//!   entropy) and `SEED_SLOT + 1` (`MAGIC` + SHA-256 check, written last so a half-written
//!   seed is never used).
//! * **Signature counters**: one hardware **one-way counter** per key (RRAM, can only be
//!   incremented, survives power loss). Counter index = `OWC_BASE + account * 4 + generation` (8 accounts x 4 key generations).
//!   `quazar-signer` increments it before a signature is produced, so a slot is never reused,
//!   even across reboots or a crash mid-signing. Each counter line endures ~10k increments,
//!   so the device's per-key budget is `DEVICE_BUDGET` (2^13).
//!
//! The emulator keeps both in host files instead (not secret, not one-way).

use quazar_signer::{CounterStore, KeyPath};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"QUAZAR01";
/// Keystore application slots for the seed (burner uses 132..=133, BIO config 0..=123).
pub const SEED_SLOT: usize = 300;
/// First one-way counter for Quazar keys (application counters are 128..=255).
pub const OWC_BASE: usize = 200;
pub const MAX_ACCOUNTS: u32 = 8;
pub const MAX_GENERATIONS: u32 = 4;
/// Per-key signature budget on the device: under the ~10k increment endurance of a counter
/// line and under C12's 2^14 full-security budget.
pub const DEVICE_BUDGET: u32 = 1 << 13;

pub type Slot = [u8; 32];

pub trait Slots {
    fn read(&mut self, i: usize) -> Option<Slot>;
    fn write(&mut self, i: usize, data: &Slot) -> bool;
}

fn header(entropy: &[u8; 32]) -> Slot {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(MAGIC);
    h[8..].copy_from_slice(&Sha256::digest(entropy)[..24]);
    h
}

/// Where the seed came from this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedOrigin {
    Loaded,
    Created,
}

/// Load the stored entropy, or create, store and return a fresh one.
pub fn load_or_create_entropy(slots: &mut impl Slots) -> Option<(Zeroizing<[u8; 32]>, SeedOrigin)> {
    if let Some(h) = slots.read(SEED_SLOT + 1) {
        if &h[..8] == MAGIC {
            let e = Zeroizing::new(slots.read(SEED_SLOT)?);
            if header(&e) == h {
                return Some((e, SeedOrigin::Loaded));
            }
            log::warn!("seed header does not match the stored entropy: creating a new seed");
        }
    }
    let e = fresh_entropy();
    if !slots.write(SEED_SLOT, &e) || !slots.write(SEED_SLOT + 1, &header(&e)) {
        log::error!("could not store the new seed");
        return None;
    }
    // read back: only use what is really stored
    let back = Zeroizing::new(slots.read(SEED_SLOT)?);
    (back[..] == e[..] && slots.read(SEED_SLOT + 1)? == header(&e)).then_some((e, SeedOrigin::Created))
}

/// 32 bytes from the chip TRNG (TRNG service + kernel hardware entropy), mixed with SHA-256.
pub fn fresh_entropy() -> Zeroizing<[u8; 32]> {
    let mut pool = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut pool[..32]).expect("TRNG");
    for chunk in pool[32..].chunks_mut(16) {
        let id = xous::create_server_id().expect("kernel entropy").to_array();
        for (j, w) in id.iter().enumerate() {
            chunk[4 * j..4 * j + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    let mut h = Sha256::new();
    h.update(b"quazar/seed/v1");
    h.update(&pool[..]);
    Zeroizing::new(h.finalize().into())
}

/// One-way counter index for a key, if it has one.
pub fn owc_index(path: KeyPath) -> Option<usize> {
    (path.account < MAX_ACCOUNTS && path.generation < MAX_GENERATIONS)
        .then(|| OWC_BASE + (path.account * MAX_GENERATIONS + path.generation) as usize)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterError {
    /// No counter for this key (account >= 8 or generation >= 4).
    NoCounter,
    /// The store would have to go backwards or skip: refused.
    NotMonotonic,
    /// The keystore / counter hardware failed (e.g. a worn-out counter line).
    Hardware,
}

// ---------------------------------------------------------------- device

#[cfg(target_os = "xous")]
pub struct Keystore(xous::CID);

#[cfg(target_os = "xous")]
impl Keystore {
    pub fn open() -> Self {
        let xns = xous_names::XousNames::new().unwrap();
        Keystore(xns.request_connection_blocking(keystore_api::SERVER_NAME_KEYS).expect("keystore"))
    }

    fn app_key(&self, op: keystore_api::AppKey) -> keystore_api::AppKey {
        use keystore_api::AppKey;
        let Ok(mut buf) = xous_ipc::Buffer::into_buf(op) else { return AppKey::InternalError };
        if buf.lend_mut(self.0, keystore_api::Opcode::AppKeyOp as u32).is_err() {
            return AppKey::InternalError;
        }
        buf.to_original::<AppKey, _>().unwrap_or(AppKey::InternalError)
    }

    /// (status, value); status 4 = OneWayErr::None.
    fn owc(&self, opcode: keystore_api::Opcode, index: usize, magic: [usize; 3]) -> Result<u32, CounterError> {
        match xous::send_message(
            self.0,
            xous::Message::new_blocking_scalar(opcode as usize, index, magic[0], magic[1], magic[2]),
        ) {
            Ok(xous::Result::Scalar5(_, 4, value, _, _)) => Ok(value as u32),
            Ok(xous::Result::Scalar5(_, e, _, _, _)) => {
                log::error!("one-way counter {index}: error {e}");
                Err(CounterError::Hardware)
            }
            other => {
                log::error!("one-way counter {index}: {other:?}");
                Err(CounterError::Hardware)
            }
        }
    }

    pub fn owc_get(&self, index: usize) -> Result<u32, CounterError> {
        self.owc(keystore_api::Opcode::GetOneWayCounter, index, keystore_api::OWC_MAGIC_GET)
    }

    pub fn owc_inc(&self, index: usize) -> Result<(), CounterError> {
        self.owc(keystore_api::Opcode::IncOneWayCounter, index, keystore_api::OWC_MAGIC_INC).map(|_| ())
    }
}

#[cfg(target_os = "xous")]
impl Slots for Keystore {
    fn read(&mut self, i: usize) -> Option<Slot> {
        use keystore_api::{AppKey, APPKEY_GUARD};
        match self.app_key(AppKey::ReadRequest { guard: APPKEY_GUARD, index: i }) {
            AppKey::ReadResponse { data } => Some(data),
            e => {
                log::error!("keystore read {i}: {e:?}");
                None
            }
        }
    }

    fn write(&mut self, i: usize, data: &Slot) -> bool {
        use keystore_api::{AppKey, APPKEY_GUARD};
        match self.app_key(AppKey::Write { guard: APPKEY_GUARD, index: i, data: *data }) {
            AppKey::Success => true,
            e @ (AppKey::AccessDenied | AppKey::WriteError | AppKey::InternalError) => {
                log::error!("keystore write {i}: {e:?}");
                false
            }
            _ => false,
        }
    }
}

/// Signature counters on the chip's one-way counters.
#[cfg(target_os = "xous")]
pub struct OwcCounters(pub Keystore);

#[cfg(target_os = "xous")]
impl CounterStore for OwcCounters {
    type Error = CounterError;
    fn load(&mut self, path: KeyPath) -> Result<u32, CounterError> {
        self.0.owc_get(owc_index(path).ok_or(CounterError::NoCounter)?)
    }
    fn store(&mut self, path: KeyPath, used: u32) -> Result<(), CounterError> {
        let i = owc_index(path).ok_or(CounterError::NoCounter)?;
        let now = self.0.owc_get(i)?;
        if used == now {
            return Ok(());
        }
        if used != now + 1 {
            return Err(CounterError::NotMonotonic);
        }
        self.0.owc_inc(i)?;
        // the hardware reports an increment that didn't happen as an error; double-check
        if self.0.owc_get(i)? != used {
            return Err(CounterError::Hardware);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- emulator

/// Emulator: seed slots and counters in a host file (`QUAZAR_STATE` or
/// `target/quazar-state.bin`). Not secret, not one-way.
#[cfg(not(target_os = "xous"))]
pub struct HostFile(std::path::PathBuf);

#[cfg(not(target_os = "xous"))]
const HOST_SLOTS: usize = 2;
#[cfg(not(target_os = "xous"))]
const HOST_COUNTERS: usize = (MAX_ACCOUNTS * MAX_GENERATIONS) as usize;
#[cfg(not(target_os = "xous"))]
const HOST_LEN: usize = 32 * HOST_SLOTS + 4 * HOST_COUNTERS;

#[cfg(not(target_os = "xous"))]
impl HostFile {
    pub fn open() -> Self {
        let path = std::env::var_os("QUAZAR_STATE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/quazar-state.bin"));
        log::info!("emulated seed and counters: {path:?} (not secret)");
        HostFile(path)
    }
    fn data(&self) -> Vec<u8> {
        std::fs::read(&self.0).ok().filter(|d| d.len() == HOST_LEN).unwrap_or_else(|| vec![0; HOST_LEN])
    }
    fn save(&self, d: &[u8]) -> bool {
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        std::fs::write(&self.0, d).is_ok()
    }
}

#[cfg(not(target_os = "xous"))]
impl Slots for HostFile {
    fn read(&mut self, i: usize) -> Option<Slot> {
        let k = i.checked_sub(SEED_SLOT).filter(|k| *k < HOST_SLOTS)?;
        self.data()[32 * k..32 * k + 32].try_into().ok()
    }
    fn write(&mut self, i: usize, data: &Slot) -> bool {
        let Some(k) = i.checked_sub(SEED_SLOT).filter(|k| *k < HOST_SLOTS) else { return false };
        let mut d = self.data();
        d[32 * k..32 * k + 32].copy_from_slice(data);
        self.save(&d)
    }
}

#[cfg(not(target_os = "xous"))]
impl CounterStore for HostFile {
    type Error = CounterError;
    fn load(&mut self, path: KeyPath) -> Result<u32, CounterError> {
        let k = owc_index(path).ok_or(CounterError::NoCounter)? - OWC_BASE;
        let o = 32 * HOST_SLOTS + 4 * k;
        Ok(u32::from_le_bytes(self.data()[o..o + 4].try_into().unwrap()))
    }
    fn store(&mut self, path: KeyPath, used: u32) -> Result<(), CounterError> {
        let now = self.load(path)?;
        if used < now {
            return Err(CounterError::NotMonotonic);
        }
        let k = owc_index(path).ok_or(CounterError::NoCounter)? - OWC_BASE;
        let o = 32 * HOST_SLOTS + 4 * k;
        let mut d = self.data();
        d[o..o + 4].copy_from_slice(&used.to_le_bytes());
        if self.save(&d) { Ok(()) } else { Err(CounterError::Hardware) }
    }
}
