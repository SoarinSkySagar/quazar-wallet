//! # quazar-signer
//!
//! The wallet's signing policy on top of [`quazar_c12`]:
//!
//! * **Seeds and keys.** A BIP-39 mnemonic (24 words = 32 bytes of TRNG entropy) gives a
//!   64-byte seed; each account and key generation gets its own C12 key
//!   ([`KeyPath`], [`derive_secret_key`]). Rotating a key = moving to the next generation.
//! * **Signature budget.** C12 is stateless but few-time: ~128-bit security up to ~2^14
//!   signatures per key. Every signature consumes one slot of a persistent per-key counter
//!   ([`CounterStore`]); the counter is written *before* a signature is released, and
//!   signing is refused once the budget is spent.
//! * **Domain separation.** The signer never signs a bare 32-byte value chosen by the host.
//!   Transactions sign the EIP-8141 sig hash; messages sign
//!   `keccak256(0x19 0x51 | chainId | account | hash)` where `hash` is the EIP-191 or
//!   EIP-712 hash, computed here from the message parts ([`digest`]). The two spaces cannot
//!   collide, and the QuazarAccount contract checks ERC-1271 signatures the same way.
//! * **Verify-gas guard.** A transaction signature whose on-chain verification would cost
//!   more than the policy allows is discarded and re-made with the next counter value.
//! * **Fault checks.** [`quazar_c12::sign`] signs twice, compares, and verifies with the
//!   signing backend. With [`Policy::cpu_check`] the signature is verified once more with the
//!   software Keccak on the CPU, so a faulty or glitched hash engine (the Baochip's combohash
//!   or BIO core) can't release a signature the honest public key doesn't accept.

#![no_std]
#![forbid(unsafe_code)]

pub mod digest;

use hmac::{Hmac, Mac};
use quazar_c12::{params::SIG_LEN, Ctx, Permutation, PublicKey, SecretKey, SoftKeccak};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use bip39::{Language, Mnemonic};
pub use digest::FrameTxSigHash;

/// C12 signatures per key with ~128-bit security (2^14).
pub const DEFAULT_BUDGET: u32 = 1 << 14;

/// Full VERIFY-frame gas of a QuazarAccount (account + shared C12Verifier), as a function
/// of the signature's verify keccak count `h`: `VERIFY_GAS_BASE + h * VERIFY_GAS_PER_HASH_X10 / 10`.
/// Measured on the ethrex bogota-devnet-2 devnet (five receipts, 929..1055 hashes).
pub const VERIFY_GAS_BASE: u64 = 75_700;
/// Gas per verify keccak call, times ten (134.5).
pub const VERIFY_GAS_PER_HASH_X10: u64 = 1_345;

/// Estimated VERIFY-frame gas for a signature that takes `verify_hashes` keccak calls.
pub const fn estimate_verify_frame_gas(verify_hashes: u32) -> u64 {
    VERIFY_GAS_BASE + verify_hashes as u64 * VERIFY_GAS_PER_HASH_X10 / 10
}

/// Signing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Signatures allowed per key; signing is refused at this count.
    pub budget: u32,
    /// From this many used signatures on, [`KeyStatus::rotate_recommended`] is set.
    pub warn_at: u32,
    /// Transaction signatures needing more verify keccak calls are re-made (gas guard).
    /// 1,550 ≈ 284k VERIFY-frame gas, under a 290k frame limit and the 300k cap.
    pub max_verify_hashes: u32,
    /// Signing attempts per request before giving up on the gas guard.
    pub max_attempts: u8,
    /// Verify every signature again with the software Keccak (`SoftKeccak`), independent of
    /// the signing backend, before releasing it.
    pub cpu_check: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self { budget: DEFAULT_BUDGET, warn_at: DEFAULT_BUDGET / 4 * 3, max_verify_hashes: 1_550, max_attempts: 4, cpu_check: true }
    }
}

/// Which key: account index and key generation (incremented on rotation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyPath {
    pub account: u32,
    pub generation: u32,
}

impl KeyPath {
    pub const fn new(account: u32, generation: u32) -> Self {
        Self { account, generation }
    }
    /// The key that replaces this one on rotation.
    pub const fn next_generation(self) -> Self {
        Self { account: self.account, generation: self.generation + 1 }
    }
}

/// 64-byte BIP-39 seed. Wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Seed([u8; 64]);

impl Seed {
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
    /// BIP-39: validate the phrase (wordlist + checksum) and stretch it with the passphrase
    /// (PBKDF2-HMAC-SHA512, 2048 rounds). The phrase must be NFKD-normalised (plain
    /// lowercase English words are).
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, bip39::Error> {
        let m = Mnemonic::parse_normalized(phrase)?;
        Ok(Self(m.to_seed_normalized(passphrase)))
    }
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// 24-word mnemonic for 32 bytes of entropy (from the device TRNG).
pub fn mnemonic_from_entropy(entropy: &[u8; 32]) -> Mnemonic {
    Mnemonic::from_entropy(entropy).expect("32 bytes is a valid BIP-39 entropy length")
}

/// Derive the C12 key for `path`:
///
/// ```text
/// root    = HMAC-SHA512(key = "quazar/c12/v1", seed)
/// x       = HMAC-SHA512(key = root, label | account_be32 | generation_be32)[..16]
///           for label in "sk_seed", "sk_prf", "pk_seed"
/// ```
/// Costs one C12 keygen (5,791 keccak calls) to compute the public root.
pub fn derive_secret_key<P: Permutation>(ctx: &mut Ctx<P>, seed: &Seed, path: KeyPath) -> SecretKey {
    let mut root = {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"quazar/c12/v1").expect("any key length");
        mac.update(&seed.0);
        let mut r = [0u8; 64];
        r.copy_from_slice(&mac.finalize().into_bytes());
        r
    };
    let part = |label: &[u8]| -> [u8; 16] {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&root).expect("any key length");
        mac.update(label);
        mac.update(&path.account.to_be_bytes());
        mac.update(&path.generation.to_be_bytes());
        let out = mac.finalize().into_bytes();
        let mut v = [0u8; 16];
        v.copy_from_slice(&out[..16]);
        v
    };
    let (sk_seed, sk_prf, pk_seed) = (part(b"sk_seed"), part(b"sk_prf"), part(b"pk_seed"));
    root.zeroize();
    SecretKey::from_seeds(ctx, sk_seed, sk_prf, pk_seed)
}

/// Persistent per-key signature counter: the number of signatures already made with a key.
/// On the device this lives in one-way counters / protected storage; it must never go
/// backwards (a restored seed on a new device should start from a recorded count).
pub trait CounterStore {
    type Error;
    fn load(&mut self, path: KeyPath) -> Result<u32, Self::Error>;
    /// Persist `used` for `path`. Must be durable before returning.
    fn store(&mut self, path: KeyPath, used: u32) -> Result<(), Self::Error>;
}

/// Fixed-capacity in-memory counter store (host tools, tests, the emulator).
#[derive(Clone, Debug)]
pub struct MemoryCounters<const CAP: usize> {
    entries: [Option<(KeyPath, u32)>; CAP],
}

impl<const CAP: usize> Default for MemoryCounters<CAP> {
    fn default() -> Self {
        Self { entries: [None; CAP] }
    }
}

/// [`MemoryCounters`] is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterStoreFull;

impl<const CAP: usize> CounterStore for MemoryCounters<CAP> {
    type Error = CounterStoreFull;
    fn load(&mut self, path: KeyPath) -> Result<u32, Self::Error> {
        Ok(self.entries.iter().flatten().find(|(p, _)| *p == path).map_or(0, |(_, n)| *n))
    }
    fn store(&mut self, path: KeyPath, used: u32) -> Result<(), Self::Error> {
        if let Some(e) = self.entries.iter_mut().flatten().find(|(p, _)| *p == path) {
            e.1 = used;
            return Ok(());
        }
        let slot = self.entries.iter_mut().find(|e| e.is_none()).ok_or(CounterStoreFull)?;
        *slot = Some((path, used));
        Ok(())
    }
}

/// Signing errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The counter store failed; nothing was signed.
    Store(E),
    /// The key has used its whole signature budget: rotate to the next generation.
    BudgetExhausted,
    /// Every attempt produced a signature over the verify-gas limit.
    GasGuard,
    /// A fault was detected while signing; the output was wiped.
    Fault,
}

/// Budget state of one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    pub used: u32,
    pub remaining: u32,
    pub rotate_recommended: bool,
}

/// A produced signature's metadata (the 6,512 bytes are written to the caller's buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The 32 bytes the C12 signature covers.
    pub digest: [u8; 32],
    /// Counter value used for this signature (also the C12 R input).
    pub counter: u32,
    /// keccak calls to verify it; `estimate_verify_frame_gas` turns this into gas.
    pub verify_hashes: u32,
    /// Signatures left on this key after this one.
    pub remaining: u32,
}

/// The wallet signer: seed, counter store, policy and a hashing backend.
pub struct Signer<P: Permutation, C: CounterStore> {
    ctx: Ctx<P>,
    seed: Seed,
    counters: C,
    policy: Policy,
    cached: Option<(KeyPath, SecretKey)>,
}

impl<P: Permutation, C: CounterStore> Signer<P, C> {
    pub fn new(perm: P, seed: Seed, counters: C, policy: Policy) -> Self {
        Self { ctx: Ctx::new(perm), seed, counters, policy, cached: None }
    }

    /// Switch to another seed (a restored phrase, a passphrase wallet, a fresh seed after a
    /// wipe). The counter store stays: counts only go up.
    pub fn replace_seed(&mut self, seed: Seed) {
        self.seed = seed;
        self.cached = None;
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn counters(&self) -> &C {
        &self.counters
    }

    /// The hashing backend (e.g. to switch a hardware/software Keccak at runtime).
    pub fn perm_mut(&mut self) -> &mut P {
        &mut self.ctx.perm
    }

    fn key(&mut self, path: KeyPath) -> &SecretKey {
        if self.cached.as_ref().map(|(p, _)| *p) != Some(path) {
            let sk = derive_secret_key(&mut self.ctx, &self.seed, path);
            self.cached = Some((path, sk));
        }
        &self.cached.as_ref().expect("just set").1
    }

    /// Public key of `path` (pkSeed / pkRoot words for the account contract).
    pub fn public_key(&mut self, path: KeyPath) -> PublicKey {
        self.key(path).public_key()
    }

    /// Budget state of `path`.
    pub fn status(&mut self, path: KeyPath) -> Result<KeyStatus, Error<C::Error>> {
        let used = self.counters.load(path).map_err(Error::Store)?;
        Ok(KeyStatus {
            used,
            remaining: self.policy.budget.saturating_sub(used),
            rotate_recommended: used >= self.policy.warn_at,
        })
    }

    /// Sign an EIP-8141 frame transaction (its canonical sig hash), with the verify-gas
    /// guard. The account's VERIFY frame checks this signature against `TXPARAM(SIG_HASH)`.
    pub fn sign_frame_tx(
        &mut self,
        path: KeyPath,
        sig_hash: FrameTxSigHash,
        out: &mut [u8; SIG_LEN],
    ) -> Result<Signed, Error<C::Error>> {
        self.sign_digest(path, sig_hash.0, true, out)
    }

    /// `personal_sign` (EIP-191 version 0x45) of `message` for `account` on `chain_id`,
    /// in the form QuazarAccount's ERC-1271 `isValidSignature` checks.
    pub fn sign_personal_message(
        &mut self,
        path: KeyPath,
        chain_id: u64,
        account: [u8; 20],
        message: &[u8],
        out: &mut [u8; SIG_LEN],
    ) -> Result<Signed, Error<C::Error>> {
        let hash = digest::eip191_hash(&mut self.ctx.perm, message);
        let d = digest::account_message_digest(&mut self.ctx.perm, chain_id, account, &hash);
        self.sign_digest(path, d, false, out)
    }

    /// EIP-712 typed data (`domainSeparator`, `hashStruct(message)`) for `account` on
    /// `chain_id`, in the form QuazarAccount's ERC-1271 `isValidSignature` checks.
    pub fn sign_typed_data(
        &mut self,
        path: KeyPath,
        chain_id: u64,
        account: [u8; 20],
        domain_separator: &[u8; 32],
        struct_hash: &[u8; 32],
        out: &mut [u8; SIG_LEN],
    ) -> Result<Signed, Error<C::Error>> {
        let hash = digest::eip712_hash(&mut self.ctx.perm, domain_separator, struct_hash);
        let d = digest::account_message_digest(&mut self.ctx.perm, chain_id, account, &hash);
        self.sign_digest(path, d, false, out)
    }

    fn sign_digest(
        &mut self,
        path: KeyPath,
        digest: [u8; 32],
        gas_guard: bool,
        out: &mut [u8; SIG_LEN],
    ) -> Result<Signed, Error<C::Error>> {
        let policy = self.policy;
        for _ in 0..policy.max_attempts.max(1) {
            let used = self.counters.load(path).map_err(Error::Store)?;
            if used >= policy.budget {
                out.fill(0);
                return Err(Error::BudgetExhausted);
            }
            // Consume the counter slot before any signature exists: a crash after this
            // point wastes a slot but can never reuse one.
            self.counters.store(path, used + 1).map_err(Error::Store)?;

            self.key(path);
            let (ctx, sk) = (&mut self.ctx, &self.cached.as_ref().expect("derived").1);
            let info = quazar_c12::sign(ctx, sk, &digest, used, out).map_err(|_| Error::Fault)?;
            if gas_guard && info.verify_hashes > policy.max_verify_hashes {
                out.fill(0);
                continue;
            }
            if policy.cpu_check && !quazar_c12::verify(&mut Ctx::new(SoftKeccak), &sk.public_key(), &digest, out) {
                out.fill(0);
                return Err(Error::Fault);
            }
            return Ok(Signed {
                digest,
                counter: used,
                verify_hashes: info.verify_hashes,
                remaining: policy.budget - (used + 1),
            });
        }
        out.fill(0);
        Err(Error::GasGuard)
    }
}
