//! # quazar-signer
//!
//! The wallet's signing policy on top of [`quazar_lean_sphincs`] (leanSPHINCS: SLH-DSA on
//! Keccak-256 with WOTS+C and an 8/8/10 hypertree):
//!
//! * **Seeds and keys.** A BIP-39 mnemonic (24 words = 32 bytes of TRNG entropy) gives a
//!   64-byte seed; each account and key generation gets its own leanSPHINCS key
//!   ([`KeyPath`], [`derive_signing_key`]). Rotating a key = moving to the next generation.
//! * **Stateless.** leanSPHINCS allows `2^30` signatures per key (centuries of continuous
//!   signing on the device), so the signer keeps no per-key state: no counters, no budget.
//! * **Domain separation.** The signer never signs a bare 32-byte value chosen by the host.
//!   Transactions sign the EIP-8141 sig hash; messages sign
//!   `keccak256(0x19 0x51 | chainId | account | hash)` where `hash` is the EIP-191 or
//!   EIP-712 hash, computed here from the message parts ([`digest`]). The two spaces cannot
//!   collide, and the QuazarAccount contract checks ERC-1271 signatures the same way.
//! * **Constant verify cost.** Every signature verifies in 491 keccak256 calls (515
//!   permutations), ~130k gas in the shared verifier: there is no gas guard to re-sign for.
//! * **Fault checks.** A glitched hash in a FORS or lower tree can give a signature that
//!   verifies while a one-time key signs a second value (the "grafting trees" attack), so
//!   with [`Policy::double_sign`] every signature is made twice and compared. It is then
//!   verified with the signing backend and, with [`Policy::cpu_check`], once more with the
//!   software Keccak on the CPU, so a faulty or glitched hash engine (the Baochip's combohash
//!   or BIO core) can't release a signature the honest public key doesn't accept.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod digest;

use hmac::{Hmac, Mac};
pub use quazar_lean_sphincs::{PublicKey, SigningKey, SIG_LEN, VERIFY_HASHES};
use quazar_lean_sphincs::{verify, Ctx, Permutation, SoftKeccak};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use bip39::{Language, Mnemonic};
pub use digest::FrameTxSigHash;

/// Full VERIFY-frame gas of a QuazarAccount (account + shared LeanSphincsVerifier): the same
/// for every signature. Measured in the Foundry account tests (verifier ~130k + account and
/// call overhead); the devnet run refines it.
pub const VERIFY_FRAME_GAS: u64 = 150_000;

/// Keys kept built (~33 KiB each): the account in use and one more (e.g. the next
/// generation during a rotation).
pub const KEY_CACHE: usize = 2;

/// Signing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Make every signature twice and compare (against the grafting-trees fault attack).
    pub double_sign: bool,
    /// Verify every signature again with the software Keccak (`SoftKeccak`), independent of
    /// the signing backend, before releasing it.
    pub cpu_check: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self { double_sign: true, cpu_check: true }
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

/// Derive the leanSPHINCS key for `path`:
///
/// ```text
/// root    = HMAC-SHA512(key = "quazar/leansphincs/v1", seed)
/// SK.seed = HMAC-SHA512(key = root, "sk_seed" | account_be32 | generation_be32)[..32]
/// ```
/// Costs one leanSPHINCS key generation (271,361 permutations, the top tree, kept in the key).
pub fn derive_signing_key<P: Permutation>(ctx: &mut Ctx<P>, seed: &Seed, path: KeyPath) -> SigningKey {
    try_derive_signing_key(ctx, seed, path).expect("key generation cancelled")
}

/// [`derive_signing_key`], or `None` if the backend cancels the work midway.
pub fn try_derive_signing_key<P: Permutation>(ctx: &mut Ctx<P>, seed: &Seed, path: KeyPath) -> Option<SigningKey> {
    let mut sk_seed = derive_sk_seed(seed, path);
    let key = SigningKey::try_new(ctx, &sk_seed);
    sk_seed.zeroize();
    key
}

/// The 32-byte `SK.seed` of `path` (see [`derive_signing_key`]).
pub fn derive_sk_seed(seed: &Seed, path: KeyPath) -> [u8; 32] {
    let mut root = {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"quazar/leansphincs/v1").expect("any key length");
        mac.update(&seed.0);
        let mut r = [0u8; 64];
        r.copy_from_slice(&mac.finalize().into_bytes());
        r
    };
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&root).expect("any key length");
    mac.update(b"sk_seed");
    mac.update(&path.account.to_be_bytes());
    mac.update(&path.generation.to_be_bytes());
    let mut out = mac.finalize().into_bytes();
    let mut v = [0u8; 32];
    v.copy_from_slice(&out[..32]);
    out.zeroize();
    root.zeroize();
    v
}

/// Signing errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A fault was detected while signing; the output was wiped.
    Fault,
    /// The backend cancelled the work ([`Permutation::cancelled`]); nothing was produced.
    Cancelled,
}

/// A produced signature's metadata (the 7,740 bytes are written to the caller's buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The 32 bytes the signature covers.
    pub digest: [u8; 32],
    /// keccak256 calls to verify it ([`VERIFY_HASHES`] for every signature).
    pub verify_hashes: u32,
}

/// The wallet signer: seed, policy and a hashing backend.
pub struct Signer<P: Permutation> {
    ctx: Ctx<P>,
    seed: Seed,
    policy: Policy,
    /// Built keys, most recently used first (at most [`KEY_CACHE`]).
    cached: alloc::vec::Vec<(KeyPath, SigningKey)>,
    /// The public key of every key built so far (32 bytes each, kept when its key is evicted).
    pks: alloc::vec::Vec<(KeyPath, PublicKey)>,
}

impl<P: Permutation> Signer<P> {
    pub fn new(perm: P, seed: Seed, policy: Policy) -> Self {
        Self { ctx: Ctx::new(perm), seed, policy, cached: alloc::vec::Vec::new(), pks: alloc::vec::Vec::new() }
    }

    /// Switch to another seed (a restored phrase, a passphrase wallet, a fresh seed after a
    /// wipe).
    pub fn replace_seed(&mut self, seed: Seed) {
        self.seed = seed;
        self.cached.clear();
        self.pks.clear();
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// The hashing backend (e.g. to switch a hardware/software Keccak at runtime).
    pub fn perm_mut(&mut self) -> &mut P {
        &mut self.ctx.perm
    }

    /// The key of `path`, built on first use (a key generation) and kept until another path
    /// or seed is used.
    fn key(&mut self, path: KeyPath) -> Result<&SigningKey, Error> {
        match self.cached.iter().position(|(p, _)| *p == path) {
            Some(i) => {
                let k = self.cached.remove(i);
                self.cached.insert(0, k);
            }
            None => {
                let sk = try_derive_signing_key(&mut self.ctx, &self.seed, path).ok_or(Error::Cancelled)?;
                self.cached.truncate(KEY_CACHE - 1);
                if !self.pks.iter().any(|(p, _)| *p == path) {
                    self.pks.push((path, sk.public_key()));
                }
                self.cached.insert(0, (path, sk));
            }
        }
        Ok(&self.cached[0].1)
    }

    /// Build `path`'s key now if it isn't built (a key generation), e.g. ahead of signing.
    pub fn prepare(&mut self, path: KeyPath) -> Result<(), Error> {
        self.key(path).map(|_| ())
    }

    /// The public key of `path` if it was built since the seed was set (no hashing).
    pub fn known_public_key(&self, path: KeyPath) -> Option<PublicKey> {
        self.pks.iter().find(|(p, _)| *p == path).map(|(_, k)| *k)
    }

    /// Public key of `path` (pkSeed / pkRoot words for the account contract): remembered, or
    /// from a key generation.
    pub fn public_key(&mut self, path: KeyPath) -> PublicKey {
        if let Some(pk) = self.known_public_key(path) {
            return pk;
        }
        self.key(path).expect("key generation cancelled").public_key()
    }

    /// Whether `path`'s key is built (signing with it needs no key generation).
    pub fn is_ready(&self, path: KeyPath) -> bool {
        self.cached.iter().any(|(p, _)| *p == path)
    }

    /// Sign an EIP-8141 frame transaction (its canonical sig hash). The account's VERIFY
    /// frame checks this signature against `TXPARAM(SIG_HASH)`.
    pub fn sign_frame_tx(
        &mut self,
        path: KeyPath,
        sig_hash: FrameTxSigHash,
        out: &mut [u8; SIG_LEN],
    ) -> Result<Signed, Error> {
        self.sign_digest(path, sig_hash.0, out)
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
    ) -> Result<Signed, Error> {
        let hash = digest::eip191_hash(&mut self.ctx.perm, message);
        let d = digest::account_message_digest(&mut self.ctx.perm, chain_id, account, &hash);
        self.sign_digest(path, d, out)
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
    ) -> Result<Signed, Error> {
        let hash = digest::eip712_hash(&mut self.ctx.perm, domain_separator, struct_hash);
        let d = digest::account_message_digest(&mut self.ctx.perm, chain_id, account, &hash);
        self.sign_digest(path, d, out)
    }

    fn sign_digest(&mut self, path: KeyPath, digest: [u8; 32], out: &mut [u8; SIG_LEN]) -> Result<Signed, Error> {
        let policy = self.policy;
        self.key(path)?;
        let (ctx, sk) = (&mut self.ctx, &self.cached[0].1);
        let mut ok = sk.sign_into(ctx, &digest, out);
        if ok && policy.double_sign {
            let mut again = alloc::boxed::Box::new([0u8; SIG_LEN]);
            ok = sk.sign_into(ctx, &digest, &mut again) && again[..] == out[..];
        }
        let pk = sk.public_key();
        ok = ok && verify(ctx, &pk, &digest, &out[..]);
        if ok && policy.cpu_check {
            ok = verify(&mut Ctx::new(SoftKeccak), &pk, &digest, &out[..]);
        }
        if !ok {
            out.fill(0);
            return Err(if ctx.perm.cancelled() { Error::Cancelled } else { Error::Fault });
        }
        Ok(Signed { digest, verify_hashes: VERIFY_HASHES })
    }
}
