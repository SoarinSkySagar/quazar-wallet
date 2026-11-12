//! # quazar-c12
//!
//! Signer and verifier for **SPHINCS- C12**: plain SPHINCS+ (WOTS+ with checksum,
//! plain FORS) over keccak256 truncated to 16 bytes, with
//! `n=16 h=20 d=5 h'=4 a=7 k=20 w=8 l=45`, 6,512-byte signatures and ~36.6k keccak
//! calls per signature. Signatures are byte-compatible with the C12 on-chain verifier
//! (`verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes sig)`).
//!
//! `no_std`, no heap. Hashing goes through [`hash::Permutation`], so the Keccak-f[1600]
//! permutation can be swapped for the Baochip-1x hardware engine.
//!
//! Security budget: stateless, with the signing position picked by H_msg out of 2^20.
//! 128-bit security up to ~2^14 signatures per key, ~109 bits at 2^18, ~95 at 2^20.
//! Track a per-key signature count and rotate keys well before 2^14.

#![no_std]
#![forbid(unsafe_code)]

pub mod adrs;
pub mod core;
pub mod hash;
pub mod params;
mod sign;
mod verify;

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::core::Ctx;
pub use crate::hash::{Permutation, SoftKeccak};
pub use crate::params::{N, SIG_LEN};
pub use crate::sign::{sign, sign_unchecked};
pub use crate::verify::verify;

/// Errors from signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The recomputed hypertree root did not match the public key (fault or corrupted key).
    FaultDetected,
}

/// What [`sign`] learned while checking the signature it produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignInfo {
    /// keccak256 calls the verification took. On-chain verify gas is linear in this
    /// (FORS cost is fixed; WOTS+ chain lengths vary per signature), so a signer can
    /// re-sign with another counter if a signature would be too expensive to verify.
    pub verify_hashes: u32,
}

/// Public key: two 16-byte values. On chain each is a `bytes32` with the value in the
/// high 16 bytes and zeros in the low 16 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub seed: [u8; N],
    pub root: [u8; N],
}

impl PublicKey {
    /// `pkSeed` as the verifier's `bytes32`.
    pub fn seed_word(&self) -> [u8; 32] {
        word(&self.seed)
    }
    /// `pkRoot` as the verifier's `bytes32`.
    pub fn root_word(&self) -> [u8; 32] {
        word(&self.root)
    }
    /// Parse from the two on-chain `bytes32` words (low 16 bytes must be zero).
    pub fn from_words(seed: &[u8; 32], root: &[u8; 32]) -> Option<Self> {
        if seed[N..].iter().chain(root[N..].iter()).any(|&b| b != 0) {
            return None;
        }
        Some(Self { seed: seed[..N].try_into().unwrap(), root: root[..N].try_into().unwrap() })
    }
}

fn word(v: &[u8; N]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..N].copy_from_slice(v);
    w
}

/// Secret key. Wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub(crate) sk_seed: [u8; N],
    pub(crate) sk_prf: [u8; N],
    pub(crate) pk_seed: [u8; N],
    pub(crate) pk_root: [u8; N],
}

impl SecretKey {
    /// Build from the three seeds, computing the public-key root (one XMSS tree,
    /// `params::KEYGEN_HASHES` keccak calls).
    pub fn from_seeds<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let pk_root = sign::pk_root(ctx, &sk_seed, &pk_seed);
        Self { sk_seed, sk_prf, pk_seed, pk_root }
    }

    /// Derive from a 32-byte master secret: each seed is
    /// `HMAC-SHA512(master, "JARDIN/SPX/{SKSEED,SKPRF,PKSEED}")[..16]`.
    /// (Same derivation as the reference C12 signer, so keys match its test vectors.)
    pub fn from_master<P: Permutation>(ctx: &mut Ctx<P>, master: &[u8; 32]) -> Self {
        let derive = |label: &[u8]| -> [u8; N] {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(master).expect("any key length");
            mac.update(label);
            let out = mac.finalize().into_bytes();
            out[..N].try_into().unwrap()
        };
        Self::from_seeds(ctx, derive(b"JARDIN/SPX/SKSEED"), derive(b"JARDIN/SPX/SKPRF"), derive(b"JARDIN/SPX/PKSEED"))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey { seed: self.pk_seed, root: self.pk_root }
    }
}
