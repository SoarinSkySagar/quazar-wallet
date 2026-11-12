//! What exactly gets signed. Every C12 signature from the wallet covers one of:
//!
//! * a **frame transaction**: the EIP-8141 canonical sig hash
//!   `keccak256(0x06 | rlp(tx with empty-msg signatures elided to their length))`;
//! * an **account message**: `keccak256(0x19 | 0x51 | chainId (32 B) | account (20 B) | hash)`
//!   where `hash` is an EIP-191 or EIP-712 hash. `0x19` keeps it from ever being a valid
//!   RLP transaction encoding (EIP-191), `0x51` ("Q") marks Quazar account messages, and the
//!   chain id and account bind it to one account on one chain (no replay across accounts that
//!   share a key, or across chains). QuazarAccount's ERC-1271 check rebuilds the same value.
//!
//! The two preimage spaces start with different bytes (0x06 vs 0x19), so a transaction
//! signature can never be a message signature or vice versa.

use quazar_c12::hash::{keccak256, Keccak256, Permutation};

/// An EIP-8141 canonical signature hash.
///
/// Interim: until the device decodes the frame transaction itself (PLAN M2), the sig hash
/// comes from the host and the device is blind to the transaction contents. Construct it
/// only from a sig hash the device computed or the user approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameTxSigHash(pub(crate) [u8; 32]);

impl FrameTxSigHash {
    /// Wrap a sig hash computed elsewhere (see the type docs).
    pub fn from_host_unverified(sig_hash: [u8; 32]) -> Self {
        Self(sig_hash)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// EIP-191 version 0x45 (`personal_sign`):
/// `keccak256("\x19Ethereum Signed Message:\n" | decimal(len(message)) | message)`.
pub fn eip191_hash<P: Permutation>(perm: &mut P, message: &[u8]) -> [u8; 32] {
    let mut len = [0u8; 20];
    let mut n = message.len();
    let mut i = len.len();
    loop {
        i -= 1;
        len[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut h = Keccak256::new(perm);
    h.update(b"\x19Ethereum Signed Message:\n");
    h.update(&len[i..]);
    h.update(message);
    h.finalize()
}

/// EIP-712: `keccak256(0x19 0x01 | domainSeparator | hashStruct(message))`.
pub fn eip712_hash<P: Permutation>(perm: &mut P, domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(domain_separator);
    buf[34..].copy_from_slice(struct_hash);
    keccak256(perm, &buf)
}

/// The value a Quazar account message signature covers (see the module docs).
pub fn account_message_digest<P: Permutation>(
    perm: &mut P,
    chain_id: u64,
    account: [u8; 20],
    hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0] = 0x19;
    buf[1] = 0x51;
    buf[26..34].copy_from_slice(&chain_id.to_be_bytes()); // uint256, big-endian
    buf[34..54].copy_from_slice(&account);
    buf[54..].copy_from_slice(hash);
    keccak256(perm, &buf)
}
