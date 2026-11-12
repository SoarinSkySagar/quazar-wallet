//! C12 parameter set and signature layout.
//!
//! Plain SPHINCS+ (WOTS+ with checksum, plain FORS, no counter grinding) over
//! keccak256 truncated to 16 bytes.

/// Hash output / security parameter, bytes.
pub const N: usize = 16;
/// Total hypertree height (2^H signing positions).
pub const H: usize = 20;
/// Hypertree layers.
pub const D: usize = 5;
/// Height of each XMSS tree (H / D).
pub const HP: usize = 4;
/// FORS tree height (2^A leaves per tree).
pub const A: usize = 7;
/// Number of FORS trees.
pub const K: usize = 20;
/// Winternitz parameter.
pub const W: usize = 8;
/// log2(W).
pub const LOG_W: usize = 3;
/// WOTS+ message digits. C12 takes 42 base-8 digits from the low 126 bits of the
/// 128-bit node (the reference verifier ignores the node's top 2 bits).
pub const L1: usize = 42;
/// WOTS+ checksum digits (max checksum 42*7 = 294 < 2^9).
pub const L2: usize = 3;
/// WOTS+ chains.
pub const L: usize = L1 + L2;
/// Bytes of per-signature randomness R in the signature (16-byte value + 16 zero bytes).
pub const R_LEN: usize = 32;

/// One FORS tree in the signature: secret leaf + A auth nodes.
pub const FORS_TREE_LEN: usize = N + A * N; // 128
/// All FORS trees.
pub const FORS_LEN: usize = K * FORS_TREE_LEN; // 2560
/// One hypertree layer: WOTS+ signature + XMSS auth path.
pub const HT_LAYER_LEN: usize = L * N + HP * N; // 784
/// All hypertree layers.
pub const HT_LEN: usize = D * HT_LAYER_LEN; // 3920
/// Signature length.
pub const SIG_LEN: usize = R_LEN + FORS_LEN + HT_LEN; // 6512

/// Offset of the FORS part in the signature.
pub const FORS_OFFSET: usize = R_LEN;
/// Offset of the hypertree part in the signature.
pub const HT_OFFSET: usize = R_LEN + FORS_LEN;

/// Domain-separation word appended to H_msg (0xFF..FC).
pub const HMSG_DOMAIN: [u8; 32] = {
    let mut d = [0xFFu8; 32];
    d[31] = 0xFC;
    d
};

/// Number of keccak256 calls to derive a public key (one XMSS tree: 16 leaves of
/// 45 secrets + 45*7 chain steps + 1 T_l, then 15 H nodes).
pub const KEYGEN_HASHES: u64 = (1 << HP) * (L + L * (W - 1) + 1) as u64 + ((1 << HP) - 1) as u64;
/// Number of keccak256 calls to sign (R + H_msg + K FORS trees + T_k + D XMSS trees).
pub const SIGN_HASHES: u64 =
    2 + (K * ((1 << A) * 2 + (1 << A) - 1)) as u64 + 1 + D as u64 * KEYGEN_HASHES;

// The layout must add up to the C12 signature size used on chain.
const _: () = assert!(SIG_LEN == 6512);
const _: () = assert!(H == D * HP);
const _: () = assert!(L1 * LOG_W <= 8 * N);
