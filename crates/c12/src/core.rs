//! Tweakable hashes, WOTS+, XMSS and FORS building blocks shared by signing and
//! verification. Every 16-byte value enters keccak as a 32-byte word (value followed
//! by 16 zero bytes) and outputs are the first 16 bytes of the digest, matching the
//! on-chain verifier's `bytes32` / `N_MASK` convention.

use crate::adrs::{self, adrs};
use crate::hash::{Keccak256, Permutation};
use crate::params::*;

pub type Node = [u8; N];

/// Hashing context: a permutation backend plus a keccak256 call counter.
pub struct Ctx<P: Permutation> {
    pub perm: P,
    pub hashes: u64,
}

#[inline]
fn trunc(d: [u8; 32]) -> Node {
    let mut n = [0u8; N];
    n.copy_from_slice(&d[..N]);
    n
}

impl<P: Permutation> Ctx<P> {
    pub fn new(perm: P) -> Self {
        Self { perm, hashes: 0 }
    }

    #[inline]
    fn begin(&mut self) -> Keccak256<'_, P> {
        self.hashes += 1;
        Keccak256::new(&mut self.perm)
    }

    /// keccak(seed32 | adrs32 | ...) with the tweak prefix absorbed.
    #[inline]
    fn tweak(&mut self, seed: &Node, a: &[u8; 32]) -> Keccak256<'_, P> {
        let mut h = self.begin();
        h.update(seed);
        h.update_zeros(16);
        h.update(a);
        h
    }

    /// F(seed, adrs, m) = keccak(seed32 | adrs32 | m32)[..16]
    pub fn f(&mut self, seed: &Node, a: &[u8; 32], m: &Node) -> Node {
        let mut h = self.tweak(seed, a);
        h.update(m);
        h.update_zeros(16);
        trunc(h.finalize())
    }

    /// H(seed, adrs, l, r) = keccak(seed32 | adrs32 | l32 | r32)[..16]
    pub fn h(&mut self, seed: &Node, a: &[u8; 32], l: &Node, r: &Node) -> Node {
        let mut h = self.tweak(seed, a);
        h.update(l);
        h.update_zeros(16);
        h.update(r);
        h.update_zeros(16);
        trunc(h.finalize())
    }

    /// T(seed, adrs, v_0..v_m) = keccak(seed32 | adrs32 | v_0 32 | ... )[..16]
    pub fn t(&mut self, seed: &Node, a: &[u8; 32], vals: &[Node]) -> Node {
        let mut h = self.tweak(seed, a);
        for v in vals {
            h.update(v);
            h.update_zeros(16);
        }
        trunc(h.finalize())
    }

    /// H_msg = keccak(seed32 | root32 | R32 | msg32 | 0xFF..FC), full 32 bytes.
    pub fn h_msg(&mut self, seed: &Node, root: &Node, r_word: &[u8; 32], msg: &[u8; 32]) -> [u8; 32] {
        let mut h = self.begin();
        h.update(seed);
        h.update_zeros(16);
        h.update(root);
        h.update_zeros(16);
        h.update(r_word);
        h.update(msg);
        h.update(&HMSG_DOMAIN);
        h.finalize()
    }

    /// R = keccak(sk_prf32 | "spx_R" | msg32 | counter_be4)[..16]
    pub fn prf_msg(&mut self, sk_prf: &Node, msg: &[u8; 32], counter: u32) -> Node {
        let mut h = self.begin();
        h.update(sk_prf);
        h.update_zeros(16);
        h.update(b"spx_R");
        h.update(msg);
        h.update(&counter.to_be_bytes());
        trunc(h.finalize())
    }

    /// WOTS+ chain secret = keccak(sk_seed32 | "spx_wots" | layer4 | tree8 | kp4 | chain4)[..16]
    pub fn wots_secret(&mut self, sk_seed: &Node, layer: u32, tree: u64, kp: u32, chain: u32) -> Node {
        let mut h = self.begin();
        h.update(sk_seed);
        h.update_zeros(16);
        h.update(b"spx_wots");
        h.update(&layer.to_be_bytes());
        h.update(&tree.to_be_bytes());
        h.update(&kp.to_be_bytes());
        h.update(&chain.to_be_bytes());
        trunc(h.finalize())
    }

    /// FORS leaf secret = keccak(sk_seed32 | "spx_fors" | t4 | j4)[..16]
    pub fn fors_secret(&mut self, sk_seed: &Node, t: u32, j: u32) -> Node {
        let mut h = self.begin();
        h.update(sk_seed);
        h.update_zeros(16);
        h.update(b"spx_fors");
        h.update(&t.to_be_bytes());
        h.update(&j.to_be_bytes());
        trunc(h.finalize())
    }

    /// Run `steps` WOTS+ chain steps starting at position `start`.
    #[allow(clippy::too_many_arguments)]
    pub fn chain(
        &mut self,
        seed: &Node,
        layer: u32,
        tree: u64,
        kp: u32,
        ci: u32,
        start: u32,
        steps: u32,
        mut v: Node,
    ) -> Node {
        for s in 0..steps {
            let a = adrs(layer, tree, adrs::WOTS_HASH, kp, ci, start + s, 0);
            v = self.f(seed, &a, &v);
        }
        v
    }

    /// Hash a node up an auth path. `node_adrs(height, parent_index)` gives the ADRS.
    pub fn climb(
        &mut self,
        seed: &Node,
        mut node: Node,
        mut idx: u32,
        auth: &[Node],
        node_adrs: impl Fn(u32, u32) -> [u8; 32],
    ) -> Node {
        for (j, sib) in auth.iter().enumerate() {
            let parent = idx >> 1;
            let a = node_adrs(j as u32 + 1, parent);
            node = if idx & 1 == 0 { self.h(seed, &a, &node, sib) } else { self.h(seed, &a, sib, &node) };
            idx = parent;
        }
        node
    }
}

/// WOTS+ digits for a 16-byte node: 42 base-8 digits LSB-first from the node read as a
/// big-endian 128-bit integer, then 3 checksum digits MSB-first.
pub fn wots_digits(node: &Node) -> [u32; L] {
    let v = u128::from_be_bytes(*node);
    let mut d = [0u32; L];
    let mut csum = 0u32;
    for (i, di) in d.iter_mut().take(L1).enumerate() {
        *di = ((v >> (LOG_W * i)) & (W as u128 - 1)) as u32;
        csum += (W as u32 - 1) - *di;
    }
    let shifted = csum << 7; // L2*LOG_W = 9 bits, left-aligned in 16
    for j in 0..L2 {
        d[L1 + j] = (shifted >> (13 - 3 * j)) & (W as u32 - 1);
    }
    d
}

/// Fields selected by H_msg, read LSB-first from the digest as a big-endian 256-bit integer.
pub struct Indices {
    /// FORS leaf index per tree (7 bits each, bits 0..140).
    pub md: [u32; K],
    /// Hypertree tree index at layer 0 (16 bits at bit 140).
    pub tree: u64,
    /// Leaf index within that tree (4 bits at bit 156).
    pub leaf: u32,
}

pub fn indices(digest: &[u8; 32]) -> Indices {
    let hi = u128::from_be_bytes(digest[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(digest[16..].try_into().unwrap());
    let bits = |off: usize, len: usize| -> u32 {
        let v = if off >= 128 {
            hi >> (off - 128)
        } else if off == 0 {
            lo
        } else {
            (lo >> off) | (hi << (128 - off))
        };
        (v & ((1u128 << len) - 1)) as u32
    };
    let mut md = [0u32; K];
    for (t, m) in md.iter_mut().enumerate() {
        *m = bits(A * t, A);
    }
    Indices { md, tree: bits(K * A, H - HP) as u64, leaf: bits(K * A + H - HP, HP) }
}

pub fn fors_adrs(tree: u64, leaf: u32, t: u32) -> impl Fn(u32, u32) -> [u8; 32] {
    move |height, idx| adrs(0, tree, adrs::FORS_TREE, leaf, 0, height, (t << (A as u32 - height)) | idx)
}

pub fn xmss_adrs(layer: u32, tree: u64) -> impl Fn(u32, u32) -> [u8; 32] {
    move |height, idx| adrs(layer, tree, adrs::XMSS_TREE, 0, 0, height, idx)
}
