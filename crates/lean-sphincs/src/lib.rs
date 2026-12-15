//! # quazar-lean-sphincs
//!
//! leanSPHINCS: SLH-DSA (FIPS 205) on Keccak-256 and SHAKE256 with hash values of n = 18 bytes,
//! WOTS+C one-time signatures (36 chains of 16 positions, digit sum 340) and a three-layer
//! hypertree of heights 5, 5 and 18 whose top tree the signer prunes to its first 2^10 leaves
//! (the "standard" profile: 340,000 signatures per key). A public key is 36 bytes, a signature
//! 5,646 bytes, and verification a constant 829 Keccak-f[1600] permutations.
//!
//! This follows the specification in ethereum/lean-sphincs (`formal/Scheme/Spec.lean`, commit
//! f3b25a4; the file is the same as at 164608f, which the reference Rust crate pins) call for
//! call, and is checked against the known answer in `formal/Tests/Spec.lean`
//! (`tests/vectors.rs`).
//!
//! Every hash goes through a [`Permutation`]: Keccak-256 and SHAKE256 are the same sponge on
//! Keccak-f[1600] with different padding, so the Baochip's combohash engine, its BIO core, or the
//! engine and the CPU in parallel ([`Permutation::permute2`], used for independent single-block
//! hashes) do all the work.
//!
//! The top tree (1,024 one-time keys, ~565k permutations) depends only on the key, so
//! [`SigningKey`] builds it once and keeps all its levels (36 KiB); each signature then builds
//! the FORS instance and the two lower trees the digest picks (~76k permutations).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
pub use quazar_c12::{Permutation, SoftKeccak};
pub use quazar_c12::hash::HashChain;
use quazar_c12::hash::{single_block_state, Keccak256, RATE};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------- parameters

/// `n`: bytes of a hash value, `P` and a Merkle node.
pub const N: usize = 18;
/// The message the scheme signs: 36 bytes.
pub const MSG_LEN: usize = 36;
pub const SEED_LEN: usize = 32;
pub const PK_LEN: usize = 2 * N;
/// `v`: chains of a WOTS+C key.
pub const V: usize = 36;
/// Positions of a chain.
pub const W: usize = 16;
/// `T`: the digit sum of a codeword.
pub const TARGET_SUM: u32 = 340;
/// Heights of the three layers, bottom first.
pub const LAYERS: [usize; 3] = [5, 5, 18];
/// `k` FORS trees of height `a`.
pub const FORS_TREES: usize = 16;
pub const FORS_HEIGHT: usize = 10;
/// The standard profile keeps the first `2^PRUNE` leaves of the top tree.
pub const PRUNE: usize = 10;
/// The signatures one key may make (the standard profile's limit). The caller enforces it: the
/// scheme is stateless.
pub const SIGNATURE_LIMIT: u32 = 340_000;
/// A signature: `R | FORS (16 x 198) | layer 0 (742) | layer 1 (742) | layer 2 (976)`.
pub const SIG_LEN: usize = N + FORS_TREES * (FORS_HEIGHT + 1) * N + layer_sig_len(LAYERS[0]) + layer_sig_len(LAYERS[1]) + layer_sig_len(LAYERS[2]);
/// Keccak-f[1600] permutations of one verification.
pub const VERIFY_PERMUTATIONS: u32 = 829;
/// keccak256 calls of one verification (the on-chain verifier's `KECCAK256` count).
pub const VERIFY_HASHES: u32 = 812;
/// Permutations of a key generation, about: the top tree (1,024 one-time keys of 36 chains of 15
/// steps) and the key expansion.
pub const KEYGEN_PERMUTATIONS: u32 = 565_000;

/// One-time keys built together when a tree is made (their chains go to the backend as one batch).
const KEY_BATCH: usize = 8;
/// Trials per batch in the counter and randomizer searches (the least winner is still the one taken).
const SEARCH_BATCH: u32 = 24;
/// FORS leaves hashed per batch.
const LEAF_BATCH: usize = 128;
/// FORS trees built together: their secrets squeezed side by side and their leaves and levels hashed in shared
/// batches (the top levels of one tree alone are batches of 4, 2, 1). Each tree in hand costs ~37 KiB of heap.
const FORS_GROUP: usize = 4;

const TAG: &[u8; 11] = b"leanSPHINCS";
const CONTEXT: &[u8; 40] = b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";
/// FIPS 205's framing of a message under a context: `0x00 | len(CONTEXT) | CONTEXT`.
const FRAME_LEN: usize = 2 + CONTEXT.len();

const fn layer_sig_len(h: usize) -> usize {
    4 + V * N + h * N
}

const _: () = assert!(SIG_LEN == 5646);

/// The 36-byte message of a 32-byte digest: the digest, then four zero bytes. The account contract
/// builds the same message (the verifier takes it as two words: the digest, and `0` for the last
/// four bytes), so every signature covers exactly one 32-byte digest.
pub fn message_of(digest: &[u8; 32]) -> [u8; MSG_LEN] {
    let mut m = [0u8; MSG_LEN];
    m[..32].copy_from_slice(digest);
    m
}

fn frame() -> [u8; FRAME_LEN] {
    let mut f = [0u8; FRAME_LEN];
    f[1] = CONTEXT.len() as u8;
    f[2..].copy_from_slice(CONTEXT);
    f
}

pub type Node = [u8; N];

// ---------------------------------------------------------------- addresses

const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;
const ENCODING: u8 = 7;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

const ADRS_LEN: usize = 22;

/// `[ layer: 1 | tree: 8 | type: 1 | key pair: 4 | word 2: 4 | word 3: 4 ]`, big-endian (the
/// compressed address of FIPS 205).
fn adrs(layer: u8, tree: u64, ty: u8, kp: u32, w2: u32, w3: u32) -> [u8; ADRS_LEN] {
    let mut a = [0u8; ADRS_LEN];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = ty;
    a[10..14].copy_from_slice(&kp.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

/// `(tree, leaf)` of the 28-bit hypertree `index` at `layer`.
fn position(index: u32, layer: usize) -> (u64, u32) {
    let below: usize = LAYERS[..layer].iter().sum();
    let e = (index >> below) as u64;
    (e >> LAYERS[layer], (e & ((1 << LAYERS[layer]) - 1)) as u32)
}

/// A one-time key `(layer, tree, leaf)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    layer: usize,
    tree: u64,
    leaf: u32,
}

impl Key {
    fn at(index: u32, layer: usize) -> Self {
        let (tree, leaf) = position(index, layer);
        Key { layer, tree, leaf }
    }
    fn adrs(&self, ty: u8, w2: u32, w3: u32) -> [u8; ADRS_LEN] {
        adrs(self.layer as u8, self.tree, ty, self.leaf, w2, w3)
    }
}

// ---------------------------------------------------------------- the hashes

/// Hashing over a Keccak-f[1600] backend: `Th(P, ADRS, x) = Keccak256(P | ADRS | x)[..18]`, and
/// SHAKE256 for the secrets.
pub struct Ctx<P: Permutation> {
    pub perm: P,
}

#[inline]
fn first_n(state: &[u64; 25]) -> Node {
    let mut o = [0u8; N];
    for (i, b) in o.iter_mut().enumerate() {
        *b = (state[i / 8] >> (8 * (i % 8))) as u8;
    }
    o
}

/// `P | ADRS | payload` in a stack buffer (single-block inputs only).
#[inline]
fn th_input(buf: &mut [u8; RATE], p: &Node, a: &[u8; ADRS_LEN], payload: &[&[u8]]) -> usize {
    buf[..N].copy_from_slice(p);
    buf[N..N + ADRS_LEN].copy_from_slice(a);
    let mut n = N + ADRS_LEN;
    for x in payload {
        buf[n..n + x.len()].copy_from_slice(x);
        n += x.len();
    }
    n
}

/// SHAKE256 state after absorbing a message that fits in one block, padding (`0x1F .. 0x80`)
/// included: ready for the first permutation.
fn shake_block_state(msg: &[u8]) -> [u64; 25] {
    debug_assert!(msg.len() < RATE);
    let mut s = [0u64; 25];
    for (i, &b) in msg.iter().enumerate() {
        s[i / 8] ^= (b as u64) << ((i % 8) * 8);
    }
    s[msg.len() / 8] ^= 0x1fu64 << ((msg.len() % 8) * 8);
    s[(RATE - 1) / 8] ^= 0x80u64 << (((RATE - 1) % 8) * 8);
    s
}

/// The first `out.len()` bytes of the squeeze of a state that already holds the first block.
fn squeeze<P: Permutation>(perm: &mut P, state: &mut [u64; 25], out: &mut [u8]) {
    let mut at = 0;
    loop {
        for i in 0..RATE.min(out.len() - at) {
            out[at + i] = (state[i / 8] >> (8 * (i % 8))) as u8;
        }
        at += RATE;
        if at >= out.len() {
            return;
        }
        perm.permute(state);
    }
}

/// `Th`'s single-block state for `P | ADRS | payload`.
fn th_state(p: &Node, a: &[u8; ADRS_LEN], payload: &[&[u8]]) -> [u64; 25] {
    let mut buf = [0u8; RATE];
    let n = th_input(&mut buf, p, a, payload);
    single_block_state(&buf[..n])
}

/// XOR `bytes` into a sponge state from byte `at`.
fn absorb_bytes(s: &mut [u64; 25], at: usize, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        s[(at + i) / 8] ^= (b as u64) << (((at + i) % 8) * 8);
    }
}

impl<P: Permutation> Ctx<P> {
    pub fn new(perm: P) -> Self {
        Self { perm }
    }

    /// `Th` over many values for several keys at once: `Keccak256(P | ADRS_k | nodes_k)` for each k,
    /// the blocks of all of them permuted together (all the inputs have the same length).
    fn th_long_many(&mut self, p: &Node, adrs: &[[u8; ADRS_LEN]], nodes: &[&[Node]]) -> Vec<Node> {
        let len = N + ADRS_LEN + nodes[0].len() * N;
        let mut msgs: Vec<Vec<u8>> = adrs
            .iter()
            .zip(nodes)
            .map(|(a, ns)| {
                let mut m = Vec::with_capacity(len);
                m.extend_from_slice(p);
                m.extend_from_slice(a);
                for n in ns.iter() {
                    m.extend_from_slice(n);
                }
                m
            })
            .collect();
        let mut st = vec![[0u64; 25]; msgs.len()];
        let mut at = 0;
        // full blocks
        while len - at >= RATE {
            for (s, m) in st.iter_mut().zip(&msgs) {
                absorb_bytes(s, 0, &m[at..at + RATE]);
            }
            self.perm.permute_many(&mut st);
            at += RATE;
        }
        // the last block, padded (0x01 .. 0x80)
        let rest = len - at;
        for (s, m) in st.iter_mut().zip(&msgs) {
            absorb_bytes(s, 0, &m[at..]);
            absorb_bytes(s, rest, &[0x01]);
            s[(RATE - 1) / 8] ^= 0x80u64 << (((RATE - 1) % 8) * 8);
        }
        self.perm.permute_many_lanes(&mut st, 3);
        for m in msgs.iter_mut() {
            m.zeroize();
        }
        st.iter().map(first_n).collect()
    }

    /// One SHAKE256 call per address, `out_len` bytes each, all squeezed together: `P | ADRS_k | S`.
    fn secrets_many(&mut self, p: &Node, s: &[u8; SEED_LEN], adrs: &[[u8; ADRS_LEN]], out_len: usize) -> Vec<Vec<u8>> {
        let mut st: Vec<[u64; 25]> = adrs
            .iter()
            .map(|a| {
                let mut buf = [0u8; N + ADRS_LEN + SEED_LEN];
                buf[..N].copy_from_slice(p);
                buf[N..N + ADRS_LEN].copy_from_slice(a);
                buf[N + ADRS_LEN..].copy_from_slice(s);
                let st = shake_block_state(&buf);
                buf.zeroize();
                st
            })
            .collect();
        let mut out = vec![vec![0u8; out_len]; adrs.len()];
        let mut at = 0;
        loop {
            self.perm.permute_many(&mut st);
            let take = RATE.min(out_len - at);
            for (o, s) in out.iter_mut().zip(&st) {
                for i in 0..take {
                    o[at + i] = (s[i / 8] >> (8 * (i % 8))) as u8;
                }
            }
            at += take;
            if at >= out_len {
                break;
            }
        }
        for s in st.iter_mut() {
            s.zeroize();
        }
        out
    }

    /// Keccak-256 of `data` (any length).
    pub fn keccak(&mut self, data: &[&[u8]]) -> [u8; 32] {
        let mut h = Keccak256::new(&mut self.perm);
        for d in data {
            h.update(d);
        }
        h.finalize()
    }

    /// `Th` for an input that fits one Keccak block (payload up to 95 bytes).
    fn th(&mut self, p: &Node, a: &[u8; ADRS_LEN], payload: &[&[u8]]) -> Node {
        let mut buf = [0u8; RATE];
        let n = th_input(&mut buf, p, a, payload);
        let mut s = single_block_state(&buf[..n]);
        self.perm.permute(&mut s);
        first_n(&s)
    }

    /// `Th` over many values (`T_v`, `T_k`): several blocks.
    fn th_long(&mut self, p: &Node, a: &[u8; ADRS_LEN], nodes: &[Node]) -> Node {
        let mut h = Keccak256::new(&mut self.perm);
        h.update(p);
        h.update(a);
        for n in nodes {
            h.update(n);
        }
        let d = h.finalize();
        let mut o = [0u8; N];
        o.copy_from_slice(&d[..N]);
        o
    }

    /// `count` secrets from one SHAKE256 call over `P | ADRS | S`, `N` bytes each, into `out`.
    fn secrets(&mut self, p: &Node, s: &[u8; SEED_LEN], a: &[u8; ADRS_LEN], out: &mut [u8]) {
        let mut buf = [0u8; N + ADRS_LEN + SEED_LEN];
        buf[..N].copy_from_slice(p);
        buf[N..N + ADRS_LEN].copy_from_slice(a);
        buf[N + ADRS_LEN..].copy_from_slice(s);
        let mut st = shake_block_state(&buf);
        buf.zeroize();
        self.perm.permute(&mut st);
        squeeze(&mut self.perm, &mut st, out);
        st.zeroize();
    }

    // ------------------------------------------------------------ WOTS+C

    /// The chain starts of a key: 36 secrets from one SHAKE256 call.
    fn chain_starts(&mut self, p: &Node, s: &[u8; SEED_LEN], key: Key, out: &mut [Node; V]) {
        let mut raw = [0u8; V * N];
        self.secrets(p, s, &key.adrs(WOTS_PRF, 0, 0), &mut raw);
        for (i, o) in out.iter_mut().enumerate() {
            o.copy_from_slice(&raw[i * N..(i + 1) * N]);
        }
        raw.zeroize();
    }

    /// Walk every chain `i` from position `from[i]` to `to[i]` (in place).
    fn walk(&mut self, p: &Node, key: Key, vals: &mut [Node; V], from: &[u8; V], to: &[u8; V]) {
        self.walk_keys(p, &[key], core::slice::from_mut(vals), from, to);
    }

    /// [`walk`](Self::walk) for several keys at once (the same `from` and `to` for each): every chain of
    /// every key goes to the backend in one batch.
    fn walk_keys(&mut self, p: &Node, keys: &[Key], vals: &mut [[Node; V]], from: &[u8; V], to: &[u8; V]) {
        let mut jobs = Vec::with_capacity(keys.len() * V);
        for (key, kv) in keys.iter().zip(vals.iter()) {
            for i in 0..V {
                if from[i] < to[i] {
                    let mut prefix = [0u8; 40];
                    prefix[..N].copy_from_slice(p);
                    prefix[N..].copy_from_slice(&key.adrs(CHAIN, i as u32, 0));
                    jobs.push(HashChain { prefix, start: from[i] as u32, steps: (to[i] - from[i]) as u32, x: kv[i] });
                }
            }
        }
        self.perm.chains(&mut jobs);
        let mut it = jobs.iter_mut();
        for kv in vals.iter_mut() {
            for i in 0..V {
                if from[i] < to[i] {
                    let j = it.next().unwrap();
                    kv[i] = j.x;
                    j.x.zeroize();
                }
            }
        }
    }

    /// The Merkle leaf of a one-time key: its chain ends, hashed under `WOTS_PK`.
    fn ots_leaf_from_ends(&mut self, p: &Node, key: Key, ends: &[Node; V]) -> Node {
        self.th_long(p, &key.adrs(WOTS_PK, 0, 0), ends)
    }

    /// The Merkle leaves of several one-time keys, built together: their chain starts (one SHAKE256 call
    /// each, squeezed together), all their chains in one batch, their leaf hashes together.
    fn ots_public_leaves(&mut self, p: &Node, s: &[u8; SEED_LEN], keys: &[Key]) -> Vec<Node> {
        let adrs_prf: Vec<[u8; ADRS_LEN]> = keys.iter().map(|k| k.adrs(WOTS_PRF, 0, 0)).collect();
        let mut raw = self.secrets_many(p, s, &adrs_prf, V * N);
        let mut vals = vec![[[0u8; N]; V]; keys.len()];
        for (v, r) in vals.iter_mut().zip(raw.iter_mut()) {
            for (i, o) in v.iter_mut().enumerate() {
                o.copy_from_slice(&r[i * N..(i + 1) * N]);
            }
            r.zeroize();
        }
        self.walk_keys(p, keys, &mut vals, &[0; V], &[(W - 1) as u8; V]);
        let adrs_pk: Vec<[u8; ADRS_LEN]> = keys.iter().map(|k| k.adrs(WOTS_PK, 0, 0)).collect();
        let ends: Vec<&[Node]> = vals.iter().map(|v| &v[..]).collect();
        let leaves = self.th_long_many(p, &adrs_pk, &ends);
        for v in vals.iter_mut() {
            v.zeroize();
        }
        leaves
    }

    /// The digits of a WOTS+C encoding (the top 36 nibbles of the hash), if it is a codeword
    /// (digit sum 340).
    fn codeword(h: &[u8; 32]) -> Option<[u8; V]> {
        let mut x = [0u8; V];
        let mut sum = 0u32;
        for i in 0..V {
            x[i] = if i % 2 == 0 { h[i / 2] >> 4 } else { h[i / 2] & 15 };
            sum += x[i] as u32;
        }
        (sum == TARGET_SUM).then_some(x)
    }

    /// `Keccak256(P | ADRS_enc | M | counter)` as one block state.
    fn enc_state(p: &Node, key: Key, m: &Node, counter: u32) -> [u64; 25] {
        let mut buf = [0u8; RATE];
        let c = counter.to_be_bytes();
        let n = th_input(&mut buf, p, &key.adrs(ENCODING, 0, 0), &[m, &c]);
        single_block_state(&buf[..n])
    }

    fn digest32(state: &[u64; 25]) -> [u8; 32] {
        let mut h = [0u8; 32];
        for (i, b) in h.iter_mut().enumerate() {
            *b = (state[i / 8] >> (8 * (i % 8))) as u8;
        }
        h
    }

    /// The least counter whose encoding of `m` is a codeword (`SEARCH_BATCH` trials per batch, checked in
    /// order, so the first winner is the least).
    fn find_counter(&mut self, p: &Node, key: Key, m: &Node) -> Option<(u32, [u8; V])> {
        let mut c: u64 = 0;
        let mut st = [[0u64; 25]; SEARCH_BATCH as usize];
        while c <= u32::MAX as u64 {
            let n = (SEARCH_BATCH as u64).min(u32::MAX as u64 + 1 - c) as usize;
            for (k, s) in st[..n].iter_mut().enumerate() {
                *s = Self::enc_state(p, key, m, (c + k as u64) as u32);
            }
            self.perm.permute_many_lanes(&mut st[..n], 4);
            for (k, s) in st[..n].iter().enumerate() {
                if let Some(x) = Self::codeword(&Self::digest32(s)) {
                    return Some(((c + k as u64) as u32, x));
                }
            }
            c += n as u64;
            if c.is_multiple_of(1024) && self.perm.cancelled() {
                return None;
            }
        }
        None
    }

    /// WOTS+C signature of `m`: the counter and one chain value per digit.
    fn ots_sign(&mut self, p: &Node, s: &[u8; SEED_LEN], key: Key, m: &Node) -> Option<(u32, [Node; V])> {
        let (counter, x) = self.find_counter(p, key, m)?;
        let mut vals = [[0u8; N]; V];
        self.chain_starts(p, s, key, &mut vals);
        self.walk(p, key, &mut vals, &[0; V], &x);
        Some((counter, vals))
    }

    // ------------------------------------------------------------ trees

    /// All levels of a Merkle tree over `leaves`, with `adrs_of(z, i)` for node `i` at height `z`.
    fn levels(&mut self, leaves: Vec<Node>, adrs_of: impl Fn(u32, u32) -> [u8; ADRS_LEN], p: &Node) -> Vec<Vec<Node>> {
        let mut out = vec![leaves];
        while out.last().unwrap().len() > 1 {
            let z = out.len() as u32; // height of the nodes being made
            let below = out.last().unwrap();
            // every node of a level is independent: one batch per level
            let mut st: Vec<[u64; 25]> = (0..below.len() / 2).map(|j| th_state(p, &adrs_of(z, j as u32), &[&below[2 * j], &below[2 * j + 1]])).collect();
            self.perm.permute_many_lanes(&mut st, 3);
            out.push(st.iter().map(first_n).collect());
        }
        out
    }

    /// Tree `tree` of a lower hypertree layer: all its levels (leaves are one-time keys).
    /// `None` when cancelled (see [`Permutation::cancelled`]).
    fn lower_levels(&mut self, p: &Node, s: &[u8; SEED_LEN], layer: usize, tree: u64) -> Option<Vec<Vec<Node>>> {
        self.hypertree_levels(p, s, layer, tree, 1 << LAYERS[layer])
    }

    /// The levels of the first `leaves` leaves of a hypertree tree.
    fn hypertree_levels(&mut self, p: &Node, s: &[u8; SEED_LEN], layer: usize, tree: u64, leaves: u32) -> Option<Vec<Vec<Node>>> {
        let mut nodes = Vec::with_capacity(leaves as usize);
        let mut e = 0;
        while e < leaves {
            if self.perm.cancelled() {
                return None;
            }
            let keys: Vec<Key> = (e..leaves.min(e + KEY_BATCH as u32)).map(|leaf| Key { layer, tree, leaf }).collect();
            nodes.extend(self.ots_public_leaves(p, s, &keys));
            e += keys.len() as u32;
        }
        Some(self.levels(nodes, |z, j| adrs(layer as u8, tree, TREE, 0, z, j), p))
    }

    /// The root a path leads to from a leaf (`climb`).
    fn climb(&mut self, p: &Node, mut node: Node, mut j: u32, path: &[Node], adrs_of: impl Fn(u32, u32) -> [u8; ADRS_LEN]) -> Node {
        for (lvl, sib) in path.iter().enumerate() {
            let (l, r) = if j.is_multiple_of(2) { (node, *sib) } else { (*sib, node) };
            node = self.th(p, &adrs_of(lvl as u32 + 1, j / 2), &[&l, &r]);
            j /= 2;
        }
        node
    }

    // ------------------------------------------------------------ FORS

    /// Several trees `(c, s)` of the FORS instance at `(tree, leaf)` built together (see [`FORS_GROUP`]): for each,
    /// (root, secret `s`, path to leaf `s`), the root of its 2^10 leaves `TH(P, ADRS, secret_j)`.
    fn fors_group(&mut self, p: &Node, sk: &[u8; SEED_LEN], tree: u64, leaf: u32, cs: &[(u32, u32)]) -> Option<Vec<(Node, Node, [Node; FORS_HEIGHT])>> {
        let count = 1usize << FORS_HEIGHT;
        // the secrets of every tree: one SHAKE256 call each, squeezed together
        let prf: Vec<[u8; ADRS_LEN]> = cs.iter().map(|&(c, _)| adrs(0, tree, FORS_PRF, leaf, 0, c << FORS_HEIGHT)).collect();
        let mut raw = self.secrets_many(p, sk, &prf, count * N);
        let leaf_adrs = |c: u32, j: u32| adrs(0, tree, FORS_TREE, leaf, 0, (c << FORS_HEIGHT) + j);
        // the leaves of every tree, in batches that run across the trees
        let total = cs.len() * count;
        let mut cur: Vec<Vec<Node>> = cs.iter().map(|_| Vec::with_capacity(count)).collect();
        let mut st = vec![[0u64; 25]; LEAF_BATCH];
        for b0 in (0..total).step_by(LEAF_BATCH) {
            if self.perm.cancelled() {
                raw.iter_mut().for_each(|r| r.zeroize());
                st.zeroize();
                return None;
            }
            let n = LEAF_BATCH.min(total - b0);
            for (k, s) in st[..n].iter_mut().enumerate() {
                let (g, j) = ((b0 + k) / count, (b0 + k) % count);
                *s = th_state(p, &leaf_adrs(cs[g].0, j as u32), &[&raw[g][j * N..(j + 1) * N]]);
            }
            self.perm.permute_many_lanes(&mut st[..n], 3);
            for k in 0..n {
                cur[(b0 + k) / count].push(first_n(&st[k]));
            }
        }
        st.zeroize();
        let secrets: Vec<Node> = cs.iter().enumerate().map(|(g, &(_, s))| raw[g][s as usize * N..(s as usize + 1) * N].try_into().unwrap()).collect();
        raw.iter_mut().for_each(|r| r.zeroize());
        drop(raw);
        // level by level, every tree in one batch; a level is dropped once its path node is taken
        let mut paths = vec![[[0u8; N]; FORS_HEIGHT]; cs.len()];
        for z in 0..FORS_HEIGHT {
            for (g, &(_, s)) in cs.iter().enumerate() {
                paths[g][z] = cur[g][((s >> z) ^ 1) as usize];
            }
            let h = z as u32 + 1; // height of the nodes being made
            let half = cur[0].len() / 2;
            // the nodes of every tree, LEAF_BATCH states at a time: one batch for a whole level would be up to
            // 2,048 states (400 KB), more than the device's heap can spare
            let mut next: Vec<Vec<Node>> = cs.iter().map(|_| Vec::with_capacity(half)).collect();
            let total = cs.len() * half;
            let mut st = vec![[0u64; 25]; LEAF_BATCH.min(total)];
            for b0 in (0..total).step_by(LEAF_BATCH) {
                let n = LEAF_BATCH.min(total - b0);
                for (k, s) in st[..n].iter_mut().enumerate() {
                    let (g, j) = ((b0 + k) / half, (b0 + k) % half);
                    let a = adrs(0, tree, FORS_TREE, leaf, h, (cs[g].0 << (FORS_HEIGHT as u32 - h)) + j as u32);
                    *s = th_state(p, &a, &[&cur[g][2 * j], &cur[g][2 * j + 1]]);
                }
                self.perm.permute_many_lanes(&mut st[..n], 3);
                for k in 0..n {
                    next[(b0 + k) / half].push(first_n(&st[k]));
                }
            }
            cur = next;
        }
        Some(cs.iter().enumerate().map(|(g, _)| (cur[g][0], secrets[g], paths[g])).collect())
    }

    // ------------------------------------------------------------ the message digest

    /// `H_msg`: `Keccak256(R | P | root | FRAME | m)` (one block), as the 28-bit hypertree index
    /// and the 16 FORS indices.
    fn digest_state(r: &Node, p: &Node, root: &Node, m: &[u8; MSG_LEN]) -> [u64; 25] {
        let mut buf = [0u8; RATE];
        let mut n = 0;
        for part in [&r[..], &p[..], &root[..], &frame()[..], &m[..]] {
            buf[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        single_block_state(&buf[..n])
    }

    fn h_msg(&mut self, r: &Node, p: &Node, root: &Node, m: &[u8; MSG_LEN]) -> (u32, [u32; FORS_TREES]) {
        let mut s = Self::digest_state(r, p, root, m);
        self.perm.permute(&mut s);
        digest_fields(&Self::digest32(&s))
    }
}

/// The hypertree index (28 bits) and the 16 FORS indices of a digest.
fn digest_fields(d: &[u8; 32]) -> (u32, [u32; FORS_TREES]) {
    let mut indices = [0u32; FORS_TREES];
    for (c, ix) in indices.iter_mut().enumerate() {
        for j in 0..FORS_HEIGHT {
            let bit = FORS_HEIGHT * c + j;
            *ix = 2 * *ix + ((d[bit / 8] >> (7 - bit % 8)) & 1) as u32;
        }
    }
    let t = u32::from_be_bytes([0, d[20], d[21], d[22]]) % (1 << 23);
    (t << 5 | (d[23] as u32 % 32), indices)
}

// ---------------------------------------------------------------- keys

/// A public key: `P | root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// `P`, the public parameter.
    pub seed: Node,
    pub root: Node,
}

impl PublicKey {
    pub fn to_bytes(&self) -> [u8; PK_LEN] {
        let mut b = [0u8; PK_LEN];
        b[..N].copy_from_slice(&self.seed);
        b[N..].copy_from_slice(&self.root);
        b
    }
    /// `P` as a contract word: the value in the high 18 bytes, the low 14 zero.
    pub fn seed_word(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[..N].copy_from_slice(&self.seed);
        w
    }
    /// `root` as a contract word.
    pub fn root_word(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[..N].copy_from_slice(&self.root);
        w
    }
    /// From the two contract words (`None` unless both low parts are zero).
    pub fn from_words(seed: &[u8; 32], root: &[u8; 32]) -> Option<Self> {
        (seed[N..].iter().chain(&root[N..]).all(|&b| b == 0))
            .then(|| PublicKey { seed: seed[..N].try_into().unwrap(), root: root[..N].try_into().unwrap() })
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == PK_LEN).then(|| PublicKey { seed: b[..N].try_into().unwrap(), root: b[N..].try_into().unwrap() })
    }
}

/// The key expansion: `P` (18 bytes) and `SK.prf` (32 bytes) from `SK.seed`, one SHAKE256 call
/// with the profile's `b` in the input, so every profile has its own key.
fn expand<P: Permutation>(ctx: &mut Ctx<P>, s: &[u8; SEED_LEN]) -> (Node, [u8; 32]) {
    let mut buf = [0u8; TAG.len() + 6 + 1 + ADRS_LEN + SEED_LEN];
    buf[..TAG.len()].copy_from_slice(TAG);
    buf[TAG.len() + 6] = PRUNE as u8;
    buf[TAG.len() + 7..TAG.len() + 7 + ADRS_LEN].copy_from_slice(&adrs(0, 0, KEYS, 0, 0, 0));
    buf[TAG.len() + 7 + ADRS_LEN..].copy_from_slice(s);
    let mut st = shake_block_state(&buf);
    buf.zeroize();
    ctx.perm.permute(&mut st);
    let mut o = [0u8; N + 32];
    squeeze(&mut ctx.perm, &mut st, &mut o);
    st.zeroize();
    let (p, prf) = (o[..N].try_into().unwrap(), o[N..].try_into().unwrap());
    o.zeroize();
    (p, prf)
}

/// `P` of the key made from `sk_seed`: one permutation, no tree. With a stored `root` it gives
/// the public key back without a key generation.
pub fn pk_seed<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> Node {
    expand(ctx, sk_seed).0
}

/// A secret key with its top tree built: signs with ~1/2 of the work of the plain definition.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    sk_seed: [u8; SEED_LEN],
    sk_prf: [u8; 32],
    #[zeroize(skip)]
    pk: PublicKey,
    /// Every level of the kept part of the top tree, leaves first (public values).
    #[zeroize(skip)]
    kept: Vec<Vec<Node>>,
    /// The surrogates above it (public values: they go in every signature).
    #[zeroize(skip)]
    surrogates: Vec<Node>,
}

impl SigningKey {
    /// Key generation from the 32-byte `SK.seed`: builds the kept top tree (~565k permutations).
    pub fn new<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> Self {
        Self::try_new(ctx, sk_seed).expect("key generation cancelled")
    }

    /// [`new`](Self::new), or `None` if the backend cancels the work midway.
    pub fn try_new<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> Option<Self> {
        let (p, sk_prf) = expand(ctx, sk_seed);
        let kept = ctx.hypertree_levels(&p, sk_seed, 2, 0, 1 << PRUNE)?;
        // surrogates: 18 - b secrets from one SHAKE256 call
        let mut raw = [0u8; (LAYERS[2] - PRUNE) * N];
        ctx.secrets(&p, sk_seed, &adrs(2, 0, SURROGATE, 0, 0, 0), &mut raw);
        let surrogates: Vec<Node> = raw.chunks(N).map(|c| c.try_into().unwrap()).collect();
        let mut root = kept[PRUNE][0];
        for (j, sur) in surrogates.iter().enumerate() {
            root = ctx.th(&p, &adrs(2, 0, TREE, 0, (PRUNE + j + 1) as u32, 0), &[&root, sur]);
        }
        Some(SigningKey { sk_seed: *sk_seed, sk_prf, pk: PublicKey { seed: p, root }, kept, surrogates })
    }

    pub fn public_key(&self) -> PublicKey {
        self.pk
    }

    /// Sign a 36-byte message (deterministic). `None` only if a search runs out of attempts
    /// (probability far below 2^-100).
    pub fn sign<P: Permutation>(&self, ctx: &mut Ctx<P>, msg: &[u8; MSG_LEN]) -> Option<Box<[u8; SIG_LEN]>> {
        let mut sig = Box::new([0u8; SIG_LEN]);
        self.sign_into(ctx, msg, &mut sig).then_some(sig)
    }

    /// The first randomizer from `R0` on whose hypertree index lands in the kept leaves, two
    /// trials per pass.
    fn randomizer<P: Permutation>(&self, ctx: &mut Ctx<P>, m: &[u8; MSG_LEN]) -> Option<(Node, u32, [u32; FORS_TREES])> {
        let (p, root) = (self.pk.seed, self.pk.root);
        let o = ctx.keccak(&[&self.sk_prf, &p, &frame(), m]);
        let mut r: Node = o[..N].try_into().unwrap();
        let bump = |r: &mut Node| {
            for b in r.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        };
        let kept = |d: &[u8; 32]| -> Option<(u32, [u32; FORS_TREES])> {
            let (index, indices) = digest_fields(d);
            (position(index, 2).1 < (1 << PRUNE)).then_some((index, indices))
        };
        const B: usize = SEARCH_BATCH as usize;
        let mut st = [[0u64; 25]; B];
        let mut rs = [[0u8; N]; B];
        for pass in 0..(1u32 << 31) / SEARCH_BATCH {
            for k in 0..B {
                rs[k] = r;
                st[k] = Ctx::<P>::digest_state(&r, &p, &root, m);
                bump(&mut r);
            }
            ctx.perm.permute_many_lanes(&mut st, 4);
            for k in 0..B {
                if let Some((index, indices)) = kept(&Ctx::<P>::digest32(&st[k])) {
                    return Some((rs[k], index, indices));
                }
            }
            if pass % 128 == 127 && ctx.perm.cancelled() {
                return None;
            }
        }
        None
    }

    /// [`sign`](Self::sign) into a caller buffer; `false` (buffer zeroed) when a search fails
    /// or the backend cancels the work.
    pub fn sign_into<P: Permutation>(&self, ctx: &mut Ctx<P>, m: &[u8; MSG_LEN], sig: &mut [u8; SIG_LEN]) -> bool {
        let ok = self.sign_inner(ctx, m, sig).is_some();
        if !ok {
            sig.fill(0);
        }
        ok
    }

    fn sign_inner<P: Permutation>(&self, ctx: &mut Ctx<P>, m: &[u8; MSG_LEN], sig: &mut [u8; SIG_LEN]) -> Option<()> {
        let (p, sk) = (self.pk.seed, &self.sk_seed);
        let (r, index, indices) = self.randomizer(ctx, m)?;
        sig[..N].copy_from_slice(&r);
        // FORS: one opening per tree
        let (tree, leaf) = position(index, 0);
        let mut roots = [[0u8; N]; FORS_TREES];
        let mut off = N;
        for c0 in (0..FORS_TREES).step_by(FORS_GROUP) {
            let cs: Vec<(u32, u32)> = (c0..(c0 + FORS_GROUP).min(FORS_TREES)).map(|c| (c as u32, indices[c])).collect();
            for (k, (rt, secret, path)) in ctx.fors_group(&p, sk, tree, leaf, &cs)?.into_iter().enumerate() {
                roots[c0 + k] = rt;
                sig[off..off + N].copy_from_slice(&secret);
                for (z, x) in path.iter().enumerate() {
                    sig[off + N + z * N..off + 2 * N + z * N].copy_from_slice(x);
                }
                off += (FORS_HEIGHT + 1) * N;
            }
        }
        let mut msg_l = ctx.th_long(&p, &adrs(0, tree, FORS_ROOTS, leaf, 0, 0), &roots);
        // the layers, bottom up: each key signs what the layer below gives
        for layer in 0..3 {
            let key = Key::at(index, layer);
            let (counter, chain) = ctx.ots_sign(&p, sk, key, &msg_l)?;
            sig[off..off + 4].copy_from_slice(&counter.to_be_bytes());
            off += 4;
            for c in chain.iter() {
                sig[off..off + N].copy_from_slice(c);
                off += N;
            }
            let (path, root): (Vec<Node>, Node) = if layer == 2 {
                let mut path: Vec<Node> = (0..PRUNE).map(|z| self.kept[z][((key.leaf >> z) ^ 1) as usize]).collect();
                path.extend_from_slice(&self.surrogates);
                (path, self.pk.root)
            } else {
                let lv = ctx.lower_levels(&p, sk, layer, key.tree)?;
                ((0..LAYERS[layer]).map(|z| lv[z][((key.leaf >> z) ^ 1) as usize]).collect(), lv[LAYERS[layer]][0])
            };
            for x in &path {
                sig[off..off + N].copy_from_slice(x);
                off += N;
            }
            msg_l = root;
        }
        debug_assert_eq!(off, SIG_LEN);
        Some(())
    }
}

/// Key generation as the specification exports it: the public key of `SK.seed`.
pub fn key_gen<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> PublicKey {
    SigningKey::new(ctx, sk_seed).public_key()
}

// ---------------------------------------------------------------- verification

/// `Ver(PK, M, sigma)`: a constant 829 permutations for a well-formed signature.
pub fn verify<P: Permutation>(ctx: &mut Ctx<P>, pk: &PublicKey, msg: &[u8; MSG_LEN], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let p = pk.seed;
    let node = |o: usize| -> Node { sig[o..o + N].try_into().unwrap() };
    let r = node(0);
    let (index, indices) = ctx.h_msg(&r, &p, &pk.root, msg);
    let (tree, leaf) = position(index, 0);
    let mut roots = [[0u8; N]; FORS_TREES];
    let mut off = N;
    for (c, root) in roots.iter_mut().enumerate() {
        let s = indices[c];
        let base = (c as u32) << FORS_HEIGHT;
        let lf = ctx.th(&p, &adrs(0, tree, FORS_TREE, leaf, 0, base + s), &[&node(off)]);
        let path: Vec<Node> = (0..FORS_HEIGHT).map(|z| node(off + N + z * N)).collect();
        *root = ctx.climb(&p, lf, s, &path, |z, j| adrs(0, tree, FORS_TREE, leaf, z, ((c as u32) << (FORS_HEIGHT as u32 - z)) + j));
        off += (FORS_HEIGHT + 1) * N;
    }
    let mut msg_l = ctx.th_long(&p, &adrs(0, tree, FORS_ROOTS, leaf, 0, 0), &roots);
    for (layer, &height) in LAYERS.iter().enumerate() {
        let key = Key::at(index, layer);
        let counter = u32::from_be_bytes(sig[off..off + 4].try_into().unwrap());
        off += 4;
        let mut st = Ctx::<P>::enc_state(&p, key, &msg_l, counter);
        ctx.perm.permute(&mut st);
        let Some(x) = Ctx::<P>::codeword(&Ctx::<P>::digest32(&st)) else { return false };
        let mut vals = [[0u8; N]; V];
        for (i, v) in vals.iter_mut().enumerate() {
            *v = node(off + i * N);
        }
        off += V * N;
        ctx.walk(&p, key, &mut vals, &x, &[(W - 1) as u8; V]);
        let lf = ctx.ots_leaf_from_ends(&p, key, &vals);
        let path: Vec<Node> = (0..height).map(|z| node(off + z * N)).collect();
        off += height * N;
        let t = key.tree;
        msg_l = ctx.climb(&p, lf, key.leaf, &path, |z, j| adrs(layer as u8, t, TREE, 0, z, j));
    }
    msg_l == pk.root
}
