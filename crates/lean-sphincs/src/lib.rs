//! # quazar-lean-sphincs
//!
//! leanSPHINCS: SLH-DSA (FIPS 205) on Keccak-256 truncated to 16 bytes, with WOTS+C one-time
//! signatures and a three-layer hypertree of heights 8, 8 and 10, for up to `2^30` signatures
//! per key. A public key is 32 bytes, a signature 7,740 bytes, and verification a constant 515
//! Keccak-f[1600] permutations.
//!
//! This follows the specification of ethereum/EthLib (`EthLib/Cryptography/Sphincs/`, commit
//! b35d9e0) call for call, and is checked against its test vectors, which include the known
//! answer of an independent implementation (`tests/vectors.rs`).
//!
//! Every hash goes through a [`Permutation`], so the Baochip's combohash engine, its BIO core,
//! or the engine and the CPU in parallel ([`Permutation::permute2`], used for independent
//! single-block hashes) can do the work.
//!
//! The top tree (1,024 one-time keys, ~271k permutations) depends only on the key, so
//! [`SigningKey`] builds it once and keeps all its levels (32 KiB); each signature then builds
//! the FORS instance and the two lower trees the digest picks.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
pub use quazar_c12::{Permutation, SoftKeccak};
use quazar_c12::hash::{single_block_state, Keccak256, RATE};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------- parameters

/// `n`: bytes of a hash value, `PK.seed` and a Merkle node.
pub const N: usize = 16;
/// The message: a 32-byte hash.
pub const MSG_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
pub const PK_LEN: usize = 2 * N;
/// `v`: chains of a WOTS+C key.
pub const V: usize = 64;
/// Positions of a chain, `2^w` with `w = 2`.
pub const CHAIN_LEN: usize = 4;
/// `T`: the digit sum of a codeword.
pub const TARGET_SUM: u32 = 128;
pub const TOP_HEIGHT: usize = 10;
pub const LOWER_HEIGHT: usize = 8;
/// `k` FORS trees of height `a`.
pub const FORS_TREES: usize = 24;
pub const FORS_HEIGHT: usize = 10;
/// The signatures one key may make.
pub const SIGNATURE_LIMIT: u32 = 1 << 30;
/// A signature: `R | FORS (24 x 176) | bottom (1156) | middle (1156) | top (1188)`.
pub const SIG_LEN: usize = N + FORS_TREES * (N + FORS_HEIGHT * N) + 2 * layer_sig_len(LOWER_HEIGHT) + layer_sig_len(TOP_HEIGHT);
/// Keccak-f[1600] permutations of one verification.
pub const VERIFY_PERMUTATIONS: u32 = 515;
/// keccak256 calls of one verification (the on-chain verifier's `KECCAK256` count).
pub const VERIFY_HASHES: u32 = 491;
/// Permutations of a key generation: the top tree (1,024 one-time keys) and the key expansion.
pub const KEYGEN_PERMUTATIONS: u32 = 271_361;

const SEED_TAG: &[u8; 11] = b"leanSPHINCS";

const fn layer_sig_len(h: usize) -> usize {
    4 + V * N + h * N
}

const _: () = assert!(SIG_LEN == 7740);

pub type Node = [u8; N];

// ---------------------------------------------------------------- addresses

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;
const WOTS_ENC: u32 = 7;

/// `[ layer: 4 | tree: 12 | type: 4 | key pair: 4 | word 2: 4 | word 3: 4 ]`, big-endian.
fn adrs(layer: u32, tree: u64, ty: u32, kp: u32, w2: u32, w3: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&ty.to_be_bytes());
    a[20..24].copy_from_slice(&kp.to_be_bytes());
    a[24..28].copy_from_slice(&w2.to_be_bytes());
    a[28..32].copy_from_slice(&w3.to_be_bytes());
    a
}

/// A layer of the hypertree, from the bottom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Bottom = 0,
    Middle = 1,
    Top = 2,
}

impl Layer {
    pub const fn height(self) -> usize {
        match self {
            Layer::Top => TOP_HEIGHT,
            _ => LOWER_HEIGHT,
        }
    }
    const fn below(self) -> u32 {
        match self {
            Layer::Bottom => 0,
            Layer::Middle => LOWER_HEIGHT as u32,
            Layer::Top => 2 * LOWER_HEIGHT as u32,
        }
    }
}

/// A one-time key `(layer, tree, leaf)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    layer: Layer,
    tree: u64,
    leaf: u32,
}

impl Key {
    /// `K_l(idx)`: the key of a layer on the way from bottom leaf `idx` up.
    fn of_index(layer: Layer, idx: u32) -> Self {
        let b = layer.below();
        Key { layer, tree: (idx >> (b + layer.height() as u32)) as u64, leaf: (idx >> b) % (1 << layer.height()) }
    }
    fn adrs(&self, ty: u32, w2: u32, w3: u32) -> [u8; 32] {
        adrs(self.layer as u32, self.tree, ty, self.leaf, w2, w3)
    }
}

// ---------------------------------------------------------------- the tweakable hash

/// Hashing over a Keccak-f[1600] backend: `Th(PK.seed, ADRS, M) = Keccak256(PK.seed | ADRS | M)[..16]`.
pub struct Ctx<P: Permutation> {
    pub perm: P,
}

#[inline]
fn first16(state: &[u64; 25]) -> Node {
    let mut o = [0u8; N];
    o[..8].copy_from_slice(&state[0].to_le_bytes());
    o[8..].copy_from_slice(&state[1].to_le_bytes());
    o
}

/// `PK.seed | ADRS | payload` in a stack buffer (single-block inputs only).
#[inline]
fn th_input(buf: &mut [u8; RATE], seed: &Node, a: &[u8; 32], payload: &[&[u8]]) -> usize {
    buf[..N].copy_from_slice(seed);
    buf[N..N + 32].copy_from_slice(a);
    let mut n = N + 32;
    for p in payload {
        buf[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    n
}

impl<P: Permutation> Ctx<P> {
    pub fn new(perm: P) -> Self {
        Self { perm }
    }

    /// Keccak-256 of `data` (any length).
    pub fn keccak(&mut self, data: &[&[u8]]) -> [u8; 32] {
        let mut h = Keccak256::new(&mut self.perm);
        for d in data {
            h.update(d);
        }
        h.finalize()
    }

    /// `Th` for an input that fits one Keccak block (payload up to 87 bytes).
    pub fn th(&mut self, seed: &Node, a: &[u8; 32], payload: &[&[u8]]) -> Node {
        let mut buf = [0u8; RATE];
        let n = th_input(&mut buf, seed, a, payload);
        let mut s = single_block_state(&buf[..n]);
        self.perm.permute(&mut s);
        first16(&s)
    }

    /// Two independent single-block `Th` calls (the backend may run them in parallel).
    pub fn th2(&mut self, seed: &Node, a1: &[u8; 32], p1: &[&[u8]], a2: &[u8; 32], p2: &[&[u8]]) -> (Node, Node) {
        let (mut b1, mut b2) = ([0u8; RATE], [0u8; RATE]);
        let n1 = th_input(&mut b1, seed, a1, p1);
        let n2 = th_input(&mut b2, seed, a2, p2);
        let (mut s1, mut s2) = (single_block_state(&b1[..n1]), single_block_state(&b2[..n2]));
        self.perm.permute2(&mut s1, &mut s2);
        (first16(&s1), first16(&s2))
    }

    /// `Th` over many digests (`T_v`, `T_k`): several blocks.
    fn th_long(&mut self, seed: &Node, a: &[u8; 32], nodes: &[Node]) -> Node {
        let mut h = Keccak256::new(&mut self.perm);
        h.update(seed);
        h.update(a);
        for n in nodes {
            h.update(n);
        }
        let d = h.finalize();
        let mut o = [0u8; N];
        o.copy_from_slice(&d[..N]);
        o
    }

    // ------------------------------------------------------------ WOTS+C

    /// The chain starts of a key: `PRF(PK.seed, SK.seed, ADRS_prf(K, i))`.
    fn chain_starts(&mut self, seed: &Node, sk: &[u8; 32], key: Key, out: &mut [Node; V]) {
        for i in (0..V).step_by(2) {
            let (a, b) = self.th2(seed, &key.adrs(WOTS_PRF, i as u32, 0), &[sk], &key.adrs(WOTS_PRF, i as u32 + 1, 0), &[sk]);
            out[i] = a;
            out[i + 1] = b;
        }
    }

    /// Walk every chain `i` from position `from[i]` to `to[i]` (in place), steps paired across chains.
    fn walk(&mut self, seed: &Node, key: Key, vals: &mut [Node; V], from: &[u8; V], to: &[u8; V]) {
        // one step per chain per round, so every pair is two independent hashes
        let mut pos = *from;
        loop {
            let mut pending: [usize; V] = [0; V];
            let mut n = 0;
            for i in 0..V {
                if pos[i] < to[i] {
                    pending[n] = i;
                    n += 1;
                }
            }
            if n == 0 {
                return;
            }
            let mut k = 0;
            while k + 1 < n {
                let (i, j) = (pending[k], pending[k + 1]);
                let (vi, vj) = (vals[i], vals[j]);
                let (a, b) = self.th2(
                    seed,
                    &key.adrs(WOTS_HASH, i as u32, pos[i] as u32),
                    &[&vi],
                    &key.adrs(WOTS_HASH, j as u32, pos[j] as u32),
                    &[&vj],
                );
                vals[i] = a;
                vals[j] = b;
                k += 2;
            }
            if k < n {
                let i = pending[k];
                let vi = vals[i];
                vals[i] = self.th(seed, &key.adrs(WOTS_HASH, i as u32, pos[i] as u32), &[&vi]);
            }
            for &i in &pending[..n] {
                pos[i] += 1;
            }
        }
    }

    /// The Merkle leaf of a one-time key: its chain ends, hashed under `ADRS_pk`.
    fn ots_leaf_from_ends(&mut self, seed: &Node, key: Key, ends: &[Node; V]) -> Node {
        self.th_long(seed, &key.adrs(WOTS_PK, 0, 0), ends)
    }

    fn ots_public_leaf(&mut self, seed: &Node, sk: &[u8; 32], key: Key) -> Node {
        let mut vals = [[0u8; N]; V];
        self.chain_starts(seed, sk, key, &mut vals);
        self.walk(seed, key, &mut vals, &[0; V], &[(CHAIN_LEN - 1) as u8; V]);
        self.ots_leaf_from_ends(seed, key, &vals)
    }

    /// The digits of a WOTS+C encoding, if it is a codeword (digit sum 128).
    fn codeword(d: &Node) -> Option<[u8; V]> {
        let mut x = [0u8; V];
        let mut sum = 0u32;
        for i in 0..V {
            x[i] = (d[i / 4] >> (6 - 2 * (i % 4))) & 3;
            sum += x[i] as u32;
        }
        (sum == TARGET_SUM).then_some(x)
    }

    /// The least counter whose encoding of `msg` is a codeword (two trials per pass).
    fn find_counter(&mut self, seed: &Node, key: Key, msg: &Node) -> Option<(u32, [u8; V])> {
        let a = key.adrs(WOTS_ENC, 0, 0);
        let mut c: u32 = 0;
        loop {
            let (c1, c2) = (c.to_be_bytes(), c.wrapping_add(1).to_be_bytes());
            let (d1, d2) = self.th2(seed, &a, &[msg, &c1], &a, &[msg, &c2]);
            if let Some(x) = Self::codeword(&d1) {
                return Some((c, x));
            }
            if c == u32::MAX {
                return None;
            }
            if let Some(x) = Self::codeword(&d2) {
                return Some((c + 1, x));
            }
            c = c.checked_add(2)?;
            if c.is_multiple_of(1024) && self.perm.cancelled() {
                return None;
            }
        }
    }

    /// WOTS+C signature of `msg`: the counter and one chain value per digit.
    fn ots_sign(&mut self, seed: &Node, sk: &[u8; 32], key: Key, msg: &Node) -> Option<(u32, [Node; V])> {
        let (counter, x) = self.find_counter(seed, key, msg)?;
        let mut vals = [[0u8; N]; V];
        self.chain_starts(seed, sk, key, &mut vals);
        self.walk(seed, key, &mut vals, &[0; V], &x);
        Some((counter, vals))
    }

    // ------------------------------------------------------------ trees

    /// All levels of a Merkle tree over `leaves`, with `hash(z, j, l, r)` at height `z`.
    fn levels(&mut self, leaves: Vec<Node>, adrs_of: impl Fn(u32, u32) -> [u8; 32], seed: &Node) -> Vec<Vec<Node>> {
        let mut out = vec![leaves];
        while out.last().unwrap().len() > 1 {
            let z = out.len() as u32; // height of the nodes being made
            let below = out.last().unwrap();
            let mut next = vec![[0u8; N]; below.len() / 2];
            let mut j = 0;
            while j < next.len() {
                if j + 1 < next.len() {
                    let (a, b) = self.th2(
                        seed,
                        &adrs_of(z, j as u32),
                        &[&below[2 * j], &below[2 * j + 1]],
                        &adrs_of(z, j as u32 + 1),
                        &[&below[2 * j + 2], &below[2 * j + 3]],
                    );
                    next[j] = a;
                    next[j + 1] = b;
                    j += 2;
                } else {
                    next[j] = self.th(seed, &adrs_of(z, j as u32), &[&below[2 * j], &below[2 * j + 1]]);
                    j += 1;
                }
            }
            out.push(next);
        }
        out
    }

    /// Tree `tree` of a hypertree layer: all its levels (leaves are one-time keys).
    /// `None` when cancelled (see [`Permutation::cancelled`]).
    fn hypertree_levels(&mut self, seed: &Node, sk: &[u8; 32], layer: Layer, tree: u64) -> Option<Vec<Vec<Node>>> {
        let mut leaves = Vec::with_capacity(1 << layer.height());
        for e in 0..1u32 << layer.height() {
            if self.perm.cancelled() {
                return None;
            }
            leaves.push(self.ots_public_leaf(seed, sk, Key { layer, tree, leaf: e }));
        }
        Some(self.levels(leaves, |z, j| adrs(layer as u32, tree, TREE, 0, z, j), seed))
    }

    /// The root a path leads to from a leaf (`Merkle.climb`).
    fn climb(&mut self, seed: &Node, mut node: Node, mut j: u32, path: &[Node], adrs_of: impl Fn(u32, u32) -> [u8; 32]) -> Node {
        for (lvl, sib) in path.iter().enumerate() {
            let (l, r) = if j.is_multiple_of(2) { (node, *sib) } else { (*sib, node) };
            node = self.th(seed, &adrs_of(lvl as u32 + 1, j / 2), &[&l, &r]);
            j /= 2;
        }
        node
    }

    // ------------------------------------------------------------ FORS

    /// Tree `kappa` of FORS instance `idx`: (root, opening at leaf `s` = secret + path).
    fn fors_tree(&mut self, seed: &Node, sk: &[u8; 32], idx: u32, kappa: u32, s: u32) -> (Node, Node, [Node; FORS_HEIGHT]) {
        let k0 = Key::of_index(Layer::Bottom, idx);
        let base = kappa << FORS_HEIGHT;
        let mut secrets = vec![[0u8; N]; 1 << FORS_HEIGHT];
        for l in (0..1u32 << FORS_HEIGHT).step_by(2) {
            let (a, b) = self.th2(seed, &k0.adrs(FORS_PRF, 0, base + l), &[sk], &k0.adrs(FORS_PRF, 0, base + l + 1), &[sk]);
            secrets[l as usize] = a;
            secrets[l as usize + 1] = b;
        }
        let mut leaves = vec![[0u8; N]; 1 << FORS_HEIGHT];
        for l in (0..1u32 << FORS_HEIGHT).step_by(2) {
            let (a, b) = self.th2(
                seed,
                &k0.adrs(FORS_TREE, 0, base + l),
                &[&secrets[l as usize]],
                &k0.adrs(FORS_TREE, 0, base + l + 1),
                &[&secrets[l as usize + 1]],
            );
            leaves[l as usize] = a;
            leaves[l as usize + 1] = b;
        }
        let secret = secrets[s as usize];
        secrets.zeroize();
        let lv = self.levels(leaves, |z, j| k0.adrs(FORS_TREE, z, (kappa << (FORS_HEIGHT as u32 - z)) + j), seed);
        let mut path = [[0u8; N]; FORS_HEIGHT];
        for (z, p) in path.iter_mut().enumerate() {
            *p = lv[z][((s >> z) ^ 1) as usize];
        }
        (lv[FORS_HEIGHT][0], secret, path)
    }

    fn fors_pk(&mut self, seed: &Node, idx: u32, roots: &[Node; FORS_TREES]) -> Node {
        let k0 = Key::of_index(Layer::Bottom, idx);
        self.th_long(seed, &k0.adrs(FORS_ROOTS, 0, 0), roots)
    }

    // ------------------------------------------------------------ the message digest

    /// `H_msg`: 34 bytes from two Keccak-256 calls (MGF1).
    fn h_msg(&mut self, r: &Node, seed: &Node, root: &Node, msg: &[u8; MSG_LEN]) -> [u8; 34] {
        let mut d = [0u8; 64];
        for i in 0..2u32 {
            let h = self.keccak(&[r, seed, root, msg, &i.to_be_bytes()]);
            d[32 * i as usize..32 * i as usize + 32].copy_from_slice(&h);
        }
        let mut o = [0u8; 34];
        o.copy_from_slice(&d[..34]);
        o
    }
}

/// The 24 FORS leaves and the bottom index of a digest.
fn digest_fields(d: &[u8; 34]) -> ([u32; FORS_TREES], u32) {
    let bit = |p: usize| ((d[p / 8] >> (7 - p % 8)) & 1) as u32;
    let mut leaves = [0u32; FORS_TREES];
    for (k, leaf) in leaves.iter_mut().enumerate() {
        for j in 0..FORS_HEIGHT {
            *leaf = 2 * *leaf + bit(FORS_HEIGHT * k + j);
        }
    }
    let tree = (u32::from_be_bytes([0, d[30], d[31], d[32]])) % (1 << (TOP_HEIGHT + LOWER_HEIGHT));
    let leaf = d[33] as u32 % (1 << LOWER_HEIGHT);
    (leaves, tree * (1 << LOWER_HEIGHT) + leaf)
}

// ---------------------------------------------------------------- keys

/// A public key: `PK.seed | PK.root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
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
    /// `PK.seed` as a contract word: the value in the high 16 bytes, the low 16 zero.
    pub fn seed_word(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[..N].copy_from_slice(&self.seed);
        w
    }
    /// `PK.root` as a contract word.
    pub fn root_word(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[..N].copy_from_slice(&self.root);
        w
    }
    /// From the two contract words (`None` unless both low halves are zero).
    pub fn from_words(seed: &[u8; 32], root: &[u8; 32]) -> Option<Self> {
        (seed[N..].iter().chain(&root[N..]).all(|&b| b == 0))
            .then(|| PublicKey { seed: seed[..N].try_into().unwrap(), root: root[..N].try_into().unwrap() })
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == PK_LEN).then(|| PublicKey { seed: b[..N].try_into().unwrap(), root: b[N..].try_into().unwrap() })
    }
}

/// The key expansion: `PK.seed` (16 bytes) and `SK.prf` (32 bytes) from `SK.seed`.
fn expand<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> (Node, [u8; 32]) {
    let d0 = ctx.keccak(&[SEED_TAG, sk_seed, &[0]]);
    let sk_prf = ctx.keccak(&[SEED_TAG, sk_seed, &[1]]);
    (d0[..N].try_into().unwrap(), sk_prf)
}

/// `PK.seed` of the key made from `sk_seed`: two hashes, no tree. With a stored `PK.root` it
/// gives the public key back without a key generation.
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
    /// Every level of the top tree, leaves first (public values).
    #[zeroize(skip)]
    top: Vec<Vec<Node>>,
}

impl SigningKey {
    /// Key generation from the 32-byte `SK.seed`: builds the top tree (~271k permutations).
    pub fn new<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> Self {
        Self::try_new(ctx, sk_seed).expect("key generation cancelled")
    }

    /// [`new`](Self::new), or `None` if the backend cancels the work midway.
    pub fn try_new<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> Option<Self> {
        let (seed, sk_prf) = expand(ctx, sk_seed);
        let top = ctx.hypertree_levels(&seed, sk_seed, Layer::Top, 0)?;
        let root = top[TOP_HEIGHT][0];
        Some(SigningKey { sk_seed: *sk_seed, sk_prf, pk: PublicKey { seed, root }, top })
    }

    pub fn public_key(&self) -> PublicKey {
        self.pk
    }

    /// Sign a 32-byte message (deterministic). `None` only if a one-time key finds no codeword
    /// in `2^32` counters (probability below `3 exp(-2^18)`).
    pub fn sign<P: Permutation>(&self, ctx: &mut Ctx<P>, msg: &[u8; MSG_LEN]) -> Option<Box<[u8; SIG_LEN]>> {
        let mut sig = Box::new([0u8; SIG_LEN]);
        self.sign_into(ctx, msg, &mut sig).then_some(sig)
    }

    /// [`sign`](Self::sign) into a caller buffer; `false` (buffer zeroed) when no codeword is
    /// found or the backend cancels the work.
    pub fn sign_into<P: Permutation>(&self, ctx: &mut Ctx<P>, msg: &[u8; MSG_LEN], sig: &mut [u8; SIG_LEN]) -> bool {
        let seed = self.pk.seed;
        let sk = &self.sk_seed;
        // the randomizer: PRF_msg(SK.prf, opt_rand = PK.seed, 0x00 | 11 | "leanSPHINCS" | M)
        let r: Node = ctx.keccak(&[&self.sk_prf, &seed, &[0, SEED_TAG.len() as u8], SEED_TAG, msg])[..N].try_into().unwrap();
        let d = ctx.h_msg(&r, &seed, &self.pk.root, msg);
        let (leaves, idx) = digest_fields(&d);
        sig[..N].copy_from_slice(&r);
        // FORS: one opening per tree
        let mut roots = [[0u8; N]; FORS_TREES];
        let mut off = N;
        for k in 0..FORS_TREES {
            if ctx.perm.cancelled() {
                sig.fill(0);
                return false;
            }
            let (root, secret, path) = ctx.fors_tree(&seed, sk, idx, k as u32, leaves[k]);
            roots[k] = root;
            sig[off..off + N].copy_from_slice(&secret);
            for (z, p) in path.iter().enumerate() {
                sig[off + N + z * N..off + 2 * N + z * N].copy_from_slice(p);
            }
            off += N + FORS_HEIGHT * N;
        }
        let mut msg_l = ctx.fors_pk(&seed, idx, &roots);
        // the layers, bottom up: each key signs what the layer below gives
        for layer in [Layer::Bottom, Layer::Middle, Layer::Top] {
            let key = Key::of_index(layer, idx);
            let Some((counter, chain)) = ctx.ots_sign(&seed, sk, key, &msg_l) else {
                sig.fill(0);
                return false;
            };
            sig[off..off + 4].copy_from_slice(&counter.to_be_bytes());
            off += 4;
            for c in chain.iter() {
                sig[off..off + N].copy_from_slice(c);
                off += N;
            }
            let (path, root): (Vec<Node>, Node) = if layer == Layer::Top {
                ((0..TOP_HEIGHT).map(|z| self.top[z][((key.leaf >> z) ^ 1) as usize]).collect(), self.pk.root)
            } else {
                let Some(lv) = ctx.hypertree_levels(&seed, sk, layer, key.tree) else {
                    sig.fill(0);
                    return false;
                };
                ((0..layer.height()).map(|z| lv[z][((key.leaf >> z) ^ 1) as usize]).collect(), lv[layer.height()][0])
            };
            for p in &path {
                sig[off..off + N].copy_from_slice(p);
                off += N;
            }
            msg_l = root;
        }
        debug_assert_eq!(off, SIG_LEN);
        true
    }
}

/// Key generation as the specification exports it: the public key of `SK.seed`.
pub fn key_gen<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &[u8; SEED_LEN]) -> PublicKey {
    SigningKey::new(ctx, sk_seed).public_key()
}

// ---------------------------------------------------------------- verification

/// `Ver(PK, M, sigma)`: a constant 515 permutations for a well-formed signature.
pub fn verify<P: Permutation>(ctx: &mut Ctx<P>, pk: &PublicKey, msg: &[u8; MSG_LEN], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let seed = pk.seed;
    let node = |o: usize| -> Node { sig[o..o + N].try_into().unwrap() };
    let r = node(0);
    let d = ctx.h_msg(&r, &seed, &pk.root, msg);
    let (leaves, idx) = digest_fields(&d);
    let k0 = Key::of_index(Layer::Bottom, idx);
    let mut roots = [[0u8; N]; FORS_TREES];
    let mut off = N;
    for (k, root) in roots.iter_mut().enumerate() {
        let s = leaves[k];
        let base = (k as u32) << FORS_HEIGHT;
        let leaf = ctx.th(&seed, &k0.adrs(FORS_TREE, 0, base + s), &[&node(off)]);
        let path: Vec<Node> = (0..FORS_HEIGHT).map(|z| node(off + N + z * N)).collect();
        *root = ctx.climb(&seed, leaf, s, &path, |z, j| k0.adrs(FORS_TREE, z, ((k as u32) << (FORS_HEIGHT as u32 - z)) + j));
        off += N + FORS_HEIGHT * N;
    }
    let mut msg_l = ctx.fors_pk(&seed, idx, &roots);
    for layer in [Layer::Bottom, Layer::Middle, Layer::Top] {
        let key = Key::of_index(layer, idx);
        let counter = u32::from_be_bytes(sig[off..off + 4].try_into().unwrap());
        off += 4;
        let enc = ctx.th(&seed, &key.adrs(WOTS_ENC, 0, 0), &[&msg_l, &counter.to_be_bytes()]);
        let Some(x) = Ctx::<P>::codeword(&enc) else { return false };
        let mut vals = [[0u8; N]; V];
        for (i, v) in vals.iter_mut().enumerate() {
            *v = node(off + i * N);
        }
        off += V * N;
        ctx.walk(&seed, key, &mut vals, &x, &[(CHAIN_LEN - 1) as u8; V]);
        let leaf = ctx.ots_leaf_from_ends(&seed, key, &vals);
        let path: Vec<Node> = (0..layer.height()).map(|z| node(off + z * N)).collect();
        off += layer.height() * N;
        let tree = key.tree;
        msg_l = ctx.climb(&seed, leaf, key.leaf, &path, |z, j| adrs(layer as u32, tree, TREE, 0, z, j));
    }
    msg_l == pk.root
}
