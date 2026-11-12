//! Verification, step for step the same as the on-chain C12 verifier.

use crate::adrs::{self, adrs};
use crate::core::{fors_adrs, indices, wots_digits, xmss_adrs, Ctx, Node};
use crate::hash::Permutation;
use crate::params::*;
use crate::PublicKey;

#[inline]
fn node_at(sig: &[u8], off: usize) -> Node {
    sig[off..off + N].try_into().unwrap()
}

/// Verify a C12 signature on the 32-byte `msg`. Returns `false` for any malformed input.
pub fn verify<P: Permutation>(ctx: &mut Ctx<P>, pk: &PublicKey, msg: &[u8; 32], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let r_word: [u8; 32] = sig[..R_LEN].try_into().unwrap();
    let digest = ctx.h_msg(&pk.seed, &pk.root, &r_word, msg);
    let ix = indices(&digest);

    let mut roots = [[0u8; N]; K];
    for (t, root) in roots.iter_mut().enumerate() {
        let base = FORS_OFFSET + t * FORS_TREE_LEN;
        let node_adrs = fors_adrs(ix.tree, ix.leaf, t as u32);
        let leaf = ctx.f(&pk.seed, &node_adrs(0, ix.md[t]), &node_at(sig, base));
        let mut auth = [[0u8; N]; A];
        for (j, a) in auth.iter_mut().enumerate() {
            *a = node_at(sig, base + N + j * N);
        }
        *root = ctx.climb(&pk.seed, leaf, ix.md[t], &auth, node_adrs);
    }
    let roots_adrs = adrs(0, ix.tree, adrs::FORS_ROOTS, ix.leaf, 0, 0, 0);
    let mut current = ctx.t(&pk.seed, &roots_adrs, &roots);

    let (mut tree, mut leaf) = (ix.tree, ix.leaf);
    for layer in 0..D {
        let base = HT_OFFSET + layer * HT_LAYER_LEN;
        let digits = wots_digits(&current);
        let mut tops = [[0u8; N]; L];
        for (i, top) in tops.iter_mut().enumerate() {
            let s = node_at(sig, base + i * N);
            *top = ctx.chain(&pk.seed, layer as u32, tree, leaf, i as u32, digits[i], (W as u32 - 1) - digits[i], s);
        }
        let pk_adrs = adrs(layer as u32, tree, adrs::WOTS_PK, leaf, 0, 0, 0);
        let wots_pk = ctx.t(&pk.seed, &pk_adrs, &tops);
        let mut auth = [[0u8; N]; HP];
        for (h, a) in auth.iter_mut().enumerate() {
            *a = node_at(sig, base + L * N + h * N);
        }
        current = ctx.climb(&pk.seed, wots_pk, leaf, &auth, xmss_adrs(layer as u32, tree));
        leaf = (tree & ((1 << HP) - 1)) as u32;
        tree >>= HP;
    }
    current == pk.root
}
