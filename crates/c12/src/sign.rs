//! Key generation and signing.

use crate::adrs::{self, adrs};
use crate::core::{f_msg, fors_adrs, fors_secret_msg, h_msg, indices, wots_digits, wots_secret_msg, xmss_adrs, Ctx, Node};
use crate::hash::Permutation;
use crate::params::*;
use crate::{Error, SecretKey, SignInfo};
use zeroize::Zeroize;

/// One XMSS tree of the hypertree, optionally producing a WOTS+ signature on the way.
pub(crate) struct XmssOut {
    pub root: Node,
    pub auth: [Node; HP],
    pub sigma: [Node; L],
}

/// Build the XMSS tree `(layer, tree)` from scratch. If `sign` is `Some((leaf, digits))`,
/// the WOTS+ signature of `leaf` (chain values at `digits`) and its auth path are captured.
/// Costs exactly `KEYGEN_HASHES` keccak calls either way.
pub(crate) fn xmss<P: Permutation>(
    ctx: &mut Ctx<P>,
    sk_seed: &Node,
    pk_seed: &Node,
    layer: u32,
    tree: u64,
    sign: Option<(u32, &[u32; L])>,
) -> XmssOut {
    let mut nodes = [[0u8; N]; 1 << HP];
    let mut sigma = [[0u8; N]; L];
    let target = sign.map(|(leaf, _)| leaf);

    for kp in 0..(1u32 << HP) {
        let mut tops = [[0u8; N]; L];
        match sign {
            // The signing leaf: chains stop at the message digits (sequential; 1 leaf of 16).
            Some((leaf, digits)) if leaf == kp => {
                for (i, top) in tops.iter_mut().enumerate() {
                    let mut sk = ctx.wots_secret(sk_seed, layer, tree, kp, i as u32);
                    let d = digits[i];
                    let s = ctx.chain(pk_seed, layer, tree, kp, i as u32, 0, d, sk);
                    sigma[i] = s;
                    *top = ctx.chain(pk_seed, layer, tree, kp, i as u32, d, (W as u32 - 1) - d, s);
                    sk.zeroize();
                }
            }
            // Every other leaf: full chains, two at a time (Permutation::permute2).
            _ => {
                let mut i = 0;
                while i + 1 < L {
                    let (c0, c1) = (i as u32, i as u32 + 1);
                    let (mut v0, mut v1) = ctx.hash2(
                        &wots_secret_msg(sk_seed, layer, tree, kp, c0),
                        &wots_secret_msg(sk_seed, layer, tree, kp, c1),
                    );
                    for step in 0..(W as u32 - 1) {
                        let a0 = adrs(layer, tree, adrs::WOTS_HASH, kp, c0, step, 0);
                        let a1 = adrs(layer, tree, adrs::WOTS_HASH, kp, c1, step, 0);
                        let (n0, n1) = ctx.hash2(&f_msg(pk_seed, &a0, &v0), &f_msg(pk_seed, &a1, &v1));
                        v0.zeroize();
                        v1.zeroize();
                        (v0, v1) = (n0, n1);
                    }
                    tops[i] = v0;
                    tops[i + 1] = v1;
                    i += 2;
                }
                if i < L {
                    let mut sk = ctx.wots_secret(sk_seed, layer, tree, kp, i as u32);
                    tops[i] = ctx.chain(pk_seed, layer, tree, kp, i as u32, 0, W as u32 - 1, sk);
                    sk.zeroize();
                }
            }
        }
        let pk_adrs = adrs(layer, tree, adrs::WOTS_PK, kp, 0, 0, 0);
        nodes[kp as usize] = ctx.t(pk_seed, &pk_adrs, &tops);
    }

    let mut auth = [[0u8; N]; HP];
    let mut idx = target.unwrap_or(0) as usize;
    let mut len = 1 << HP;
    let node_adrs = xmss_adrs(layer, tree);
    for (h, a) in auth.iter_mut().enumerate() {
        *a = nodes[idx ^ 1];
        merkle_level(ctx, pk_seed, &mut nodes, len, |p| node_adrs(h as u32 + 1, p as u32));
        len /= 2;
        idx >>= 1;
    }
    XmssOut { root: nodes[0], auth, sigma }
}

/// Replace `nodes[..len]` by its parent level `nodes[..len/2]`, hashing two parents per
/// `hash2` call. In place: parents p, p+1 read children 2p..2p+3 before either is written.
fn merkle_level<P: Permutation>(
    ctx: &mut Ctx<P>,
    pk_seed: &Node,
    nodes: &mut [Node],
    len: usize,
    node_adrs: impl Fn(usize) -> [u8; 32],
) {
    let parents = len / 2;
    let mut p = 0;
    while p + 1 < parents {
        let (a0, a1) = (node_adrs(p), node_adrs(p + 1));
        let (n0, n1) = ctx.hash2(
            &h_msg(pk_seed, &a0, &nodes[2 * p], &nodes[2 * p + 1]),
            &h_msg(pk_seed, &a1, &nodes[2 * p + 2], &nodes[2 * p + 3]),
        );
        nodes[p] = n0;
        nodes[p + 1] = n1;
        p += 2;
    }
    if p < parents {
        nodes[p] = ctx.h(pk_seed, &node_adrs(p), &nodes[2 * p], &nodes[2 * p + 1]);
    }
}

/// Public-key root: the single XMSS tree at the top layer.
pub(crate) fn pk_root<P: Permutation>(ctx: &mut Ctx<P>, sk_seed: &Node, pk_seed: &Node) -> Node {
    xmss(ctx, sk_seed, pk_seed, (D - 1) as u32, 0, None).root
}

/// Sign the 32-byte `msg` into `out`. `counter` makes R (and so the whole signature)
/// different for repeated signatures of the same message.
///
/// Fault countermeasures (hardware-wallet mode):
///
/// 1. **Redundant computation.** The signature is computed twice and the two results
///    are compared (by keccak256 digest). A glitch in a tree node *off* the signing path
///    still gives a signature that verifies, but one whose FORS or XMSS root differs
///    from the honest one, so a WOTS+ key signs two different values ("grafting trees"
///    fault attack). Only recomputation catches that.
/// 2. **Verify-after-sign** against the public key, catching faults on the signing path
///    and a corrupted key.
///
/// On any mismatch the output is wiped and `Error::FaultDetected` returned.
/// Cost: `2 * SIGN_HASHES` + one verification (~75k keccak calls).
///
/// Returns the verification's keccak-call count, which fixes the on-chain verify gas
/// (see [`SignInfo`]).
pub fn sign<P: Permutation>(
    ctx: &mut Ctx<P>,
    sk: &SecretKey,
    msg: &[u8; 32],
    counter: u32,
    out: &mut [u8; SIG_LEN],
) -> Result<SignInfo, Error> {
    let fail = |out: &mut [u8; SIG_LEN]| {
        out.fill(0);
        Err(Error::FaultDetected)
    };
    if sign_unchecked(ctx, sk, msg, counter, out).is_err() {
        return fail(out);
    }
    let first = crate::hash::keccak256(&mut ctx.perm, out);
    if sign_unchecked(ctx, sk, msg, counter, out).is_err() {
        return fail(out);
    }
    let second = crate::hash::keccak256(&mut ctx.perm, out);
    if first != second {
        return fail(out);
    }
    let before = ctx.hashes;
    if !crate::verify::verify(ctx, &sk.public_key(), msg, out) {
        return fail(out);
    }
    Ok(SignInfo { verify_hashes: (ctx.hashes - before) as u32 })
}

/// One signing pass without the fault countermeasures of [`sign`]: only the top-layer
/// root is compared with the public key, which misses faults in lower layers. Use where
/// faults are not a concern (host tools, tests). Exactly `params::SIGN_HASHES` keccak calls.
pub fn sign_unchecked<P: Permutation>(
    ctx: &mut Ctx<P>,
    sk: &SecretKey,
    msg: &[u8; 32],
    counter: u32,
    out: &mut [u8; SIG_LEN],
) -> Result<(), Error> {
    let r = ctx.prf_msg(&sk.sk_prf, msg, counter);
    let mut r_word = [0u8; 32];
    r_word[..N].copy_from_slice(&r);
    out[..R_LEN].copy_from_slice(&r_word);

    let digest = ctx.h_msg(&sk.pk_seed, &sk.pk_root, &r_word, msg);
    let ix = indices(&digest);

    // FORS: K trees of 2^A leaves.
    let mut roots = [[0u8; N]; K];
    for (t, root) in roots.iter_mut().enumerate() {
        let t32 = t as u32;
        let node_adrs = fors_adrs(ix.tree, ix.leaf, t32);
        let mut nodes = [[0u8; N]; 1 << A];
        let mut revealed = [0u8; N];
        // leaves two at a time: secrets, then F of each
        for j in (0..(1u32 << A)).step_by(2) {
            let (mut s0, mut s1) =
                ctx.hash2(&fors_secret_msg(&sk.sk_seed, t32, j), &fors_secret_msg(&sk.sk_seed, t32, j + 1));
            if j == ix.md[t] {
                revealed = s0;
            } else if j + 1 == ix.md[t] {
                revealed = s1;
            }
            let (l0, l1) = ctx.hash2(
                &f_msg(&sk.pk_seed, &node_adrs(0, j), &s0),
                &f_msg(&sk.pk_seed, &node_adrs(0, j + 1), &s1),
            );
            nodes[j as usize] = l0;
            nodes[j as usize + 1] = l1;
            s0.zeroize();
            s1.zeroize();
        }
        let base = FORS_OFFSET + t * FORS_TREE_LEN;
        out[base..base + N].copy_from_slice(&revealed);
        revealed.zeroize();
        let mut idx = ix.md[t] as usize;
        let mut len = 1 << A;
        for h in 0..A {
            let o = base + N + h * N;
            out[o..o + N].copy_from_slice(&nodes[idx ^ 1]);
            merkle_level(ctx, &sk.pk_seed, &mut nodes, len, |p| node_adrs(h as u32 + 1, p as u32));
            len /= 2;
            idx >>= 1;
        }
        *root = nodes[0];
    }
    let roots_adrs = adrs(0, ix.tree, adrs::FORS_ROOTS, ix.leaf, 0, 0, 0);
    let mut current = ctx.t(&sk.pk_seed, &roots_adrs, &roots);

    // Hypertree: D layers of XMSS trees of height HP.
    let (mut tree, mut leaf) = (ix.tree, ix.leaf);
    for layer in 0..D {
        let digits = wots_digits(&current);
        let x = xmss(ctx, &sk.sk_seed, &sk.pk_seed, layer as u32, tree, Some((leaf, &digits)));
        let base = HT_OFFSET + layer * HT_LAYER_LEN;
        for (i, s) in x.sigma.iter().enumerate() {
            out[base + i * N..base + (i + 1) * N].copy_from_slice(s);
        }
        for (h, a) in x.auth.iter().enumerate() {
            let o = base + L * N + h * N;
            out[o..o + N].copy_from_slice(a);
        }
        current = x.root;
        leaf = (tree & ((1 << HP) - 1)) as u32;
        tree >>= HP;
    }

    if current != sk.pk_root {
        out.fill(0);
        return Err(Error::FaultDetected);
    }
    Ok(())
}
