//! Parameters, layout, hash costs and correctness properties of the C12 signer.

mod common;
use common::*;
use quazar_c12::params::*;
use quazar_c12::{sign, sign_unchecked, verify, Ctx, PublicKey, SecretKey};

#[test]
fn c12_parameters() {
    assert_eq!((N, H, D, HP, A, K, W), (16, 20, 5, 4, 7, 20, 8));
    assert_eq!((L1, L2, L), (42, 3, 45));
    assert_eq!(H, D * HP);
}

#[test]
fn signature_layout() {
    assert_eq!(R_LEN, 32);
    assert_eq!(FORS_TREE_LEN, 128);
    assert_eq!(FORS_LEN, 2560);
    assert_eq!(HT_LAYER_LEN, 784);
    assert_eq!(HT_LEN, 3920);
    assert_eq!(SIG_LEN, 6512);
    assert_eq!(FORS_OFFSET, 32);
    assert_eq!(HT_OFFSET, 2592);
}

#[test]
fn keygen_costs_exactly_one_xmss_tree() {
    let mut c = ctx();
    let _ = SecretKey::from_master(&mut c, &[1u8; 32]);
    assert_eq!(KEYGEN_HASHES, 5_791);
    assert_eq!(c.hashes, KEYGEN_HASHES);
}

#[test]
fn signing_cost_matches_c12_budget() {
    let mut c = ctx();
    let sk = SecretKey::from_master(&mut c, &[1u8; 32]);
    let mut sig = [0u8; SIG_LEN];
    c.hashes = 0;
    sign_unchecked(&mut c, &sk, &[9u8; 32], 0, &mut sig).unwrap();
    // 2 (R, H_msg) + 20 FORS trees * 383 + 1 (T_k) + 5 XMSS trees * 5,791 = 36,618 (~36.6k)
    assert_eq!(SIGN_HASHES, 36_618);
    assert_eq!(c.hashes, SIGN_HASHES);

    // Hardened sign() = two signing passes + one verification (comparison digests are
    // not counted).
    let mut v = ctx();
    assert!(verify(&mut v, &sk.public_key(), &[9u8; 32], &sig));
    let mut c2 = ctx();
    let mut sig2 = [0u8; SIG_LEN];
    let info = sign(&mut c2, &sk, &[9u8; 32], 0, &mut sig2).unwrap();
    assert_eq!(c2.hashes, 2 * SIGN_HASHES + v.hashes);
    assert_eq!(info.verify_hashes as u64, v.hashes, "SignInfo must report the verify cost");
    assert_eq!(sig, sig2);
    println!("sign pass {} hashes, verify {} hashes, hardened sign {}", SIGN_HASHES, v.hashes, c2.hashes);
}

#[test]
fn round_trip_many_keys_and_messages() {
    for i in 0u8..12 {
        let mut c = ctx();
        let sk = SecretKey::from_master(&mut c, &[i.wrapping_mul(37).wrapping_add(1); 32]);
        let mut msg = [0u8; 32];
        for (j, b) in msg.iter_mut().enumerate() {
            *b = (j as u8).wrapping_mul(i).wrapping_add(i ^ 0x5a);
        }
        let mut sig = [0u8; SIG_LEN];
        sign(&mut c, &sk, &msg, i as u32, &mut sig).unwrap();
        assert!(verify(&mut c, &sk.public_key(), &msg, &sig), "case {i}");
    }
}

#[test]
fn deterministic_for_same_inputs() {
    let (sk, msg, sig) = fixture();
    let mut again = [0u8; SIG_LEN];
    sign(&mut ctx(), &sk, &msg, 0, &mut again).unwrap();
    assert_eq!(&again[..], &sig[..]);
}

#[test]
fn counter_changes_randomness_and_signature() {
    let (sk, msg, sig0) = fixture();
    let mut sig1 = [0u8; SIG_LEN];
    sign(&mut ctx(), &sk, &msg, 1, &mut sig1).unwrap();
    assert_ne!(&sig0[..R_LEN], &sig1[..R_LEN]);
    assert_ne!(&sig0[..], &sig1[..]);
    assert!(verify(&mut ctx(), &sk.public_key(), &msg, &sig1));
}

#[test]
fn r_word_low_half_is_zero() {
    let (_, _, sig) = fixture();
    assert!(sig[N..R_LEN].iter().all(|&b| b == 0));
}

#[test]
fn rejects_wrong_message() {
    let (sk, msg, sig) = fixture();
    for bit in [0usize, 7, 128, 255] {
        let mut m = msg;
        m[bit / 8] ^= 1 << (bit % 8);
        assert!(!verify(&mut ctx(), &sk.public_key(), &m, &sig[..]), "bit {bit}");
    }
}

#[test]
fn rejects_wrong_public_key() {
    let (sk, msg, sig) = fixture();
    let other = SecretKey::from_master(&mut ctx(), &[8u8; 32]).public_key();
    assert!(!verify(&mut ctx(), &other, &msg, &sig[..]));
    let pk = sk.public_key();
    let mut bad = pk;
    bad.seed[0] ^= 1;
    assert!(!verify(&mut ctx(), &bad, &msg, &sig[..]));
    let mut bad = pk;
    bad.root[15] ^= 0x80;
    assert!(!verify(&mut ctx(), &bad, &msg, &sig[..]));
}

#[test]
fn rejects_wrong_lengths() {
    let (sk, msg, sig) = fixture();
    let pk = sk.public_key();
    assert!(!verify(&mut ctx(), &pk, &msg, &sig[..SIG_LEN - 1]));
    let mut long = sig.to_vec();
    long.push(0);
    assert!(!verify(&mut ctx(), &pk, &msg, &long));
    assert!(!verify(&mut ctx(), &pk, &msg, &[]));
}

/// Every 16-byte element of the signature (R halves, each FORS secret and auth node,
/// each WOTS+ chain value, each XMSS auth node) is checked: flipping its first or last
/// byte must invalidate the signature.
#[test]
fn every_signature_element_is_bound() {
    let (sk, msg, sig) = fixture();
    let pk = sk.public_key();
    let mut c = ctx();
    let mut checked = 0;
    for elem in 0..SIG_LEN / N {
        for off in [elem * N, elem * N + N - 1] {
            let mut s = *sig;
            s[off] ^= 0x01;
            assert!(!verify(&mut c, &pk, &msg, &s), "byte {off} not bound");
            checked += 1;
        }
    }
    assert_eq!(checked, 2 * 407);
}

/// Exhaustive version: every single byte. Slow (6,512 verifications); run with
/// `cargo test -- --ignored`.
#[test]
#[ignore]
fn every_signature_byte_is_bound() {
    let (sk, msg, sig) = fixture();
    let pk = sk.public_key();
    let mut c = ctx();
    for off in 0..SIG_LEN {
        let mut s = *sig;
        s[off] ^= 0x80;
        assert!(!verify(&mut c, &pk, &msg, &s), "byte {off} not bound");
    }
}

#[test]
fn public_key_words_round_trip() {
    let pk = SecretKey::from_master(&mut ctx(), &[3u8; 32]).public_key();
    assert_eq!(PublicKey::from_words(&pk.seed_word(), &pk.root_word()), Some(pk));
    assert!(pk.seed_word()[N..].iter().all(|&b| b == 0));
    let mut w = pk.root_word();
    w[31] = 1;
    assert_eq!(PublicKey::from_words(&pk.seed_word(), &w), None);
}

#[test]
fn different_masters_give_different_keys() {
    let a = SecretKey::from_master(&mut ctx(), &[0u8; 32]).public_key();
    let b = SecretKey::from_master(&mut ctx(), &[1u8; 32]).public_key();
    assert_ne!(a.seed, b.seed);
    assert_ne!(a.root, b.root);
}

#[test]
fn works_with_generic_backend() {
    // Ctx is generic over the permutation; a wrapper backend must give identical output.
    struct Wrapped(quazar_c12::SoftKeccak);
    impl quazar_c12::Permutation for Wrapped {
        fn permute(&mut self, s: &mut [u64; 25]) {
            self.0.permute(s)
        }
    }
    let mut c = Ctx::new(Wrapped(quazar_c12::SoftKeccak));
    let sk = SecretKey::from_master(&mut c, &[7u8; 32]);
    let mut sig = [0u8; SIG_LEN];
    sign(&mut c, &sk, &[0x42u8; 32], 0, &mut sig).unwrap();
    assert_eq!(&sig[..], &fixture().2[..]);
}
