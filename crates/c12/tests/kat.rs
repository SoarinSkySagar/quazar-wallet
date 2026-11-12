//! Known-answer tests against the lfglabs C12 reference signer
//! (vectors from tools/gen_c12_vectors.py).

mod common;
use common::*;
use quazar_c12::{sign, verify, PublicKey, SecretKey, SIG_LEN};

#[test]
fn vectors_present() {
    assert_eq!(reference_vectors().len(), 8);
}

#[test]
fn public_keys_match_reference() {
    for (i, v) in reference_vectors().iter().enumerate() {
        let sk = SecretKey::from_master(&mut ctx(), &v.master);
        let pk = sk.public_key();
        assert_eq!(pk.seed_word(), v.pk_seed, "vector {i}: pkSeed");
        assert_eq!(pk.root_word(), v.pk_root, "vector {i}: pkRoot");
    }
}

#[test]
fn signatures_match_reference_byte_for_byte() {
    for (i, v) in reference_vectors().iter().enumerate() {
        let mut c = ctx();
        let sk = SecretKey::from_master(&mut c, &v.master);
        let mut sig = [0u8; SIG_LEN];
        sign(&mut c, &sk, &v.msg, v.counter, &mut sig).unwrap();
        assert_eq!(v.sig.len(), SIG_LEN, "vector {i}: reference length");
        if let Some(pos) = sig.iter().zip(&v.sig).position(|(a, b)| a != b) {
            panic!("vector {i}: first differing byte at offset {pos}");
        }
    }
}

#[test]
fn reference_signatures_verify() {
    for (i, v) in reference_vectors().iter().enumerate() {
        let pk = PublicKey::from_words(&v.pk_seed, &v.pk_root).unwrap();
        assert!(verify(&mut ctx(), &pk, &v.msg, &v.sig), "vector {i}");
    }
}

#[test]
fn reference_signatures_bound_to_their_message() {
    for (i, v) in reference_vectors().iter().enumerate() {
        let pk = PublicKey::from_words(&v.pk_seed, &v.pk_root).unwrap();
        let mut m = v.msg;
        m[31] ^= 1;
        assert!(!verify(&mut ctx(), &pk, &m, &v.sig), "vector {i}");
    }
}
