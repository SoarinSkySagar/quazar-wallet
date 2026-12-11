//! Emit leanSPHINCS vectors as JSON for the Solidity tests:
//!
//! ```text
//! cargo run --release -p quazar-lean-sphincs --example emit_vectors -- 6 > contracts/test/fixtures/lean-vectors.json
//! ```
//!
//! The first is the known answer of the specification (its 36-byte message is two words: `m0`
//! the first 32 bytes, `m1` the last four); then `N` more (default 6) signing 32-byte digests the
//! way the account does (the digest, four zero bytes). Key words carry the 18-byte value in the
//! high bytes. One key generation takes ~565k permutations: this takes a while.

use quazar_lean_sphincs::*;

fn word(v: &[u8]) -> String {
    let mut w = [0u8; 32];
    w[..v.len()].copy_from_slice(v);
    format!("0x{}", hex::encode(w))
}

fn main() {
    let extra: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(6);
    let known: ([u8; 32], [u8; MSG_LEN]) = (core::array::from_fn(|i| 0x80 + i as u8), core::array::from_fn(|i| 0xa0 + i as u8));
    let mut cases = vec![known];
    for i in 0..extra {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(b"QZR!");
        seed[4..8].copy_from_slice(&i.to_be_bytes());
        let digest: [u8; 32] = core::array::from_fn(|j| (j as u32 * 13 + i * 101 + 7) as u8);
        cases.push((seed, message_of(&digest)));
    }
    let mut ctx = Ctx::new(SoftKeccak);
    let vectors: Vec<_> = cases
        .iter()
        .map(|(seed, msg)| {
            let key = SigningKey::new(&mut ctx, seed);
            let sig = key.sign(&mut ctx, msg).expect("sign");
            let pk = key.public_key();
            serde_json::json!({
                "pkSeed": word(&pk.seed),
                "pkRoot": word(&pk.root),
                "msg": format!("0x{}", hex::encode(msg)),
                "m0": word(&msg[..32]),
                "m1": word(&msg[32..]),
                "sig": format!("0x{}", hex::encode(&sig[..])),
            })
        })
        .collect();
    let out = serde_json::json!({ "scheme": "leanSPHINCS (quazar-lean-sphincs)", "count": vectors.len(), "vectors": vectors });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
