//! Emit C12 test vectors as JSON for the Solidity tests:
//!
//! ```text
//! cargo run --release --example emit_vectors -- 32 > contracts/test/fixtures/c12-vectors.json
//! ```
//!
//! The first 8 vectors are the reference-signer cases (tests/vectors/c12-reference.json,
//! identical bytes); then `N` more (default 32) from fresh keys and messages.

use quazar_c12::{sign, Ctx, SecretKey, SoftKeccak, SIG_LEN};

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn main() {
    let extra: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(32);
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../tests/vectors/c12-reference.json")).unwrap();

    let mut cases: Vec<([u8; 32], [u8; 32], u32)> = reference["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (h32(v["master"].as_str().unwrap()), h32(v["msg"].as_str().unwrap()), v["counter"].as_u64().unwrap() as u32)
        })
        .collect();
    for i in 0..extra {
        let mut master = [0u8; 32];
        master[..4].copy_from_slice(b"QZR!");
        master[4..8].copy_from_slice(&i.to_be_bytes());
        let mut msg = [0u8; 32];
        for (j, b) in msg.iter_mut().enumerate() {
            *b = (j as u32 * 13 + i * 101 + 7) as u8;
        }
        cases.push((master, msg, i * 7));
    }

    let mut vectors = Vec::new();
    for (master, msg, counter) in cases {
        let mut c = Ctx::new(SoftKeccak);
        let sk = SecretKey::from_master(&mut c, &master);
        let mut sig = [0u8; SIG_LEN];
        sign(&mut c, &sk, &msg, counter, &mut sig).expect("sign");
        let pk = sk.public_key();
        vectors.push(serde_json::json!({
            "pkSeed": format!("0x{}", hex::encode(pk.seed_word())),
            "pkRoot": format!("0x{}", hex::encode(pk.root_word())),
            "msg": format!("0x{}", hex::encode(msg)),
            "sig": format!("0x{}", hex::encode(sig)),
        }));
    }
    let out = serde_json::json!({ "scheme": "SPHINCS- C12 (quazar-c12)", "count": vectors.len(), "vectors": vectors });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
