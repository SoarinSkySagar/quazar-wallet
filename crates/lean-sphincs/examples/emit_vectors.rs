//! Emit leanSPHINCS vectors as JSON for the Solidity tests:
//!
//! ```text
//! cargo run --release -p quazar-lean-sphincs --example emit_vectors -- 16 > contracts/test/fixtures/lean-vectors.json
//! ```
//!
//! The first 3 are the EthLib `sign` cases (the known answer first); then `N` more (default 16)
//! from fresh seeds and messages. Key words carry the 16-byte value in the high half.

use quazar_lean_sphincs::*;

fn word(v: &Node) -> String {
    let mut w = [0u8; 32];
    w[..16].copy_from_slice(v);
    format!("0x{}", hex::encode(w))
}

fn main() {
    let extra: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(16);
    let ka = |a: u32, b: u32| -> [u8; 32] { core::array::from_fn(|i| (a * i as u32 + b) as u8) };
    let mut cases = vec![(ka(37, 11), ka(7, 3)), (ka(37, 11), [0u8; 32]), ([0u8; 32], ka(7, 3))];
    for i in 0..extra {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(b"QZR!");
        seed[4..8].copy_from_slice(&i.to_be_bytes());
        cases.push((seed, core::array::from_fn(|j| (j as u32 * 13 + i * 101 + 7) as u8)));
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
                "sig": format!("0x{}", hex::encode(&sig[..])),
            })
        })
        .collect();
    let out = serde_json::json!({ "scheme": "leanSPHINCS (quazar-lean-sphincs)", "count": vectors.len(), "vectors": vectors });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
