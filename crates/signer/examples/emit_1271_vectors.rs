//! ERC-1271 vectors for the Solidity tests: messages signed by quazar-signer for an account
//! at a fixed address on chain 31337 (Foundry's default).
//!
//!   cargo run --release -p quazar-signer --example emit_1271_vectors > contracts/test/fixtures/c12-1271.json

use quazar_c12::{params::SIG_LEN, SoftKeccak};
use quazar_signer::digest::{eip191_hash, eip712_hash};
use quazar_signer::*;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
/// Where the Foundry test places the account (vm.etch).
const ACCOUNT: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x51, 0xa2, 0x2a];
const CHAIN_ID: u64 = 31337;

fn main() {
    let mut s = Signer::new(SoftKeccak, Seed::from_mnemonic(PHRASE, "").unwrap(), MemoryCounters::<4>::default(), Policy::default());
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let mut sig = Box::new([0u8; SIG_LEN]);
    let mut vectors = Vec::new();

    let msg = b"Quazar ERC-1271 personal_sign test";
    s.sign_personal_message(path, CHAIN_ID, ACCOUNT, msg, &mut sig).unwrap();
    vectors.push(serde_json::json!({
        "kind": "personal_sign",
        "hash": format!("0x{}", hex::encode(eip191_hash(&mut SoftKeccak, msg))),
        "sig": format!("0x{}", hex::encode(&sig[..])),
    }));

    let (ds, sh) = ([0xd5u8; 32], [0x5au8; 32]);
    s.sign_typed_data(path, CHAIN_ID, ACCOUNT, &ds, &sh, &mut sig).unwrap();
    vectors.push(serde_json::json!({
        "kind": "eip712",
        "hash": format!("0x{}", hex::encode(eip712_hash(&mut SoftKeccak, &ds, &sh))),
        "sig": format!("0x{}", hex::encode(&sig[..])),
    }));

    let out = serde_json::json!({
        "account": format!("0x{}", hex::encode(ACCOUNT)),
        "chainId": CHAIN_ID,
        "pkSeed": format!("0x{}", hex::encode(pk.seed_word())),
        "pkRoot": format!("0x{}", hex::encode(pk.root_word())),
        "vectors": vectors,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
