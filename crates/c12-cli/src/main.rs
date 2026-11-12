//! quazar-c12 host CLI (software key; for tools, tests and the devnet, not for real funds).
//!
//!   quazar-c12 pubkey <master32hex>
//!       {"pkSeed":"0x..","pkRoot":"0x.."}
//!   quazar-c12 sign <master32hex> <msg32hex> [counter]
//!       {"sig":"0x..","verifyHashes":N}
//!   quazar-c12 verify <pkSeed32hex> <pkRoot32hex> <msg32hex> <sigHex>
//!       {"valid":true|false,"verifyHashes":N}
//!   quazar-c12 message-digest <chainId> <account20hex> <hash32hex>
//!       {"digest":"0x.."}   what QuazarAccount's ERC-1271 check verifies
//!
//! All output is one JSON object on stdout.

use quazar_c12::{sign, verify, Ctx, SecretKey, SoftKeccak, SIG_LEN};
use std::process::exit;

fn h32(s: &str) -> [u8; 32] {
    let b = hex::decode(s.trim_start_matches("0x")).unwrap_or_else(|_| die("bad hex"));
    b.try_into().unwrap_or_else(|_| die("expected 32 bytes"))
}

fn die(msg: &str) -> ! {
    eprintln!("quazar-c12: {msg}");
    exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut ctx = Ctx::new(SoftKeccak);
    match a.get(1).map(String::as_str) {
        Some("pubkey") if a.len() == 3 => {
            let pk = SecretKey::from_master(&mut ctx, &h32(&a[2])).public_key();
            println!(r#"{{"pkSeed":"0x{}","pkRoot":"0x{}"}}"#, hex::encode(pk.seed_word()), hex::encode(pk.root_word()));
        }
        Some("sign") if a.len() == 4 || a.len() == 5 => {
            let sk = SecretKey::from_master(&mut ctx, &h32(&a[2]));
            let msg = h32(&a[3]);
            let counter: u32 = a.get(4).map(|c| c.parse().unwrap_or_else(|_| die("bad counter"))).unwrap_or(0);
            let mut sig = [0u8; SIG_LEN];
            sign(&mut ctx, &sk, &msg, counter, &mut sig).unwrap_or_else(|e| die(&format!("{e:?}")));
            let mut v = Ctx::new(SoftKeccak);
            assert!(verify(&mut v, &sk.public_key(), &msg, &sig));
            println!(r#"{{"sig":"0x{}","verifyHashes":{}}}"#, hex::encode(sig), v.hashes);
        }
        Some("verify") if a.len() == 6 => {
            let pk = quazar_c12::PublicKey::from_words(&h32(&a[2]), &h32(&a[3])).unwrap_or_else(|| die("bad public key"));
            let sig = hex::decode(a[5].trim_start_matches("0x")).unwrap_or_else(|_| die("bad signature hex"));
            let ok = verify(&mut ctx, &pk, &h32(&a[4]), &sig);
            println!(r#"{{"valid":{},"verifyHashes":{}}}"#, ok, ctx.hashes);
        }
        Some("message-digest") if a.len() == 5 => {
            let chain: u64 = a[2].parse().unwrap_or_else(|_| die("bad chain id"));
            let acct: [u8; 20] = hex::decode(a[3].trim_start_matches("0x"))
                .ok()
                .and_then(|b| b.try_into().ok())
                .unwrap_or_else(|| die("account must be 20 bytes"));
            let d = quazar_signer::digest::account_message_digest(&mut SoftKeccak, chain, acct, &h32(&a[4]));
            println!(r#"{{"digest":"0x{}"}}"#, hex::encode(d));
        }
        _ => die("usage: quazar-c12 pubkey <master> | sign <master> <msg> [counter] | verify <pkSeed> <pkRoot> <msg> <sig> | message-digest <chainId> <account> <hash>"),
    }
}
