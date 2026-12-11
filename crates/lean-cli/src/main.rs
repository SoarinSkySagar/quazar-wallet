//! quazar-lean host CLI (software leanSPHINCS key; for tools, tests and the devnet, not for
//! real funds).
//!
//!   quazar-lean pubkey <skSeed32hex>
//!       {"pkSeed":"0x..","pkRoot":"0x.."}   (18-byte values in the high bytes of each word)
//!   quazar-lean sign <skSeed32hex> <digest32hex>   (signs the digest, four zero bytes after it)
//!       {"sig":"0x..","verifyHashes":812}
//!   quazar-lean verify <pkSeed32hex> <pkRoot32hex> <msg32hex> <sigHex>
//!       {"valid":true|false}
//!   quazar-lean message-digest <chainId> <account20hex> <hash32hex>
//!       {"digest":"0x.."}   what QuazarAccount's ERC-1271 check verifies
//!
//! All output is one JSON object on stdout. Each `pubkey` / `sign` runs a key generation
//! (about 565k permutations, a fraction of a second).

use quazar_lean_sphincs::{message_of, verify, Ctx, PublicKey, SigningKey, SoftKeccak, VERIFY_HASHES};
use std::process::exit;

fn h32(s: &str) -> [u8; 32] {
    let b = hex::decode(s.trim_start_matches("0x")).unwrap_or_else(|_| die("bad hex"));
    b.try_into().unwrap_or_else(|_| die("expected 32 bytes"))
}

fn die(msg: &str) -> ! {
    eprintln!("quazar-lean: {msg}");
    exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut ctx = Ctx::new(SoftKeccak);
    match a.get(1).map(String::as_str) {
        Some("pubkey") if a.len() == 3 => {
            let pk = SigningKey::new(&mut ctx, &h32(&a[2])).public_key();
            println!(r#"{{"pkSeed":"0x{}","pkRoot":"0x{}"}}"#, hex::encode(pk.seed_word()), hex::encode(pk.root_word()));
        }
        // a trailing argument (the old C12 counter) is accepted and ignored: signing is deterministic
        Some("sign") if a.len() == 4 || a.len() == 5 => {
            let sk = SigningKey::new(&mut ctx, &h32(&a[2]));
            let msg = message_of(&h32(&a[3]));
            let sig = sk.sign(&mut ctx, &msg).unwrap_or_else(|| die("no codeword found"));
            assert!(verify(&mut Ctx::new(SoftKeccak), &sk.public_key(), &msg, &sig[..]));
            println!(r#"{{"sig":"0x{}","verifyHashes":{}}}"#, hex::encode(&sig[..]), VERIFY_HASHES);
        }
        Some("verify") if a.len() == 6 => {
            let pk = PublicKey::from_words(&h32(&a[2]), &h32(&a[3])).unwrap_or_else(|| die("bad public key"));
            let sig = hex::decode(a[5].trim_start_matches("0x")).unwrap_or_else(|_| die("bad signature hex"));
            let ok = verify(&mut ctx, &pk, &message_of(&h32(&a[4])), &sig);
            println!(r#"{{"valid":{}}}"#, ok);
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
        _ => die("usage: quazar-lean pubkey <skSeed> | sign <skSeed> <msg> | verify <pkSeed> <pkRoot> <msg> <sig> | message-digest <chainId> <account> <hash>"),
    }
}
