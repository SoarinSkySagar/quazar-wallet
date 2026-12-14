use quazar_lean_sphincs::{verify, Ctx, Permutation, SoftKeccak};
use quazar_signer::digest::{account_message_digest, eip191_hash, eip712_hash};
use quazar_signer::*;

fn kec(data: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn seed() -> Seed {
    Seed::from_mnemonic(PHRASE, "").unwrap()
}

fn signer(policy: Policy) -> Signer<SoftKeccak> {
    Signer::new(SoftKeccak, seed(), policy)
}

fn sig_buf() -> Box<[u8; SIG_LEN]> {
    Box::new([0xEE; SIG_LEN])
}

// ---------------------------------------------------------------- BIP-39

#[test]
fn bip39_reference_vector() {
    // BIP-39 test vector: 32 zero bytes, passphrase "TREZOR".
    let m = mnemonic_from_entropy(&[0u8; 32]);
    assert_eq!(m.to_string(), PHRASE);
    let s = Seed::from_mnemonic(PHRASE, "TREZOR").unwrap();
    assert_eq!(
        hex::encode(s.as_bytes()),
        "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
    );
}

#[test]
fn bip39_rejects_bad_phrases() {
    let bad_checksum = PHRASE.replace(" art", " abandon");
    assert!(Seed::from_mnemonic(&bad_checksum, "").is_err());
    assert!(Seed::from_mnemonic("abandon abandon notaword", "").is_err());
    assert!(Seed::from_mnemonic("", "").is_err());
}

#[test]
fn passphrase_changes_the_seed() {
    assert_ne!(seed().as_bytes(), Seed::from_mnemonic(PHRASE, "x").unwrap().as_bytes());
}

// ---------------------------------------------------------------- derivation

#[test]
fn derivation_is_deterministic_and_path_separated() {
    let mut c = Ctx::new(SoftKeccak);
    let k = |c: &mut Ctx<SoftKeccak>, a, g| derive_signing_key(c, &seed(), KeyPath::new(a, g)).public_key();
    let a0 = k(&mut c, 0, 0);
    assert_eq!(a0, k(&mut c, 0, 0));
    let others = [k(&mut c, 1, 0), k(&mut c, 0, 1), k(&mut c, 7, 3)];
    for o in others {
        assert_ne!(o.seed, a0.seed);
        assert_ne!(o.root, a0.root);
    }
    let other_seed = derive_signing_key(&mut c, &Seed::from_mnemonic(PHRASE, "x").unwrap(), KeyPath::new(0, 0)).public_key();
    assert_ne!(other_seed, a0);
}

#[test]
fn derivation_is_pinned() {
    // SK.seed of the all-"abandon ... art" phrase, account 0 generation 0: changing the
    // derivation would move every user's account
    assert_eq!(
        hex::encode(derive_sk_seed(&seed(), KeyPath::new(0, 0))),
        include_str!("derivation-pin.txt").trim()
    );
}

#[test]
fn next_generation() {
    assert_eq!(KeyPath::new(2, 5).next_generation(), KeyPath::new(2, 6));
}

// ---------------------------------------------------------------- transactions

#[test]
fn frame_tx_signatures_verify() {
    let mut s = signer(Policy::default());
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let h = kec(b"some frame tx");
    let mut out = sig_buf();
    let r = s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified(h), &mut out).unwrap();
    assert_eq!(r.digest, h, "transactions sign the sig hash itself");
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&h), &out[..]));
    // another key does not accept it
    let other = s.public_key(KeyPath::new(0, 1));
    assert!(!verify(&mut Ctx::new(SoftKeccak), &other, &message_of(&h), &out[..]));
}

#[test]
fn signing_is_deterministic_and_keeps_the_key() {
    let mut s = signer(Policy::default());
    let path = KeyPath::new(0, 0);
    assert!(!s.is_ready(path));
    s.public_key(path);
    assert!(s.is_ready(path), "the key (its top tree) stays built");
    let h = FrameTxSigHash::from_host_unverified([7u8; 32]);
    let (mut a, mut b) = (sig_buf(), sig_buf());
    s.sign_frame_tx(path, h, &mut a).unwrap();
    s.sign_frame_tx(path, h, &mut b).unwrap();
    assert_eq!(a, b, "leanSPHINCS signing is deterministic (opt_rand = PK.seed)");
    assert!(!s.is_ready(KeyPath::new(1, 0)));
    // KEY_CACHE (three) keys stay built; one more evicts the least recently used
    s.prepare(KeyPath::new(1, 0)).unwrap();
    assert!(s.is_ready(path) && s.is_ready(KeyPath::new(1, 0)));
    s.prepare(path).unwrap();
    s.prepare(KeyPath::new(2, 0)).unwrap();
    assert!(s.is_ready(path) && s.is_ready(KeyPath::new(1, 0)) && s.is_ready(KeyPath::new(2, 0)));
    s.prepare(KeyPath::new(3, 0)).unwrap();
    assert!(s.is_ready(path) && s.is_ready(KeyPath::new(2, 0)) && s.is_ready(KeyPath::new(3, 0)) && !s.is_ready(KeyPath::new(1, 0)));
}


// ---------------------------------------------------------------- verify cost

#[test]
fn every_signature_reports_the_constant_verify_cost() {
    let mut s = signer(Policy::default());
    let mut out = sig_buf();
    for i in 0..3u8 {
        let r = s.sign_frame_tx(KeyPath::new(0, 0), FrameTxSigHash::from_host_unverified([i; 32]), &mut out).unwrap();
        assert_eq!(r.verify_hashes, 812);
    }
}

// ---------------------------------------------------------------- messages / domain separation

#[test]
fn eip191_matches_reference() {
    for msg in [&b""[..], b"hello", &[0xAB; 1000][..]] {
        let mut pre = format!("\x19Ethereum Signed Message:\n{}", msg.len()).into_bytes();
        pre.extend_from_slice(msg);
        assert_eq!(eip191_hash(&mut SoftKeccak, msg), kec(&pre));
    }
    // well-known value: personal_sign("hello")
    assert_eq!(
        hex::encode(eip191_hash(&mut SoftKeccak, b"hello")),
        "50b2c43fd39106bafbba0da34fc430e1f91e3c96ea2acee2bc34119f92b37750"
    );
}

#[test]
fn eip712_and_account_digest_layout() {
    let ds = kec(b"domain");
    let sh = kec(b"struct");
    let mut pre = vec![0x19, 0x01];
    pre.extend_from_slice(&ds);
    pre.extend_from_slice(&sh);
    let h = eip712_hash(&mut SoftKeccak, &ds, &sh);
    assert_eq!(h, kec(&pre));

    let account = [0x11u8; 20];
    let mut pre = vec![0x19, 0x51];
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&3_151_908u64.to_be_bytes());
    pre.extend_from_slice(&chain);
    pre.extend_from_slice(&account);
    pre.extend_from_slice(&h);
    assert_eq!(pre.len(), 86);
    assert_eq!(account_message_digest(&mut SoftKeccak, 3_151_908, account, &h), kec(&pre));
}

#[test]
fn messages_are_bound_to_chain_and_account() {
    let h = kec(b"x");
    let base = account_message_digest(&mut SoftKeccak, 1, [1; 20], &h);
    assert_ne!(base, account_message_digest(&mut SoftKeccak, 2, [1; 20], &h));
    assert_ne!(base, account_message_digest(&mut SoftKeccak, 1, [2; 20], &h));
    assert_ne!(base, h, "a message signature never covers the bare hash");
}

#[test]
fn message_signatures_verify() {
    let mut s = signer(Policy::default());
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let mut out = sig_buf();
    let r = s.sign_personal_message(path, 3_151_908, [0x22; 20], b"Sign in to example.org", &mut out).unwrap();
    let expect = account_message_digest(&mut SoftKeccak, 3_151_908, [0x22; 20], &eip191_hash(&mut SoftKeccak, b"Sign in to example.org"));
    assert_eq!(r.digest, expect);
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&expect), &out[..]));

    let r = s.sign_typed_data(path, 1, [0x22; 20], &[3; 32], &[4; 32], &mut out).unwrap();
    let expect = account_message_digest(&mut SoftKeccak, 1, [0x22; 20], &eip712_hash(&mut SoftKeccak, &[3; 32], &[4; 32]));
    assert_eq!(r.digest, expect);
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&expect), &out[..]));
}

// ---------------------------------------------------------------- independent CPU check

/// A hash engine that turns faulty on demand, but consistently: the same input always gives
/// the same wrong output, so verifying with the same engine agrees.
struct FlakyEngine {
    faulty: bool,
}

impl Permutation for FlakyEngine {
    fn permute(&mut self, state: &mut [u64; 25]) {
        SoftKeccak.permute(state);
        if self.faulty {
            state[0] ^= 1;
        }
    }
}

#[test]
fn cpu_check_catches_a_consistently_faulty_engine() {
    // the honest public key, as the account contract has it
    let honest = signer(Policy::default()).public_key(KeyPath::new(0, 0));
    for cpu_check in [false, true] {
        // the engine is faulty from the start, so the key it derives is consistently wrong too
        let policy = Policy { cpu_check };
        let mut s = Signer::new(FlakyEngine { faulty: true }, seed(), policy);
        let path = KeyPath::new(0, 0);
        let mut out = sig_buf();
        let r = s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified([7; 32]), &mut out);
        if cpu_check {
            assert_eq!(r, Err(Error::Fault), "the CPU check refuses the engine's signature");
            assert!(out.iter().all(|&b| b == 0), "and wipes it");
        } else {
            // the engine agrees with itself, so its own checks pass: released, and invalid
            r.expect("released without the CPU check");
            assert!(!verify(&mut Ctx::new(SoftKeccak), &honest, &message_of(&[7; 32]), &out[..]));
        }
    }
}

/// An engine that flips one bit of one permutation output, once, after `after` calls: a
/// transient glitch during a signing pass.
struct GlitchOnce {
    calls: u64,
    after: u64,
}

impl Permutation for GlitchOnce {
    fn permute(&mut self, state: &mut [u64; 25]) {
        SoftKeccak.permute(state);
        self.calls += 1;
        if self.calls == self.after {
            state[0] ^= 1;
        }
    }
}

#[test]
fn a_glitch_off_the_signing_path_is_not_caught_by_a_single_pass() {
    // Known limit of signing once: a glitch in a hash off the signing path gives a signature
    // that the honest key accepts, yet its bottom one-time key signed a wrong FORS public key
    // (the "grafting trees" attack). Signing twice and comparing would catch it; we don't.
    let path = KeyPath::new(0, 0);
    let h = FrameTxSigHash::from_host_unverified([9; 32]);
    let mut s = Signer::new(GlitchOnce { calls: 0, after: u64::MAX }, seed(), Policy::default());
    let pk = s.public_key(path);
    let mut honest = sig_buf();
    s.sign_frame_tx(path, h, &mut honest).unwrap();
    let start = s.perm_mut().calls;
    s.perm_mut().after = start + 20_000;
    let mut out = sig_buf();
    s.sign_frame_tx(path, h, &mut out).expect("released");
    assert_ne!(out, honest, "the glitch changed the signature");
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&[9; 32]), &out[..]), "and it still verifies");
}

/// Cancels once `after` permutations have run (a reject while signing in the background).
struct CancelAfter {
    calls: u64,
    after: u64,
}

impl Permutation for CancelAfter {
    fn permute(&mut self, state: &mut [u64; 25]) {
        SoftKeccak.permute(state);
        self.calls += 1;
    }
    fn cancelled(&self) -> bool {
        self.calls >= self.after
    }
}

#[test]
fn cancelling_stops_signing_and_key_builds_early() {
    let path = KeyPath::new(0, 0);
    let mut s = Signer::new(CancelAfter { calls: 0, after: u64::MAX }, seed(), Policy::default());
    s.public_key(path);
    let start = s.perm_mut().calls;
    s.perm_mut().after = start + 10_000;
    let mut out = sig_buf();
    let h = FrameTxSigHash::from_host_unverified([3; 32]);
    assert_eq!(s.sign_frame_tx(path, h, &mut out), Err(Error::Cancelled));
    assert!(out.iter().all(|&b| b == 0));
    assert!(s.perm_mut().calls - start < 40_000, "stopped soon after the cancel, not after a whole pass");
    // a cancelled key build leaves nothing half-built behind
    let other = KeyPath::new(5, 0);
    let start = s.perm_mut().calls;
    s.perm_mut().after = start + 1_000;
    assert_eq!(s.prepare(other), Err(Error::Cancelled));
    assert!(!s.is_ready(other) && s.known_public_key(other).is_none());
    s.perm_mut().after = u64::MAX;
    assert!(s.sign_frame_tx(path, h, &mut out).is_ok());
}

#[test]
fn public_keys_are_remembered_after_their_key_is_evicted() {
    let mut s = signer(Policy::default());
    let pks: Vec<_> = (0..=quazar_signer::KEY_CACHE as u32).map(|a| s.public_key(KeyPath::new(a, 0))).collect();
    assert!(!s.is_ready(KeyPath::new(0, 0)), "evicted (KEY_CACHE keys stay built)");
    for (a, pk) in pks.iter().enumerate() {
        assert_eq!(s.known_public_key(KeyPath::new(a as u32, 0)), Some(*pk));
    }
    assert_eq!(s.public_key(KeyPath::new(0, 0)), pks[0]);
    assert!(!s.is_ready(KeyPath::new(0, 0)), "answered from memory, without a key build");
}

// ---------------------------------------------------------------- stored public keys

#[test]
fn a_public_key_record_restores_the_key_without_building_it() {
    let path = KeyPath::new(0, 0);
    let mut a = signer(Policy::default());
    assert!(a.public_key_record(path).is_none(), "nothing to record before the key is built");
    let pk = a.public_key(path);
    let record = a.public_key_record(path).unwrap();

    // a fresh signer with the same seed (a restart): two hashes, no key generation
    let mut b = signer(Policy::default());
    assert!(b.known_public_key(path).is_none());
    assert!(b.remember_public_key_record(path, &record));
    assert_eq!(b.known_public_key(path), Some(pk));
    assert!(!b.is_ready(path), "only the public key is back; signing builds the key when it is needed");
    // and it is the real key: signing with it verifies against the restored public key
    let mut out = sig_buf();
    let r = b.sign_frame_tx(path, FrameTxSigHash::from_host_unverified([3; 32]), &mut out).unwrap();
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&r.digest), &out[..]), "signed by the key the record names");
}

#[test]
fn a_public_key_record_of_another_seed_or_path_or_damage_is_refused() {
    let path = KeyPath::new(0, 0);
    let mut a = signer(Policy::default());
    a.public_key(path);
    let record = a.public_key_record(path).unwrap();

    // another seed
    let mut other = Signer::new(SoftKeccak, Seed::from_bytes([9; 64]), Policy::default());
    assert!(!other.remember_public_key_record(path, &record));
    assert!(other.known_public_key(path).is_none());
    // another account's slot
    let mut b = signer(Policy::default());
    assert!(!b.remember_public_key_record(KeyPath::new(1, 0), &record));
    // a changed root, a changed tag, an empty slot
    for i in [0usize, 20] {
        let mut bad = record;
        bad[i] ^= 1;
        assert!(!b.remember_public_key_record(path, &bad));
    }
    assert!(!b.remember_public_key_record(path, &[0u8; 32]));
    assert!(b.known_public_key(path).is_none());
}


/// A backend that corrupts its first n permutations: a glitched hash engine.
struct Glitchy {
    bad: u64,
    n: u64,
}
impl Permutation for Glitchy {
    fn permute(&mut self, s: &mut [u64; 25]) {
        SoftKeccak.permute(s);
        if self.n < self.bad {
            s[0] ^= 1;
        }
        self.n += 1;
    }
}

#[test]
fn a_key_built_on_a_glitching_backend_is_checked_against_the_remembered_public_key() {
    let path = KeyPath::new(0, 0);
    // the true public key, from an honest build (what the chip's record holds)
    let mut honest = Signer::new(SoftKeccak, Seed::from_bytes([5u8; 64]), Policy::default());
    let pk = honest.public_key(path);
    let record = honest.public_key_record(path).unwrap();
    // another signer of the same seed whose backend glitches while the key is built
    let mut s = Signer::new(Glitchy { bad: 200_000, n: 0 }, Seed::from_bytes([5u8; 64]), Policy::default());
    assert!(s.remember_public_key_record(path, &record));
    s.prepare(path).unwrap();
    assert_eq!(s.known_public_key(path), Some(pk), "the wrong root was refused, the key built again on the CPU");
    let mut out = sig_buf();
    let raw = [1u8; 32];
    s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified(raw), &mut out).unwrap();
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &message_of(&raw), &out[..]), "and its signature is the true key's");
}
