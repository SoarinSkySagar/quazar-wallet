use quazar_c12::{params::SIG_LEN, verify, Ctx, SoftKeccak};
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

fn signer(policy: Policy) -> Signer<SoftKeccak, MemoryCounters<8>> {
    Signer::new(SoftKeccak, seed(), MemoryCounters::default(), policy)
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
    let k = |c: &mut Ctx<SoftKeccak>, a, g| derive_secret_key(c, &seed(), KeyPath::new(a, g)).public_key();
    let a0 = k(&mut c, 0, 0);
    assert_eq!(a0, k(&mut c, 0, 0));
    let others = [k(&mut c, 1, 0), k(&mut c, 0, 1), k(&mut c, 7, 3)];
    for o in others {
        assert_ne!(o.seed, a0.seed);
        assert_ne!(o.root, a0.root);
    }
    let other_seed = derive_secret_key(&mut c, &Seed::from_mnemonic(PHRASE, "x").unwrap(), KeyPath::new(0, 0)).public_key();
    assert_ne!(other_seed, a0);
}

#[test]
fn quazar_keys_differ_from_reference_test_keys() {
    // Quazar derivation must not collide with the reference signer's "JARDIN" labels.
    let mut c = Ctx::new(SoftKeccak);
    let q = derive_secret_key(&mut c, &Seed::from_bytes([1u8; 64]), KeyPath::new(0, 0)).public_key();
    let r = quazar_c12::SecretKey::from_master(&mut c, &[1u8; 32]).public_key();
    assert_ne!(q.seed, r.seed);
}

#[test]
fn next_generation() {
    assert_eq!(KeyPath::new(2, 5).next_generation(), KeyPath::new(2, 6));
}

// ---------------------------------------------------------------- transactions + budget

#[test]
fn frame_tx_signatures_verify_and_consume_the_counter() {
    let mut s = signer(Policy::default());
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let h = kec(b"some frame tx");
    let mut out = sig_buf();
    for i in 0..3u32 {
        let r = s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified(h), &mut out).unwrap();
        assert_eq!(r.counter, i);
        assert_eq!(r.digest, h, "transactions sign the sig hash itself");
        assert_eq!(r.remaining, DEFAULT_BUDGET - i - 1);
        assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &h, &out[..]));
    }
    assert_eq!(s.status(path).unwrap(), KeyStatus { used: 3, remaining: DEFAULT_BUDGET - 3, rotate_recommended: false });
    // other keys have their own counters
    assert_eq!(s.status(KeyPath::new(0, 1)).unwrap().used, 0);
}

#[test]
fn same_message_twice_gives_different_signatures() {
    let mut s = signer(Policy::default());
    let h = FrameTxSigHash::from_host_unverified([7u8; 32]);
    let (mut a, mut b) = (sig_buf(), sig_buf());
    s.sign_frame_tx(KeyPath::new(0, 0), h, &mut a).unwrap();
    s.sign_frame_tx(KeyPath::new(0, 0), h, &mut b).unwrap();
    assert_ne!(&a[..32], &b[..32], "R must change with the counter");
}

#[test]
fn budget_is_enforced() {
    let policy = Policy { budget: 3, warn_at: 2, ..Policy::default() };
    let mut s = signer(policy);
    let path = KeyPath::new(0, 0);
    let h = FrameTxSigHash::from_host_unverified([1u8; 32]);
    let mut out = sig_buf();
    s.sign_frame_tx(path, h, &mut out).unwrap();
    assert!(!s.status(path).unwrap().rotate_recommended);
    s.sign_frame_tx(path, h, &mut out).unwrap();
    assert!(s.status(path).unwrap().rotate_recommended);
    let last = s.sign_frame_tx(path, h, &mut out).unwrap();
    assert_eq!(last.remaining, 0);
    assert_eq!(s.sign_frame_tx(path, h, &mut out), Err(Error::BudgetExhausted));
    assert!(out.iter().all(|&b| b == 0), "no signature left in the buffer");
    // rotation: the next generation has a fresh budget
    assert!(s.sign_frame_tx(path.next_generation(), h, &mut out).is_ok());
}

/// A store that refuses writes: nothing may be signed if the counter can't be persisted.
struct ReadOnlyStore;
impl CounterStore for ReadOnlyStore {
    type Error = &'static str;
    fn load(&mut self, _: KeyPath) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn store(&mut self, _: KeyPath, _: u32) -> Result<(), Self::Error> {
        Err("write failed")
    }
}

#[test]
fn counter_is_persisted_before_signing() {
    let mut s = Signer::new(SoftKeccak, seed(), ReadOnlyStore, Policy::default());
    let mut out = sig_buf();
    let r = s.sign_frame_tx(KeyPath::new(0, 0), FrameTxSigHash::from_host_unverified([1u8; 32]), &mut out);
    assert_eq!(r, Err(Error::Store("write failed")));
    assert!(out.iter().all(|&b| b == 0xEE), "no signature computed");
}

#[test]
fn memory_store_capacity() {
    let mut m = MemoryCounters::<2>::default();
    m.store(KeyPath::new(0, 0), 1).unwrap();
    m.store(KeyPath::new(1, 0), 1).unwrap();
    m.store(KeyPath::new(0, 0), 2).unwrap();
    assert_eq!(m.store(KeyPath::new(2, 0), 1), Err(CounterStoreFull));
    assert_eq!(m.load(KeyPath::new(0, 0)), Ok(2));
}

// ---------------------------------------------------------------- gas guard

#[test]
fn gas_estimate_matches_devnet_receipts() {
    // (verify hashes, VERIFY frame gas) from the M1 devnet run
    for (h, gas) in [(985u32, 208_191u64), (1055, 217_561), (929, 200_611), (936, 201_794)] {
        let est = estimate_verify_frame_gas(h);
        assert!(est.abs_diff(gas) < 1_000, "{h} hashes: estimate {est} vs measured {gas}");
    }
    assert!(estimate_verify_frame_gas(Policy::default().max_verify_hashes) < 290_000);
}

#[test]
fn gas_guard_resigns_until_under_the_limit() {
    // Median verify cost is ~990 hashes: a 985 limit needs a few attempts.
    let policy = Policy { max_verify_hashes: 985, max_attempts: 50, ..Policy::default() };
    let mut s = signer(policy);
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let mut out = sig_buf();
    let mut retried = false;
    for i in 0..6u8 {
        let h = [i; 32];
        let before = s.status(path).unwrap().used;
        let r = s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified(h), &mut out).unwrap();
        assert!(r.verify_hashes <= 985);
        let used = s.status(path).unwrap().used - before;
        retried |= used > 1;
        assert_eq!(r.counter, before + used - 1, "the returned signature used the last slot");
        let mut v = Ctx::new(SoftKeccak);
        assert!(verify(&mut v, &pk, &h, &out[..]));
        assert_eq!(v.hashes as u32, r.verify_hashes);
    }
    assert!(retried, "expected at least one re-sign with a tight limit");
}

#[test]
fn gas_guard_gives_up_and_wipes() {
    let policy = Policy { max_verify_hashes: 0, max_attempts: 3, ..Policy::default() };
    let mut s = signer(policy);
    let path = KeyPath::new(0, 0);
    let mut out = sig_buf();
    assert_eq!(s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified([1u8; 32]), &mut out), Err(Error::GasGuard));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(s.status(path).unwrap().used, 3, "each attempt consumed a slot");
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
fn message_signatures_verify_and_skip_the_gas_guard() {
    // Messages are checked by ERC-1271 calls, not VERIFY frames: no gas guard.
    let policy = Policy { max_verify_hashes: 0, ..Policy::default() };
    let mut s = signer(policy);
    let path = KeyPath::new(0, 0);
    let pk = s.public_key(path);
    let mut out = sig_buf();
    let r = s.sign_personal_message(path, 3_151_908, [0x22; 20], b"Sign in to example.org", &mut out).unwrap();
    let expect = account_message_digest(&mut SoftKeccak, 3_151_908, [0x22; 20], &eip191_hash(&mut SoftKeccak, b"Sign in to example.org"));
    assert_eq!(r.digest, expect);
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &expect, &out[..]));

    let r = s.sign_typed_data(path, 1, [0x22; 20], &[3; 32], &[4; 32], &mut out).unwrap();
    let expect = account_message_digest(&mut SoftKeccak, 1, [0x22; 20], &eip712_hash(&mut SoftKeccak, &[3; 32], &[4; 32]));
    assert_eq!(r.digest, expect);
    assert!(verify(&mut Ctx::new(SoftKeccak), &pk, &expect, &out[..]));
    assert_eq!(s.status(path).unwrap().used, 2, "messages use the budget too");
}

// ---------------------------------------------------------------- independent CPU check

/// A hash engine that turns faulty on demand, but consistently: the same input always gives
/// the same wrong output, so signing twice and verifying with the same engine all agree.
struct FlakyEngine {
    faulty: bool,
}

impl quazar_c12::Permutation for FlakyEngine {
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
        let policy = Policy { cpu_check, ..Policy::default() };
        let mut s = Signer::new(FlakyEngine { faulty: true }, seed(), MemoryCounters::<8>::default(), policy);
        let path = KeyPath::new(0, 0);
        let mut out = sig_buf();
        let r = s.sign_frame_tx(path, FrameTxSigHash::from_host_unverified([7; 32]), &mut out);
        if cpu_check {
            assert_eq!(r, Err(Error::Fault), "the CPU check refuses the engine's signature");
            assert!(out.iter().all(|&b| b == 0), "and wipes it");
        } else {
            // the engine agrees with itself, so its own checks pass: released, and invalid
            r.expect("released without the CPU check");
            assert!(!verify(&mut Ctx::new(SoftKeccak), &honest, &[7; 32], &out[..]));
        }
    }
}
