//! keccak256 correctness, a mock of the Baochip-1x hash-engine interface, and fault
//! injection.

mod common;
use common::*;
use quazar_c12::hash::{keccak256, Permutation, SoftKeccak};
use quazar_c12::params::SIG_LEN;
use quazar_c12::{sign, sign_unchecked, verify, Ctx, Error, SecretKey};

fn tiny(data: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

#[test]
fn keccak256_known_answers() {
    assert_eq!(
        hex::encode(keccak256(&mut SoftKeccak, b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(keccak256(&mut SoftKeccak, b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn keccak256_matches_independent_impl_at_every_length() {
    // Covers the padding edge cases around the 136-byte rate (135, 136, 137, 271, 272...).
    let data: Vec<u8> = (0..1600u32).map(|i| (i * 31 + 7) as u8).collect();
    for len in 0..=600 {
        assert_eq!(keccak256(&mut SoftKeccak, &data[..len]), tiny(&data[..len]), "len {len}");
    }
    for len in [1504, 1600] {
        assert_eq!(keccak256(&mut SoftKeccak, &data[..len]), tiny(&data[..len]), "len {len}");
    }
}

#[test]
fn incremental_and_zero_padding_match_one_shot() {
    let mut buf = vec![0xabu8; 300];
    buf[100..250].fill(0);
    let mut p = SoftKeccak;
    let mut h = quazar_c12::hash::Keccak256::new(&mut p);
    h.update(&buf[..100]);
    h.update_zeros(150);
    h.update(&buf[250..]);
    assert_eq!(h.finalize(), tiny(&buf));
}

/// Mock of the Baochip-1x combohash SHA3 mode: the state goes to the engine as 200
/// bytes (50 x 32-bit words through the DMA), is permuted, and comes back as bytes.
/// Counts permutations so the hardware time per signature can be estimated.
struct EngineMock {
    perms: u64,
}

impl Permutation for EngineMock {
    fn permute(&mut self, state: &mut [u64; 25]) {
        let mut seg = [0u32; 50];
        for (i, lane) in state.iter().enumerate() {
            seg[2 * i] = *lane as u32;
            seg[2 * i + 1] = (*lane >> 32) as u32;
        }
        // "hardware"
        let mut s = [0u64; 25];
        for i in 0..25 {
            s[i] = seg[2 * i] as u64 | (seg[2 * i + 1] as u64) << 32;
        }
        keccak::f1600(&mut s);
        for (i, lane) in s.iter().enumerate() {
            seg[2 * i] = *lane as u32;
            seg[2 * i + 1] = (*lane >> 32) as u32;
        }
        for i in 0..25 {
            state[i] = seg[2 * i] as u64 | (seg[2 * i + 1] as u64) << 32;
        }
        self.perms += 1;
    }
}

#[test]
fn engine_style_backend_gives_identical_signatures() {
    let mut c = Ctx::new(EngineMock { perms: 0 });
    let sk = SecretKey::from_master(&mut c, &[7u8; 32]);
    c.perm.perms = 0;
    c.hashes = 0;
    let mut sig = [0u8; SIG_LEN];
    sign_unchecked(&mut c, &sk, &[0x42u8; 32], 0, &mut sig).unwrap();
    let (hashes, perms) = (c.hashes, c.perm.perms);
    assert_eq!(&sig[..], &fixture().2[..]);
    // Most C12 hashes (F: 96 B, H: 128 B, secrets) fit one 136-byte block; T_l (1,504 B)
    // takes 12 permutations, T_k (704 B) 6, H_msg (160 B) 2.
    println!("sign: {hashes} keccak256 calls = {perms} Keccak-f[1600] permutations");
    assert!(perms > hashes && perms < hashes + 5 * 16 * 11 + 50);
}

/// Flips one bit of the Keccak state on the n-th permutation (a glitch).
struct Glitch {
    n: u64,
    count: u64,
}

impl Permutation for Glitch {
    fn permute(&mut self, state: &mut [u64; 25]) {
        keccak::f1600(state);
        self.count += 1;
        if self.count == self.n {
            state[0] ^= 1;
        }
    }
}

fn sign_pass_perms() -> u64 {
    let mut c = Ctx::new(EngineMock { perms: 0 });
    let sk = SecretKey::from_master(&mut c, &[7u8; 32]);
    c.perm.perms = 0;
    let mut sig = [0u8; SIG_LEN];
    sign_unchecked(&mut c, &sk, &[0x42u8; 32], 0, &mut sig).unwrap();
    c.perm.perms
}

#[test]
fn faults_anywhere_in_either_pass_are_caught() {
    let sk = SecretKey::from_master(&mut ctx(), &[7u8; 32]);
    let msg = [0x42u8; 32];
    let pass = sign_pass_perms();
    // Spread over FORS (first ~7.7k permutations), each XMSS layer, both passes and the
    // final verification.
    let mut points: Vec<u64> = (0..20).map(|i| 1 + i * pass / 20).collect();
    points.extend((0..20).map(|i| pass + 2 + i * pass / 20));
    points.push(2 * pass + 60); // inside verify-after-sign
    for n in points {
        let mut sig = [0xEEu8; SIG_LEN];
        let mut c = Ctx::new(Glitch { n, count: 0 });
        let r = sign(&mut c, &sk, &msg, 0, &mut sig);
        assert_eq!(r, Err(Error::FaultDetected), "fault at permutation {n} escaped");
        assert!(sig.iter().all(|&b| b == 0), "faulty signature not wiped (n={n})");
    }
}

#[test]
fn single_pass_leaks_valid_but_faulty_signatures() {
    // Why sign() computes twice: a glitch in a FORS leaf / XMSS leaf that is not on the
    // signing path gives a signature that still VERIFIES but carries a wrong tree root,
    // i.e. a WOTS+ key signed a value it never signs honestly ("grafting trees").
    let sk = SecretKey::from_master(&mut ctx(), &[7u8; 32]);
    let msg = [0x42u8; 32];
    let honest = fixture().2;
    let mut leaked = 0;
    for n in [5u64, 9_000, 20_000] {
        let mut sig = [0u8; SIG_LEN];
        let mut c = Ctx::new(Glitch { n, count: 0 });
        assert!(sign_unchecked(&mut c, &sk, &msg, 0, &mut sig).is_ok());
        if sig[..] != honest[..] && verify(&mut ctx(), &sk.public_key(), &msg, &sig) {
            leaked += 1;
        }
    }
    assert!(leaked > 0, "expected the single-pass signer to leak a faulty valid signature");
}

/// A two-unit backend that runs the pair in the opposite order and counts pairs, like the
/// Baochip CPU + combohash engine: signatures must not depend on how pairs are scheduled.
struct PairedReversed {
    pairs: u64,
    singles: u64,
}

impl Permutation for PairedReversed {
    fn permute(&mut self, s: &mut [u64; 25]) {
        self.singles += 1;
        keccak::f1600(s);
    }
    fn permute2(&mut self, a: &mut [u64; 25], b: &mut [u64; 25]) {
        self.pairs += 1;
        keccak::f1600(b);
        keccak::f1600(a);
    }
}

#[test]
fn paired_backend_gives_identical_signatures_and_mostly_pairs() {
    let mut c = Ctx::new(PairedReversed { pairs: 0, singles: 0 });
    let sk = SecretKey::from_master(&mut c, &[7u8; 32]);
    c.perm.pairs = 0;
    c.perm.singles = 0;
    let mut sig = [0u8; SIG_LEN];
    sign_unchecked(&mut c, &sk, &[0x42u8; 32], 0, &mut sig).unwrap();
    assert_eq!(&sig[..], &fixture().2[..]);
    let (pairs, singles) = (c.perm.pairs, c.perm.singles);
    let total = 2 * pairs + singles;
    println!("sign pass: {pairs} paired + {singles} single permutations ({}% in pairs)", 200 * pairs / total);
    assert!(2 * pairs * 100 / total >= 85, "most of the signing work should be paired");
}
