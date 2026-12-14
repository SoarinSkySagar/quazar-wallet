//! The known answer of ethereum/lean-sphincs (`tests/vectors/known-answers.json`), checked byte
//! for byte: public key, key-generation intermediates, randomizer, and the whole signature.

use quazar_lean_sphincs::*;
use serde_json::Value;

/// Counts permutations.
#[derive(Default)]
struct Count(u64);
impl Permutation for Count {
    fn permute(&mut self, s: &mut [u64; 25]) {
        self.0 += 1;
        SoftKeccak.permute(s);
    }
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/known-answers.json")).unwrap()
}
fn bytes(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn known_answer() {
    let v = vectors();
    let seed: [u8; 32] = bytes(&v, "seed").try_into().unwrap();
    let msg: [u8; MSG_LEN] = bytes(&v, "message").try_into().unwrap();
    let mut ctx = Ctx::new(Count::default());
    let key = SigningKey::new(&mut ctx, &seed);
    let kg = ctx.perm.0;
    eprintln!("key generation: {kg} permutations");
    assert!((KEYGEN_PERMUTATIONS as u64 - 20_000..KEYGEN_PERMUTATIONS as u64 + 20_000).contains(&kg));
    let pk = key.public_key();
    assert_eq!(pk.to_bytes().to_vec(), bytes(&v, "publicKey"));
    assert_eq!(pk.seed.to_vec(), bytes(&v, "P"));
    assert_eq!(pk.root.to_vec(), bytes(&v, "root"));
    assert_eq!(pk_seed(&mut Ctx::new(SoftKeccak), &seed).to_vec(), bytes(&v, "P"));
    let sig = key.sign(&mut ctx, &msg).unwrap();
    eprintln!("signature: {} permutations", ctx.perm.0 - kg);
    assert_eq!(sig.to_vec(), bytes(&v, "signature"));
    // the randomizer is the first from R0 on whose index lands in the kept leaves
    assert_eq!(&sig[..N], &bytes(&v, "R")[..]);
    let mut c = Ctx::new(Count::default());
    assert!(verify(&mut c, &pk, &msg, &sig[..]));
    assert_eq!(c.perm.0, VERIFY_PERMUTATIONS as u64, "verify cost");
    // other messages, flipped bits and wrong lengths are refused
    let mut other = msg;
    other[0] ^= 1;
    assert!(!verify(&mut Ctx::new(SoftKeccak), &pk, &other, &sig[..]));
    for at in [0, N, 3000, 3200, SIG_LEN - 1] {
        let mut bad = sig.to_vec();
        bad[at] ^= 1;
        assert!(!verify(&mut Ctx::new(SoftKeccak), &pk, &msg, &bad), "flip at {at}");
    }
    assert!(!verify(&mut Ctx::new(SoftKeccak), &pk, &msg, &sig[..SIG_LEN - 1]));
}

#[test]
fn verify_vectors() {
    let v = vectors();
    let msg: [u8; MSG_LEN] = bytes(&v, "message").try_into().unwrap();
    let check = |pk: &str, sig: &str| {
        verify(&mut Ctx::new(SoftKeccak), &PublicKey::from_bytes(&bytes(&v, pk)).unwrap(), &msg, &bytes(&v, sig))
    };
    assert!(check("publicKey", "signature"));
    assert!(check("highPublicKey", "highSignature"), "the highest top leaf");
    assert!(!check("rootBitPublicKey", "rootBitSignature"), "a flipped root bit");
    assert!(!check("publicKey", "highSignature"), "another key");
}

/// A batch backend that does the work in another order: states last to first, every chain on its
/// own from start to end. Any backend honouring the `permute_many` / `chains` contract (the device's
/// pool of CPU, engine and BIO cores among them) must give the known answer byte for byte.
#[derive(Default)]
struct OtherOrder {
    many: u64,
    chains: u64,
}
impl Permutation for OtherOrder {
    fn permute(&mut self, s: &mut [u64; 25]) {
        SoftKeccak.permute(s);
    }
    fn permute_many(&mut self, states: &mut [[u64; 25]]) {
        self.many += 1;
        for s in states.iter_mut().rev() {
            SoftKeccak.permute(s);
        }
    }
    fn permute_many_lanes(&mut self, states: &mut [[u64; 25]], lanes: usize) {
        self.permute_many(states);
        // what the caller says it won't read is spoilt, to prove it doesn't
        for s in states.iter_mut() {
            for l in s[lanes..].iter_mut() {
                *l = 0xdead_beef_dead_beef;
            }
        }
    }
    fn chains(&mut self, jobs: &mut [HashChain]) {
        self.chains += 1;
        for job in jobs.iter_mut().rev() {
            for j in 0..job.steps {
                job.step(&mut SoftKeccak, j);
            }
        }
    }
}

#[test]
fn a_batch_backend_gives_the_known_answer() {
    let v = vectors();
    let seed: [u8; 32] = bytes(&v, "seed").try_into().unwrap();
    let msg: [u8; MSG_LEN] = bytes(&v, "message").try_into().unwrap();
    let mut ctx = Ctx::new(OtherOrder::default());
    let key = SigningKey::new(&mut ctx, &seed);
    assert_eq!(key.public_key().to_bytes().to_vec(), bytes(&v, "publicKey"));
    let sig = key.sign(&mut ctx, &msg).unwrap();
    assert_eq!(sig.to_vec(), bytes(&v, "signature"));
    assert!(ctx.perm.many > 0 && ctx.perm.chains > 0, "the batch calls are used");
    eprintln!("batches: {} permute_many, {} chains", ctx.perm.many, ctx.perm.chains);
}
