//! The EthLib leanSPHINCS test vectors (`tests/vectors/`), checked byte for byte.

use quazar_lean_sphincs::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Counts permutations.
#[derive(Default)]
struct Count(u64);
impl Permutation for Count {
    fn permute(&mut self, s: &mut [u64; 25]) {
        self.0 += 1;
        SoftKeccak.permute(s);
    }
}

/// A case's fields (`seed`, `message`, ... and `output`), each `None` for `null`.
type Fields = Vec<(String, Option<String>)>;

/// Parse a case's `data.yaml`.
fn case(path: &Path) -> Fields {
    let text = fs::read_to_string(path.join("data.yaml")).unwrap();
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.trim().split_once(':')?;
            let v = v.trim().trim_matches('\'');
            (!v.is_empty()).then(|| (k.to_string(), (v != "null").then(|| v.to_string())))
        })
        .collect()
}

fn field(c: &Fields, k: &str) -> Option<String> {
    c.iter().find(|(n, _)| n == k).unwrap_or_else(|| panic!("no {k}")).1.clone()
}

fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s.strip_prefix("0x").unwrap()).unwrap()
}

fn cases(kind: &str) -> Vec<(String, Fields)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(kind);
    let mut out: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            p.is_dir().then(|| (p.file_name().unwrap().to_string_lossy().into_owned(), case(&p)))
        })
        .collect();
    out.sort();
    assert!(!out.is_empty());
    out
}

#[test]
fn key_gen_vectors() {
    for (name, c) in cases("key_gen") {
        let seed = bytes(&field(&c, "seed").unwrap());
        let want = field(&c, "output").map(|o| bytes(&o));
        let got = <[u8; 32]>::try_from(seed.as_slice()).ok().map(|s| key_gen(&mut Ctx::new(SoftKeccak), &s).to_bytes().to_vec());
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn sign_vectors() {
    let mut ctx = Ctx::new(Count::default());
    for (name, c) in cases("sign") {
        let seed = bytes(&field(&c, "seed").unwrap());
        let msg = bytes(&field(&c, "message").unwrap());
        let want = field(&c, "output").map(|o| bytes(&o));
        let got = match (<[u8; 32]>::try_from(seed.as_slice()), <[u8; 32]>::try_from(msg.as_slice())) {
            (Ok(s), Ok(m)) => {
                let before = ctx.perm.0;
                let key = SigningKey::new(&mut ctx, &s);
                let kg = ctx.perm.0 - before;
                let sig = key.sign(&mut ctx, &m).unwrap();
                let sg = ctx.perm.0 - before - kg;
                eprintln!("{name}: key gen {kg} permutations, sign {sg}");
                let mut v = Ctx::new(Count::default());
                assert!(verify(&mut v, &key.public_key(), &m, &sig[..]), "{name}: own signature");
                assert_eq!(v.perm.0, VERIFY_PERMUTATIONS as u64, "{name}: verify cost");
                Some(sig.to_vec())
            }
            _ => None,
        };
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn verify_vectors() {
    for (name, c) in cases("verify") {
        let pk = bytes(&field(&c, "public_key").unwrap());
        let msg = bytes(&field(&c, "message").unwrap());
        let sig = bytes(&field(&c, "signature").unwrap());
        let want: Option<bool> = field(&c, "output").map(|o| o == "true");
        let got = match (PublicKey::from_bytes(&pk), <[u8; 32]>::try_from(msg.as_slice())) {
            (Some(pk), Ok(m)) if sig.len() == SIG_LEN => Some(verify(&mut Ctx::new(SoftKeccak), &pk, &m, &sig)),
            _ => None,
        };
        assert_eq!(got, want, "{name}");
    }
}
