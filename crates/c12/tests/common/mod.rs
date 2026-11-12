#![allow(dead_code)]

use quazar_c12::{Ctx, SecretKey, SoftKeccak, SIG_LEN};

pub fn ctx() -> Ctx<SoftKeccak> {
    Ctx::new(SoftKeccak)
}

pub fn h32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

pub struct Vector {
    pub master: [u8; 32],
    pub msg: [u8; 32],
    pub counter: u32,
    pub pk_seed: [u8; 32],
    pub pk_root: [u8; 32],
    pub sig: Vec<u8>,
}

pub fn reference_vectors() -> Vec<Vector> {
    let raw = include_str!("../vectors/c12-reference.json");
    let v: serde_json::Value = serde_json::from_str(raw).unwrap();
    v["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| Vector {
            master: h32(x["master"].as_str().unwrap()),
            msg: h32(x["msg"].as_str().unwrap()),
            counter: x["counter"].as_u64().unwrap() as u32,
            pk_seed: h32(x["pkSeed"].as_str().unwrap()),
            pk_root: h32(x["pkRoot"].as_str().unwrap()),
            sig: hex::decode(x["sig"].as_str().unwrap()).unwrap(),
        })
        .collect()
}

/// A fixed key + signature for tests that only need "some valid signature".
pub fn fixture() -> (SecretKey, [u8; 32], Box<[u8; SIG_LEN]>) {
    let mut c = ctx();
    let sk = SecretKey::from_master(&mut c, &[7u8; 32]);
    let msg = [0x42u8; 32];
    let mut sig = Box::new([0u8; SIG_LEN]);
    quazar_c12::sign(&mut c, &sk, &msg, 0, &mut sig).unwrap();
    (sk, msg, sig)
}
