// The BIO core code of the wallet (firmware/bio/keccak/keccak.rs, assembly text) reads its state from FIFO0 and
// writes it to FIFO1 (registers x16, x17). A second core needs its own FIFOs: this writes a copy that uses FIFO2
// and FIFO3 (x18, x19) under other names, so two BIO cores can each run a Keccak worker.
use std::{env, fs, path::PathBuf};

fn main() {
    let src = fs::read_to_string("../bio/keccak/keccak.rs").expect("firmware/bio/keccak/keccak.rs");
    let b = src
        .replace("keccak_bio_code", "keccak_bio_code_b")
        .replace("BM_KECCAK_BIO_START", "BM_KECCAK_BIO_START_B")
        .replace("BM_KECCAK_BIO_END", "BM_KECCAK_BIO_END_B")
        .replace("x16", "x18")
        .replace("x17", "x19");
    assert_ne!(src, b);
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("keccak_b.rs");
    fs::write(out, b).unwrap();
    println!("cargo:rerun-if-changed=../bio/keccak/keccak.rs");
}
