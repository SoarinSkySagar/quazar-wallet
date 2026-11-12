# Quazar

A post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board). The device
signs EIP-8141 frame-transaction sig hashes with a hash-based signature (SPHINCS- C12),
and the account contract's VERIFY frame checks it on chain and APPROVEs.

See [PLAN.md](PLAN.md) for the architecture, decisions and milestones, and
[CLAUDE.md](CLAUDE.md) for working notes (repos, commands, C12 facts, rules).

## Layout

| Path | What |
|---|---|
| `crates/c12` | `quazar-c12`: C12 signer + verifier, `no_std`, no heap, swappable Keccak permutation |
| `crates/signer` | `quazar-signer`: wallet policy: BIP-39 seed, per-account keys, signature budget, domain-separated tx/message signing, verify-gas guard (`no_std`) |
| `crates/c12-cli` | `quazar-c12` host CLI (public key, sign, ERC-1271 message digest) for tools and tests |
| `contracts/` | Foundry: `C12.sol` verifier, `QuazarAccount.yul` (EIP-8141 account), `QuazarFactory.sol` |
| `tools/m1-e2e.mjs` | Devnet end-to-end: deploy, C12-signed frame txs, rotation, ERC-1271 |
| `tools/gen_c12_vectors.py` | Regenerates the reference test vectors from the lfglabs C12 signer |

## quazar-c12

SPHINCS- C12 = plain SPHINCS+ over keccak256 truncated to 16 bytes:

| n | h | d | h' | a | k | w | l | signature | sign cost | verify cost (EVM) |
|---|---|---|---|---|---|---|---|---|---|---|
| 16 | 20 | 5 | 4 | 7 | 20 | 8 | 45 | 6,512 B | 36,618 keccak calls | ~202k (verifier), 200k–218k full VERIFY frame |

```rust
use quazar_c12::{sign, verify, Ctx, SecretKey, SoftKeccak, SIG_LEN};

let mut ctx = Ctx::new(SoftKeccak);              // or a hardware Permutation
let sk = SecretKey::from_master(&mut ctx, &master_secret);
let pk = sk.public_key();                         // pk.seed_word(), pk.root_word() -> bytes32
let mut sig = [0u8; SIG_LEN];
sign(&mut ctx, &sk, &sig_hash, counter, &mut sig)?;
assert!(verify(&mut ctx, &pk, &sig_hash, &sig));
```

- **On-chain compatible:** byte-for-byte equal to the reference C12 signer and accepted by the
  C12 Solidity verifier (`verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes sig)`).
- **Hardware hook:** all hashing goes through `Permutation::permute(&mut [u64; 25])`, the one
  operation the Baochip-1x combohash SHA3 mode provides (sponge and padding stay in software).
  One signing pass = 36,618 keccak256 calls = 37,504 permutations.
- **Fault hardening:** `sign` computes the signature twice, compares, and verifies it before
  release (~74k keccak calls). This stops the "grafting trees" attack, where a glitch off the
  signing path gives a valid signature that makes a WOTS+ key sign two values.
  `sign_unchecked` is the single-pass version (one pass, no protection) for host tools.
- **Signature budget:** stateless, signing position chosen by H_msg among 2^20. 128-bit
  security up to ~2^14 signatures per key, ~109 bits at 2^18. The firmware must count signatures
  per key (one-way counter) and rotate keys.

### Tests

```bash
cargo test                 # 26 tests: KATs, parameters, costs, tamper, backend, faults
cargo test -- --ignored    # exhaustive: flipping each of the 6,512 bytes breaks the signature
cargo build -p quazar-c12 --release --target riscv32imac-unknown-none-elf
```

| Test file | Checks |
|---|---|
| `tests/kat.rs` | Public keys and signatures equal the reference signer (8 vectors, incl. counter 0, 1, 2^32-1); reference signatures verify |
| `tests/scheme.rs` | C12 parameters and layout, exact hash costs, round trips, determinism, counter, wrong message/key/length, every signature element bound |
| `tests/backend.rs` | keccak256 vs an independent implementation at every length 0–600, a mock of the Baochip engine interface, glitch injection in both signing passes and verify |

The reference vectors in `crates/c12/tests/vectors/` were produced by
[lfglabs-dev/SPHINCS-](https://github.com/lfglabs-dev/SPHINCS-) `script/jardin_spx_signer.py`
(not vendored; that repo has no licence file). This implementation is written independently
from the scheme's parameters.

**Status:** research prototype, unaudited. C12 is not a NIST parameter set.
