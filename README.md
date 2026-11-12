# Quazar

A post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board). The device
signs EIP-8141 frame-transaction sig hashes with a hash-based signature (SPHINCS- C12),
and the account contract's VERIFY frame checks it on chain and APPROVEs.

See [PLAN.md](PLAN.md) for the architecture, decisions and milestones, and
[CLAUDE.md](CLAUDE.md) for working notes (repos, commands, C12 facts, rules).

## Quick start

Everything runs through `make` (`make help` lists every command). Needs git, Rust (rustup),
Node 20+, Python 3, Foundry, Docker and Kurtosis; `make doctor` checks them.

```bash
git clone --recursive https://github.com/SoarinSkySagar/quazar-wallet && cd quazar-wallet
make setup        # submodules (xous-core, devnet), npm, Python venv, Xous toolchain
make devnet       # Hegota devnet + Dora explorer, contracts deployed, companion configured
make flash        # build the firmware, flash the Dabao (hold PROG while plugging it in)
make wallet       # bridge + device window + wallet website (http://localhost:5173): pair here
```

No board? `make wallet-emu` runs the same on the Xous emulator (`make sim` without the
website). Ctrl+C stops everything a command started. The Chrome extension: `make extension`,
then load `companion/apps/extension/dist` unpacked (it needs a bridge: `make bridge` or
`make sim`).

Tests: `make test` (unit tests, no devnet), `make test-emu` (the whole wallet on a fresh
emulator: send, reject, messages + ERC-1271, sponsorship, key switch, multisig; the script
answers the device screens and refuses to run against a real board), `make e2e` (contracts
with software keys), `make screens` (every device screen as a PNG, no device needed).

| Command | What |
|---|---|
| `make devnet` / `devnet-down` / `devnet-info` / `devnet-logs` | the chain ([`devnet/`](devnet), SoarinSkySagar/hegota-devnet) |
| `make deploy` | deploy missing contracts to the running devnet, write `companion/packages/core/src/devnet.json` |
| `make firmware` / `firmware-emu` / `firmware-device` | build the Xous app ([`xous-core/`](xous-core) submodule, btchip/xous-core `devcon8-workshop`) |
| `make flash` / `boot` | flash the Dabao and start it / start a board waiting in the bootloader |
| `make wallet` / `wallet-emu` | bridge + device window + website, for the board / on the emulator |
| `make emu` / `sim` / `emu-reset` | emulator alone / emulator + bridge + window / forget the emulator's seed |
| `make bridge` / `bridge-emu` / `info` | device window + bridge (:7620 tools, :7630 browsers) / device info |
| `make web` / `extension` / `companion` | wallet website alone / Chrome extension / typecheck + build both |
| `make test` / `test-emu` / `e2e` / `screens` | unit tests / wallet end to end on the emulator / contracts end to end / screen PNGs |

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
