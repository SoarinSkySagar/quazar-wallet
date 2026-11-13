# Quazar

A post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board). The device
signs EIP-8141 frame-transaction sig hashes with a hash-based signature (SPHINCS- C12),
and the account contract's VERIFY frame checks it on chain and APPROVEs.

See [PLAN.md](PLAN.md) for the architecture, decisions and milestones, and
[CLAUDE.md](CLAUDE.md) for working notes (repos, commands, C12 facts, rules).

## Quick start

Everything runs through `make` (`make help` lists every command). For the full guide (setup
from scratch on the emulator or the board, what each step does, and which cryptography runs
on which part of the Baochip) read **[walkthrough.md](walkthrough.md)**. How the wallet uses
the Baochip's hardware and its verifiability for security:
**[HARDWARE_SECURITY.md](HARDWARE_SECURITY.md)**.

**With Claude Code:** open this folder in Claude Code and ask Claude to **run `/setup`**. It sets
the wallet up for you: checks the tools, starts the devnet (or reuses a running one) and
deploys the contracts, builds and flashes the firmware to the Dabao (hold PROG while plugging
it in when it asks), then starts the bridge, the device window and the wallet website. When
it's done, open http://localhost:5173 and set the signing PIN on the device. `/setup emu` does
the same on the emulator; `/setup fresh` starts a new chain. (The skill is in
`.claude/skills/setup/`.)


```bash
git clone --recursive https://github.com/SoarinSkySagar/quazar-wallet && cd quazar-wallet
make install      # Rust, Foundry, Node (+ what to run for Docker/Kurtosis), submodules, npm, venv, Xous toolchain
make devnet       # Hegota devnet + Dora explorer, contracts deployed, companion configured
make flash        # build + flash the Dabao (hold PROG while plugging it in); its screen opens
make web          # bridge + device window + wallet website (http://localhost:5173): set the
                  # signing PIN on the device, then create the wallet
```

`make install` installs what needs no root (Rust via rustup, Foundry, Node via nvm) and prints
the commands for the rest (Docker, Kurtosis, the Dabao USB udev rule); `make doctor` checks.
No board? `make emu` runs the emulator with its screen, `make web-emu` adds the website.
Ctrl+C stops everything a command started. The Chrome extension: `make extension`, then load
`companion/apps/extension/dist` unpacked (it talks to the device through `make bridge` or
`make emu`).

**Device screen:** `SCREEN=virtual` (the default for now) shows the screen and its Approve /
Reject buttons in a window on the laptop; `SCREEN=panel` builds the firmware for the display
wired to the board and runs the bridge without a window, e.g. `make flash SCREEN=panel`.
It applies to `firmware*`, `flash`, `boot`, `emu`, `web*` and `bridge`. The ST7789 driver
(`src/panel.rs`) is written but hasn't run on hardware yet; once the panel is wired and
checked, the default switches to `panel`.

Tests: `make test` (unit tests, no devnet), `make test-emu` (the whole wallet on a fresh
emulator: send, reject, messages + ERC-1271, sponsorship, key switch, multisig; the script
answers the device screens and refuses to run against a real board), `make e2e` (contracts
with software keys), `make screens` (every device screen as a PNG, no device needed).

| Command | What |
|---|---|
| `make install` / `setup` / `doctor` | tools + project setup / project setup only / check the tools |
| `make devnet` / `devnet-down` / `devnet-info` / `devnet-logs` | the chain ([`devnet/`](devnet), SoarinSkySagar/hegota-devnet) |
| `make deploy` | deploy missing contracts to the running devnet, write `companion/packages/core/src/devnet.json` |
| `make firmware` / `firmware-emu` / `firmware-device` | build the Xous app ([`xous-core/`](xous-core) submodule, btchip/xous-core `devcon8-workshop`) |
| `make flash` / `boot` | flash + start the Dabao / start a board in the bootloader; both then open its screen (`flash-only` doesn't) |
| `make web` / `web-emu` | bridge + device window + wallet website, for the board / on the emulator (`web-only`: website alone) |
| `make emu` / `emu-only` / `emu-reset` | emulator with its screen / emulator alone / forget the emulator's seed |
| `make bridge` / `bridge-emu` / `info` | device window + bridge (:7620 tools, :7630 browsers) / for `emu-only` / device info |
| `make extension` / `companion` | Chrome extension / typecheck + build the website and extension |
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
