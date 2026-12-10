# Quazar

A post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board). The device
signs EIP-8141 frame-transaction sig hashes with a hash-based signature (leanSPHINCS),
and the account contract's VERIFY frame checks it on chain and APPROVEs.

See [PLAN.md](PLAN.md) for the architecture, decisions and milestones, and
[CLAUDE.md](CLAUDE.md) for working notes (repos, commands, leanSPHINCS facts, rules).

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
| `crates/lean-sphincs` | `quazar-lean-sphincs`: leanSPHINCS signer + verifier (`no_std` + `alloc`), swappable Keccak permutation, checked against the EthLib vectors |
| `crates/signer` | `quazar-signer`: wallet policy: BIP-39 seed, per-account keys, domain-separated tx/message signing, fault checks (`no_std`) |
| `crates/lean-cli` | `quazar-lean` host CLI (public key, sign, verify, ERC-1271 message digest) for tools and tests |
| `crates/c12` | `quazar-c12`: the earlier SPHINCS- C12 scheme (no longer used to sign); its `hash` module (Keccak sponge, `Permutation`) is the hashing layer of every crate |
| `contracts/` | Foundry: `LeanSphincs.sol` verifier, `QuazarAccount.yul` (EIP-8141 account), `QuazarFactory.sol` |
| `tools/m1-e2e.mjs` | Devnet end-to-end: deploy, leanSPHINCS-signed frame txs, rotation, ERC-1271 |

## quazar-lean-sphincs

leanSPHINCS = SLH-DSA (FIPS 205) on keccak256 truncated to 16 bytes, with WOTS+C one-time
signatures and a three-layer hypertree, as specified in
[ethereum/EthLib](https://github.com/ethereum/EthLib/tree/master/EthLib/Cryptography/Sphincs)
(Lean 4, CC0):

| n | FORS | WOTS+C | layers | signatures / key | PK | signature | verify | verify gas |
|---|---|---|---|---|---|---|---|---|
| 16 | 24 trees × height 10 | 64 chains of 4, digit sum 128 | 8 / 8 / 10 | 2^30 | 32 B | 7,740 B | 515 permutations, constant | ~130k (verifier), 136.7k full VERIFY frame |

```rust
use quazar_lean_sphincs::{verify, Ctx, SigningKey, SoftKeccak};

let mut ctx = Ctx::new(SoftKeccak);              // or a hardware Permutation
let sk = SigningKey::new(&mut ctx, &sk_seed);    // builds and keeps the top tree (271k permutations)
let pk = sk.public_key();                         // pk.seed_word(), pk.root_word() -> bytes32
let sig = sk.sign(&mut ctx, &sig_hash).unwrap();  // deterministic, 225k-268k permutations
assert!(verify(&mut ctx, &pk, &sig_hash, &sig[..]));
```

- **Checked against the specification:** all 35 EthLib test vectors pass (key generation,
  signing, and 26 verification cases, including the known answer of leanVM, an independent
  implementation): `cargo test -p quazar-lean-sphincs`.
- **On-chain compatible:** `LeanSphincsVerifier.verify(bytes32 pkSeed, bytes32 pkRoot, bytes32
  message, bytes sig)` accepts the same signatures (Foundry tests use the crate's vectors,
  including the known answer, and flip every value of a signature).
- **Hardware hook:** all hashing goes through `Permutation::permute(&mut [u64; 25])`, the one
  operation the Baochip-1x combohash SHA3 mode provides; independent hashes go in pairs
  through `permute2`, so the engine and the CPU work in parallel.
- **Fault checks** (in `quazar-signer`): every signature is verified with the signing engine
  and again on the CPU. Signatures are made once, not twice: the "grafting trees" attack (a
  glitch off the signing path gives a valid signature that makes a one-time key sign two
  values; a test in `crates/signer` shows such a signature verifying) is not caught, to halve
  the signing time.
- **Stateless:** 2^30 signatures per key, so the wallet keeps no signature counter and has no
  per-key budget.

The test vectors in `crates/lean-sphincs/tests/vectors/` are copied from EthLib (CC0, see
`NOTICE.md` there).

**Status:** research prototype, unaudited. leanSPHINCS is a proposal, not a NIST parameter set, and its EthLib specification is still being proven.
