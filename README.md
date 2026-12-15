# Quazar

A post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board). The device
signs EIP-8141 frame-transaction sig hashes with a hash-based signature (leanSPHINCS),
and the account contract's VERIFY frame checks it on chain and APPROVEs. The chip's CPU, its hash engine and three
of its BIO cores share the signing work (about 2.8 s a signature at the chip's default 700 MHz; about 2.4 s overclocked to 800 MHz, a special case); the fourth BIO core watches a tamper wire (the
tripwire) and locks the device if it is cut.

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
it's done, open http://localhost:5173 and set the wallet up on the device (a new wallet or a restore, then the
signing PIN). `/setup emu` does
the same on the emulator; `/setup fresh` starts a new chain. (The skill is in
`.claude/skills/setup/`.)


```bash
git clone --recursive https://github.com/SoarinSkySagar/quazar-wallet && cd quazar-wallet
make install      # Rust, Foundry, Node (+ what to run for Docker/Kurtosis), submodules, npm, venv, Xous toolchain
make devnet       # Hegota devnet + Dora explorer, contracts deployed, companion configured
make flash        # build + flash the Dabao (hold PROG while plugging it in); its screen opens
make web          # bridge + device window + wallet website (http://localhost:5173): create (or
                  # restore) the wallet on the device, then set its signing PIN
```

**Clock:** the board runs at the chip's default 700 MHz (CPU 350 MHz). `OVERCLOCK=1` (e.g. `make flash SCREEN=panel
OVERCLOCK=1`) builds images for 800 MHz (CPU 400 MHz, core voltage 0.893 V), the vendor's overclock point: signing
about 2.4 s instead of 2.8 s. It's a special case, out of the chip's normal range; a restart from 800 MHz once left the
board off USB until it was unplugged. Every time in these docs is at 700 MHz unless it says otherwise.

**Fit the tripwire before flashing:** a jumper wire from header pin 4 (PC11) to pin 5 (PC10) of the Dabao. The
tripwire is always on (no setting): a BIO core sends a random signal through the wire and checks every bit, and a
device with a wallet whose wire is cut or missing locks itself; putting the wire back doesn't unlock it (only the PIN
reset with the 24 words does, or erasing the device). See [walkthrough 6.9](walkthrough.md#69-the-tripwire).

`make install` installs what needs no root (Rust via rustup, Foundry, Node via nvm) and prints
the commands for the rest (Docker, Kurtosis, the Dabao USB udev rule); `make doctor` checks.
No board? `make emu` runs the emulator with its screen, `make web-emu` adds the website.
Ctrl+C stops everything a command started. The Chrome extension: `make extension`, then load
`companion/apps/extension/dist` unpacked (it talks to the device through `make bridge` or
`make emu`).

**Device screen:** `SCREEN=virtual` (the default) shows the screen and its Approve / Reject buttons in a
window on the laptop; `SCREEN=panel` builds the firmware for the ST7789 and the two buttons wired to the board
(drawn through the chip's hardware SPI2, buttons polled by the CPU: the variant that works on the real panel) and
runs the bridge without a window, e.g. `make flash SCREEN=panel`. It applies to `firmware*`, `flash`, `boot`, `emu`,
`web*` and `bridge`. A flash turns the bootloader's boot wait off, so a normal plug-in starts the wallet; to flash
again, hold PROG while plugging the board in (or `make flash BOOTWAIT=on` once, then a plain replug is enough).

Tests: `make test` (unit tests, no devnet), `make test-emu` (the whole wallet on a fresh
emulator: send, reject, batches, clear signing, messages + ERC-1271, sponsorship, key switch, multisig, the tripwire;
the script answers the device screens and refuses to run against a real board), `make e2e` (contracts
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
| `crates/lean-sphincs` | `quazar-lean-sphincs`: leanSPHINCS signer + verifier (`no_std` + `alloc`), swappable Keccak permutation, checked against the specification's known answer |
| `crates/signer` | `quazar-signer`: wallet policy: BIP-39 seed, per-account keys, domain-separated tx/message signing, fault checks (`no_std`) |
| `crates/lean-cli` | `quazar-lean` host CLI (public key, sign, verify, ERC-1271 message digest) for tools and tests |
| `crates/c12` | `quazar-c12`: the earlier SPHINCS- C12 scheme (no longer used to sign); its `hash` module (Keccak sponge, `Permutation`) is the hashing layer of every crate |
| `contracts/` | Foundry: `LeanSphincs.sol` verifier, `QuazarAccount.yul` (EIP-8141 account), `QuazarFactory.sol` |
| `crates/keccak-fast` | the CPU's Keccak-f[1600] kernel for the Baochip (RISC-V assembly, bit-interleaved) |
| `firmware/dabao-app-quazar` | the Xous app on the device: protocol, transaction decoder, screens, PIN and recovery flows, the hashing pool (CPU + engine + BIO cores), the tripwire ([firmware README](firmware/dabao-app-quazar/README.md)) |
| `firmware/bio` | BIO core programs (the Keccak worker's generator, display and button engines, self-test cores) |
| `companion/` | the wallet website, the Chrome extension and their shared core (no keys: it builds transactions, the device signs) |
| `benchmarking/` | standalone Keccak benchmark firmware: 14.3 µs per permutation on the CPU, the engine and four BIO cores |
| `tools/` | bridge + device window (`quazar_display.py`), device client, deploy, flash, boot1 audit / hardening, test scripts |
| `tools/m1-e2e.mjs` | Devnet end-to-end: deploy, leanSPHINCS-signed frame txs, rotation, ERC-1271 |

## quazar-lean-sphincs

leanSPHINCS = SLH-DSA (FIPS 205) on keccak256 and SHAKE256 with 18-byte hash values, WOTS+C
one-time signatures and a three-layer hypertree whose top tree the signer prunes, as specified in
[ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) (`formal/Scheme/Spec.lean`,
Lean 4, MIT OR Apache-2.0; commit f3b25a4):

| n | FORS | WOTS+C | layers | signatures / key | PK | signature | verify | verify gas |
|---|---|---|---|---|---|---|---|---|
| 18 | 16 trees × height 10 | 36 chains of 16, digit sum 340 | 5 / 5 / 18 (top pruned to 2^10 leaves) | 340,000 | 36 B | 5,646 B | 829 permutations, constant | ~82k (verifier) |

```rust
use quazar_lean_sphincs::{message_of, verify, Ctx, SigningKey, SoftKeccak};

let mut ctx = Ctx::new(SoftKeccak);              // or a hardware Permutation
let sk = SigningKey::new(&mut ctx, &sk_seed);    // builds and keeps the top tree (~565k permutations)
let pk = sk.public_key();                         // pk.seed_word(), pk.root_word() -> bytes32
let sig = sk.sign(&mut ctx, &message_of(&sig_hash)).unwrap();  // deterministic, ~77k permutations, 36-byte message
assert!(verify(&mut ctx, &pk, &message_of(&sig_hash), &sig[..]));
```

- **Checked against the specification:** the known answer of the spec's own tests (seed
  `80 81 .. 9f`: public key, key-generation intermediates, randomizer, and the whole 5,646-byte
  signature) is reproduced byte for byte, with the highest top leaf and a flipped root bit also
  checked: `cargo test -p quazar-lean-sphincs`.
- **On-chain compatible:** `LeanSphincsVerifier.verify(bytes32 P, bytes32 root, bytes32 m0,
  bytes32 m1, bytes sig)` (the spec's generated verifier) accepts the same signatures (Foundry
  tests use the crate's vectors, including the known answer, and flip every value of a signature).
- **Hardware hook:** all hashing goes through `Permutation::permute(&mut [u64; 25])`, the one
  operation the Baochip-1x combohash SHA3 mode provides; independent hashes go in pairs
  through `permute_many_lanes` / `chains`, so the CPU, the engine and three BIO cores work together (about 2.8 s at 700 MHz, 2.4 s overclocked
  per signature on the board; the account's top tree, about 15 s, is built while the device boots or when the app
  switches account; the fourth BIO core watches the tripwire). `benchmarking/` holds the firmware that reached
  14.3 us per permutation with the CPU, the engine and four BIO cores hashing at once.
- **Fault checks** (in `quazar-signer`): every signature is verified with the signing engine
  and again on the CPU. Signatures are made once, not twice: the "grafting trees" attack (a
  glitch off the signing path gives a valid signature that makes a one-time key sign two
  values; a test in `crates/signer` shows such a signature verifying) is not caught, to halve
  the signing time.
- **Stateless:** 340,000 signatures per key (the standard profile), so the wallet keeps no
  signature counter and has no per-key budget; rotating the key starts a fresh budget.

The known answer in `crates/lean-sphincs/tests/vectors/` is extracted from the spec repository's tests (see
`NOTICE.md` there).

**Status:** research prototype, unaudited. leanSPHINCS is a proposal, not a NIST parameter set, and its specification is under audit and may change.
