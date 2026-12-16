# Quazar

**A post-quantum Ethereum hardware wallet on open silicon.** Quazar runs on the Baochip-1x (Dabao board): the chip
makes and seals the seed, shows every transaction on its own screen, and signs with **leanSPHINCS**, a hash-based
signature that a quantum computer can't break. The account is an **EIP-8141 smart account** whose VERIFY frame checks
that signature on chain. The chip's CPU, its SHA3 engine and three of its BIO cores share the signing work, and the
fourth BIO core runs a **tripwire** that locks the device the moment its tamper wire is cut.

**Demo video: <https://youtu.be/KDN00G__g6E>** · **[Setup](#setup)** (one command with Claude Code: `/setup`) ·
**[Walkthrough](walkthrough.md)** (every step explained) ·
**[Benchmarks](benchmarking/README.md)** (14.3 µs per Keccak permutation) · [Hardware security](HARDWARE_SECURITY.md) ·
[Plan and milestones](PLAN.md)

## Contents

- [What it does](#what-it-does)
- [The tripwire](#the-tripwire)
- [Hardware usage: every part of the Baochip we use](#hardware-usage-every-part-of-the-baochip-we-use)
- [Why open silicon](#why-open-silicon)
- [Signing while you approve](#signing-while-you-approve)
- [How we made signing fast](#how-we-made-signing-fast)
- [Benchmarks](#benchmarks)
- [Why the wallet is slower than the benchmark firmware](#why-the-wallet-is-slower-than-the-benchmark-firmware)
- [How the work progressed: SPHINCS- C12 to leanSPHINCS](#how-the-work-progressed-sphincs--c12-to-leansphincs)
- [Setup](#setup)
  - [With Claude Code (the setup skill)](#with-claude-code-the-setup-skill)
  - [By hand](#by-hand)
  - [Board or emulator](#board-or-emulator)
  - [Virtual display or the real one](#virtual-display-or-the-real-one)
  - [Clock](#clock)
  - [Clear signing](#clear-signing)
  - [Extension and demo dApp](#extension-and-demo-dapp)
  - [Tests](#tests)
- [Commands](#commands)
- [Layout](#layout)
- [quazar-lean-sphincs](#quazar-lean-sphincs)
- [Future work](#future-work)
- [Status](#status)

## What it does

- **The seed never leaves the chip.** It comes from the chip's TRNG, is kept AES-wrapped under the keystore's
  master key, and is backed up as 24 BIP-39 words shown only on the device.
- **The device decides what it signs.** It decodes each EIP-8141 frame transaction itself (up to 8 calls, each on
  its own review page), computes the hash it signs, and shows contract calls in words through signed ERC-7730
  descriptors (*Contract: DemoBoard, Function: post(string), Note: …*). Anything it can't read is marked BLIND.
- **Approval and PIN on the device**: two physical buttons on an ST7789 screen driven by the chip, and an 8-bit PIN
  whose every attempt advances a one-way counter first (5 wrong in a row lock signing).
- **Post-quantum on chain**: leanSPHINCS signatures (5,646 bytes) verified by the account's VERIFY frame for about
  91k gas, the same for every signature.
- **Everything a wallet needs**: up to 8 accounts from one seed, sends and batches, ERC-20 tokens, **protocol-native
  gas sponsorship** (EIP-8141 frames: another account pays the gas, no relayer), multisig, key rotation,
  personal_sign / EIP-712 / Sign-In with Ethereum (ERC-1271), a companion website, a Chrome extension (EIP-1193,
  EIP-6963, EIP-5792 batches) and a demo dApp, on a local Hegota devnet.

## The tripwire

A wire runs from header pin 4 (PC11) to pin 5 (PC10) of the Dabao. **A BIO core watches it on its own**, as custom
I/O (`firmware/dabao-app-quazar/src/biowire.rs`, hand-written BIO assembly):

- It sends a **random, never-repeating signal** on PC11: a xorshift32 stream seeded from the chip's TRNG at every
  start, **about a million bits a second**, and reads every bit back on PC10 about a microsecond later.
- **One wrong bit latches** a flag inside the core that nothing clears. A cut wire, a pin held high or low, a short,
  a loose contact or a signal that comes back different all fail a bit. If the core's reports ever stop, that
  counts as a trip too.
- **Cutting the wire and closing the circuit again does nothing.** The circuit is checked about a million times a
  second, so any break longer than about a microsecond, as when someone cuts, splices or re-solders it, fails a bit,
  and the latch holds. Putting the wire back changes nothing.
- **The lock is real:** the device burns its PIN attempts on the chip's one-way counter (the same lock as five
  wrong PINs, so it survives a restart and a reflash), stops any signature in progress, shows LOCKED and refuses
  every command except the version, the security report, the tripwire status, the PIN reset and erase. Only the PIN
  reset with the 24 recovery words unlocks it, and only while the wire reads right.
- **Always on:** no setting, nothing to arm or disarm. Because a BIO core does the checking, it keeps watching while
  the CPU is busy signing.

Tested on the board: with the jumper in, the core reports the wire reading right; pulling it tripped the device
(PIN tries 0, every command refused); putting it back and restarting left it locked.

**Proof of concept for now:** on a bare development board there is no enclosure, so anyone holding the board can
bridge pin 4 to pin 5 before cutting the loop, and tampering can't be prevented on this build. The tripwire is meant
for a 3D-printed case with the wire running through it, where reaching the pins means cutting the wire first (see
[Future work](#future-work)).

## Hardware usage: every part of the Baochip we use

| Part | How Quazar uses it |
|---|---|
| **BIO cores** (4 × PicoRV32, 700 MHz, next to the CPU) | **All four work.** One runs the **tripwire** as custom I/O (drives PC11, samples PC10, latches a fault, reports through FIFO3). Three run **hand-written assembly Keccak-f[1600]** (bit-interleaved, lane complementing, about 107 µs a permutation, whole hash chains on the core), claimed for each signature and fed by the CPU through their FIFOs with event bits for turns. The firmware also has BIO **display and button engines** (SPI clocked by a core; 1 ms button sampling with debounce), checked on the board by two more BIO cores acting as a logic analyser and a button presser; the real ST7789 stays blank with the display engine, so the panel build draws through SPI2. Every hand-written BIO program is checked against the BIO decoder's errata. |
| **combohash engine** (SHA3 mode) | A bare Keccak-f[1600] permutation (81 µs), run alongside the CPU and the BIO cores; for hash chains it restarts in place, rewriting only four lanes per step. |
| **CPU** (VexRiscv RISC-V, 350 MHz) | Hand-scheduled RISC-V assembly Keccak (58 µs, bit-interleaved so a 64-bit rotation is two 32-bit ones), checked against the software Keccak at start; runs the scheduler that feeds the engine and the BIO cores; re-verifies every signature with the software Keccak. |
| **TRNG** | The wallet seed, and a fresh seed for the tripwire's signal at every start. |
| **Keystore** | The seed is stored only AES-KWP-wrapped under a master key derived inside the chip; the blob is useless off this chip, and stops unwrapping if the chip's lifecycle changes. |
| **One-way counters** | Each PIN attempt advances one before the PIN is compared (cutting the power can't hide a wrong guess); the tripwire's lock burns them. |
| **Glitch sensors and lifecycle counters** | The firmware reads `POSSIBLE_ATTACKS`, developer mode, paranoid mode and PQ-boot from boot-owned counters, shows alarms in red on the home screen and in the companion. |
| **Secure boot** | boot0 → boot1 → loader → kernel, each signed (ed25519 plus SLH-DSA on the loader and kernel); `make audit` checks boot0/boot1 against Baochip's published hashes; `make harden` sets paranoid mode or post-quantum boot (irreversible). |
| **MMU / Xous** | The wallet is a Xous app in its own process; the bridge, keystore, USB, BIO and timer services are separate processes. |
| **uDMA SPI2 and GPIO** | The 240×280 ST7789 screen (frames rendered on the chip with a 16-colour palette, only changed rows sent), the two buttons, and **PROG** as a second Approve. |
| **USB** | HID to the laptop's bridge (the companion never holds a key). |
| **PLL** | Default 700 MHz; an optional 800 MHz overclock build (`OVERCLOCK=1`). |
| **IRIS** | The die can be inspected through its back with infrared light and compared with the published layout ([walkthrough 10](walkthrough.md#10-verify-your-device)). |

## Why open silicon

A hardware wallet is only as trustworthy as the silicon under it. On a closed secure element nobody outside the
vendor can see how the random number generator makes keys, where the seed is stored, or whether anything else is on
the die: you take it on faith. The Baochip-1x is different:

- **Open RTL** for everything that touches the wallet's secrets: the CPU, the TRNG, the keystore, the hash engine,
  the BIO cores, the one-way counters.
- **Inspectable die:** IRIS (infrared imaging through the back of the die) shows its layout without opening it, to
  compare with the published one and spot added circuitry or a swapped die.
- **Checkable boot code:** reproducible boot0/boot1 builds with published hashes (`make audit`).
- **A device that reports on itself:** developer mode, glitch alarms and boot settings come from counters only the
  boot code can move, and Quazar shows them.

Trust comes from verification instead of a vendor's promise. For a wallet meant to keep funds safe for decades,
including against quantum computers, that matters as much as the signature scheme.

## Signing while you approve

The device **starts signing the moment a request arrives**, in the background, while the review pages, the approval
screen and the PIN entry are on the screen. Reading the transaction and pressing the PIN is signing time too, so the
signature is usually ready by the time you finish. This means that from a user perspective the signing is almost always instantaneous.

- **Nothing leaves before Approve and the right PIN.** The finished signature stays on the device until both.
- **A Reject, the 60-second timeout or a wrong PIN cancels it:** the signer stops almost at once (a cancel flag
  the hashing loop checks), the signature buffer is wiped, and the device answers *rejected*; a wrong PIN also uses
  one of the 5 tries.
- **Keys are built ahead**, so no signature waits for one: an account's signing key (its top tree, 565,000 Keccak
  permutations) is built while the device boots (QUAZAR / *Booting…* with a progress bar), or on a KEY screen when
  the app switches to another account, about 15 s on the hashing hardware. It is kept only if its public key equals
  the one stored for the account.

## How we made signing fast

A leanSPHINCS signature is about 77,000 Keccak-f[1600] permutations. What gets it to about **2.8 s**:

- **A hashing scheduler** (`pool.rs`) hands batches of independent hashes to whichever unit is free: the CPU, the
  combohash engine and three BIO cores. A hash chain stays on the unit that starts it, so only its first block and
  its end move.
- **Hand-written assembly everywhere it counts:** the CPU kernel (58 µs instead of 70 µs for the `keccak` crate)
  and the BIO workers (about 107 µs instead of 492 µs for the earlier C worker), the latter written around the BIO
  decoder's errata.
- **A signer reshaped for batches:** WOTS chains of 8 keys at a time, whole tree levels, 24 counter and randomizer
  trials per batch, and the 16 FORS trees built 4 at a time with their secrets squeezed side by side, so only about
  250 permutations per signature still run one after another (there were 2,442).
- **Signing behind the approval and PIN screens**, and **keys built ahead** ([above](#signing-while-you-approve)).
- **A screen that stays out of the way:** the panel renders a frame only when the screen changes, and progress bars
  move in 5% steps.
- **Robust hardware handshakes:** a race-free FIFO handshake with the BIO cores, a per-unit deadline that hands a
  stalled unit's work to the others, and a heap sized for two cached keys (the bugs behind early hangs).
- **Optional overclock:** 800 MHz instead of 700 MHz takes a signature to about 2.4 s (a special case, out of the
  chip's normal range).

## Benchmarks

| | Per Keccak-f[1600] permutation | One leanSPHINCS signature (~77,000 permutations) |
|---|---|---|
| CPU, `keccak` crate | 70 µs | about 5.4 s of hashing |
| CPU, our assembly kernel | 58 µs | |
| combohash engine | 81 µs | |
| one BIO core, our assembly | about 107 µs | |
| **[Benchmark firmware](benchmarking/README.md)**: CPU + engine + **four** BIO cores on hash chains only | **14.3 µs** | **about 1.1 s of hashing** |
| **The wallet**, 700 MHz (default): CPU + engine + three BIO cores, panel build | | **about 2.8 s** (2.75-2.82 s; up to 3.7 s while the PIN is still being entered) |
| The wallet, overclocked to 800 MHz (special case) | CPU 52.6 µs, engine 72.8 µs | about 2.4 s (2.32-2.44 s) |

Verification costs a constant 829 permutations on the device and about 91k gas on chain (the verifier alone ~82k).
The [benchmarking README](benchmarking/README.md) has the full comparison with SPHINCS- C12, the earlier leanSPHINCS
and ML-DSA-87.

## Why the wallet is slower than the benchmark firmware

The benchmark measures pure hashing in ideal conditions. A real signature on a working wallet isn't that:

- **Three BIO cores, not four:** the fourth one runs the tripwire.
- **The screen and buttons share the CPU:** the panel is drawn over SPI2 by the CPU, the buttons are polled by the
  CPU every 15 ms, and USB and the companion's requests are served while it signs. The CPU is also the busiest
  hashing unit and the one that feeds all the others.
- **Not all of it is hash chains:** the benchmark fed 16-step chains that a BIO core keeps to itself. About half of a
  signature is single blocks (FORS leaves and tree levels, counter and randomizer searches), where the CPU has to
  load every block into a BIO core and read every result back.
- **Small batches and tails:** a signature is about a thousand batches; the top levels of the trees are small, and
  each batch waits for its slowest unit.
- **Work outside hashing:** the remaining serial permutations, the message hash, verifying the signature with the
  signing units and again with the CPU's software Keccak (829 permutations), building the blocks and the 5,646-byte
  signature, and claiming the BIO cores.

Measured on the board, about 2.0-2.2 s of the 2.8 s is in the hashing batches.

## How the work progressed: SPHINCS- C12 to leanSPHINCS

| | SPHINCS- C12 (first version) | leanSPHINCS, earlier parameters (n = 16) | **leanSPHINCS, current (n = 18)** |
|---|---|---|---|
| Public key / signature | two 16-byte values / 6,512 B | 32 B / 7,740 B | **36 B / 5,646 B** |
| Hashing per signing pass | about 36,600 keccak256 calls | about 245,000 permutations | **about 77,000 permutations** |
| Signing on the Baochip | 4.16 s (signed twice and compared, engine + CPU pairs) | 25.5 s (signed twice, engine + CPU pairs) | about 6 s (once, engine + CPU pairs), then **2.8 s** with the pool (2.4 s overclocked) |
| On-chain verification | 235k-276k gas | about 137k gas per VERIFY frame | **about 91k gas per VERIFY frame** |

1. **SPHINCS- C12** (`crates/c12`) got the wallet working end to end: a SPHINCS+ variant on keccak256, verified on
   chain, hashed by the combohash engine and the CPU in pairs, with per-key signature counters on the one-way counters.
2. **leanSPHINCS** (the scheme specified for Ethereum in
   [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs)) replaced it: stateless (no counters to roll
   back), checked byte for byte against the specification's known answer, and verified on chain by the spec's own
   generated verifier. The first parameter set signed slowly (245,000 permutations a pass).
3. **The current leanSPHINCS** (n = 18) cut a signature to 77,000 permutations, 5,646 bytes and 91k gas. We then
   signed once instead of twice, moved the hashing onto every unit of the chip at once, and reshaped the signer for
   batches: from about 6 s to 2.8 s.

## Setup

Everything runs through `make` (`make help` lists every command). The [walkthrough](walkthrough.md) explains every
step, on the emulator or the board, and which cryptography runs on which part of the Baochip.

### With Claude Code (the setup skill)

Open this folder in Claude Code and ask Claude to **run `/setup`**. It checks the tools, starts the devnet (or reuses
a running one) and deploys the contracts, asks you to confirm the tripwire jumper is in, builds and flashes the
firmware to the Dabao (hold PROG while plugging it in when it asks), then starts the bridge, the device window and the
wallet website. It picks the real display when the panel is wired (or you ask for the board's own screen) and the
virtual display otherwise. When it's done, open http://localhost:5173 and set the wallet up on the device (a new
wallet or a restore, then the signing PIN). `/setup emu` does the same on the emulator; `/setup fresh` starts a new
chain. (The skill is in [`.claude/skills/setup/`](.claude/skills/setup/SKILL.md).)

### By hand

```bash
git clone --recursive https://github.com/SoarinSkySagar/quazar-wallet && cd quazar-wallet
make install      # Rust, Foundry, Node (+ what to run for Docker/Kurtosis), submodules, npm, venv, Xous toolchain
make devnet       # Hegota devnet + Dora explorer, contracts deployed, companion configured, clear-signing release made
make flash        # build + flash the Dabao (hold PROG while plugging it in); its screen opens
make web          # bridge + device window + wallet website (http://localhost:5173): create (or
                  # restore) the wallet on the device, then set its signing PIN
```

`make install` installs what needs no root (Rust via rustup, Foundry, Node via nvm) and prints the commands for the
rest (Docker, Kurtosis, the Dabao USB udev rule); `make doctor` checks. Ctrl+C stops everything a command started.

**Fit the tripwire before flashing:** a jumper wire from header pin 4 (PC11) to pin 5 (PC10). It's always on: a
device with a wallet whose wire is cut or missing locks itself ([The tripwire](#the-tripwire)).

### Board or emulator

- **The Dabao board:** `make flash`, then `make web` (above). A flash turns the bootloader's boot wait off, so a
  normal plug-in starts the wallet; to flash again, hold PROG while plugging the board in (or `make flash
  BOOTWAIT=on` once, then a plain replug is enough).
- **The emulator (no hardware):** `make web-emu` runs the same firmware in the Xous emulator, with the device window
  and the website (`make emu` without the website). The seed lives in a plain file and there's no hashing hardware,
  so it's for development and trying the wallet.

### Virtual display or the real one

- **Virtual display** (`SCREEN=virtual`, the default): the device screen and its Approve / Reject buttons are drawn in
  a window on the laptop. The firmware still renders every frame on the chip, but the laptop could fake the screen or
  a press, so this is for development only.
- **The real display** (`SCREEN=panel`): a 1.69" 240×280 ST7789 SPI panel and two push buttons wired to the board
  ([wiring](firmware/dabao-app-quazar/README.md), section "Wiring"). The chip draws the screen through its SPI2 and
  reads the buttons itself; the bridge runs without a window: `make flash SCREEN=panel`, then `make web SCREEN=panel`.

`SCREEN` applies to `firmware*`, `flash`, `boot`, `emu`, `web*` and `bridge`.

### Clock

The board runs at the chip's default 700 MHz (CPU 350 MHz). `OVERCLOCK=1` builds for 800 MHz (CPU 400 MHz, core
voltage 0.893 V), the vendor's overclock point: signing about 2.4 s instead of 2.8 s. It's a special case, out of the
chip's normal range; a restart from 800 MHz once left the board off USB until it was unplugged. Every time in these
docs is at 700 MHz unless it says otherwise.

### Clear signing

`make devnet` (through `make deploy`) compiles the ERC-7730 descriptors in `clear/` against the deployed contracts and
signs them with a release key it makes on first run (`tools/.release-seed`, kept local; its public half goes into the
firmware), so run it before building the firmware or the extension. To clear-sign your own contract, add its
descriptor to `clear/` and run `make deploy`.

### Extension and demo dApp

`make extension` (after `make devnet`: it bundles the clear-signing release), then load
`companion/apps/extension/dist` unpacked in Chrome; `make dapp` serves the demo dApp on http://localhost:5175
(Sign-In with Ethereum, contract calls in words, batches). After a later `make devnet` (a new chain, new addresses),
run `make extension` again and reload it in Chrome.

### Tests

`make test` (unit tests, no devnet), `make test-emu` (the whole wallet on a fresh emulator: send, reject, batches,
clear signing, messages + ERC-1271, sponsorship, key switch, multisig, the tripwire; the script answers the device
screens and refuses to run against a real board), `make e2e` (contracts with software keys), `make screens` (every
device screen as a PNG, no device needed).

## Commands

| Command | What |
|---|---|
| `make install` / `setup` / `doctor` | tools + project setup / project setup only / check the tools |
| `make devnet` / `devnet-down` / `devnet-info` / `devnet-logs` | the chain ([`devnet/`](devnet), SoarinSkySagar/hegota-devnet) |
| `make deploy` | deploy missing contracts to the running devnet, write `companion/packages/core/src/devnet.json`, make the clear-signing release |
| `make firmware` / `firmware-emu` / `firmware-device` | build the Xous app ([`xous-core/`](xous-core) submodule, btchip/xous-core `devcon8-workshop`) |
| `make flash` / `boot` | flash + start the Dabao / start a board in the bootloader; both then open its screen (`flash-only` doesn't) |
| `make web` / `web-emu` | bridge + device window + wallet website, for the board / on the emulator (`web-only`: website alone) |
| `make emu` / `emu-only` / `emu-reset` | emulator with its screen / emulator alone / forget the emulator's seed |
| `make bridge` / `bridge-emu` / `info` | device window + bridge (:7620 tools, :7630 browsers) / for `emu-only` / device info |
| `make extension` / `companion` / `dapp` | Chrome extension / typecheck + build the website and extension / the demo dApp |
| `make test` / `test-emu` / `e2e` / `screens` | unit tests / wallet end to end on the emulator / contracts end to end / screen PNGs |
| `make audit` / `harden` | boot1's read-only audit of the chip / its irreversible hardening switches (never by accident) |

## Layout

| Path | What |
|---|---|
| `firmware/dabao-app-quazar` | the Xous app on the device: protocol, transaction decoder, screens, PIN and recovery flows, the hashing pool (CPU + engine + BIO cores), the tripwire ([firmware README](firmware/dabao-app-quazar/README.md)) |
| `firmware/bio` | BIO core programs (the Keccak worker's generator, display and button engines, self-test cores) |
| `crates/lean-sphincs` | `quazar-lean-sphincs`: leanSPHINCS signer + verifier (`no_std` + `alloc`), swappable Keccak permutation, checked against the specification's known answer |
| `crates/signer` | `quazar-signer`: wallet policy: BIP-39 seed, per-account keys, domain-separated tx/message signing, fault checks (`no_std`) |
| `crates/keccak-fast` | the CPU's Keccak-f[1600] kernel for the Baochip (RISC-V assembly, bit-interleaved) |
| `crates/lean-cli` | `quazar-lean` host CLI (public key, sign, verify, ERC-1271 message digest) for tools and tests |
| `crates/c12` | `quazar-c12`: the earlier SPHINCS- C12 scheme (no longer used to sign); its `hash` module (Keccak sponge, `Permutation`) is the hashing layer of every crate |
| `contracts/` | Foundry: `LeanSphincs.sol` verifier, `QuazarAccount.yul` (EIP-8141 account), `QuazarFactory.sol`, multisig |
| `companion/` | the wallet website, the Chrome extension, the demo dApp and their shared core (no keys: it builds transactions, the device signs) |
| `clear/` | ERC-7730 descriptors compiled into the signed clear-signing release (`tools/clear-release.mjs`) |
| `benchmarking/` | standalone Keccak benchmark firmware: 14.3 µs per permutation on the CPU, the engine and four BIO cores |
| `tools/` | bridge + device window (`quazar_display.py`), device client, deploy, flash, boot1 audit / hardening, test scripts |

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
- **Hardware hook:** all hashing goes through `Permutation::permute(&mut [u64; 25])`, the one operation the Baochip-1x
  combohash SHA3 mode provides; independent hashes go in batches through `permute_many_lanes` / `chains`, so the
  firmware's scheduler can hand them to every unit of the chip.
- **Fault checks** (in `quazar-signer`): every signature is verified with the signing units and again with the CPU's
  software Keccak. Signatures are made once, not twice: the "grafting trees" attack (a glitch off the signing path
  gives a valid signature that makes a one-time key sign two values; a test in `crates/signer` shows such a signature
  verifying) is not caught, to halve the signing time.
- **Stateless:** 340,000 signatures per key (the standard profile), so the wallet keeps no signature counter and has
  no per-key budget; rotating the key starts a fresh budget.

The known answer in `crates/lean-sphincs/tests/vectors/` is extracted from the spec repository's tests (see
`NOTICE.md` there).

## Future work

- **A passphrase split between the companion and the device.** [@btchip](https://github.com/btchip) is working on
  dividing the wallet passphrase between the companion app and the device; when that work is made public, Quazar
  will use it.
- **A fingerprint scanner instead of the PIN:** stronger than an 8-bit PIN on two buttons, for every signature.
- **The tripwire in a 3D-printed enclosure:** the wire running through the case, so the device can't be opened
  without cutting it (today it is a proof of concept on a bare board).
- **More chains** beyond Ethereum.

## Status

Research prototype, unaudited, for devnet funds only. leanSPHINCS is a proposal, not a NIST parameter set, and its
specification is under audit and may change. The board runs developer-signed firmware (developer mode), as every
Quazar board does until a release is signed by Baochip ([walkthrough 10.2](walkthrough.md#102-developer-mode-and-why-every-quazar-board-is-in-it)).
