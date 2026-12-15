# Quazar walkthrough

From an empty machine to a working post-quantum hardware wallet. Each step gives the `make`
command to run, why it is needed, what it does, and what happens inside the wallet: which
cryptography runs where, and which Baochip hardware does the work.

There are two ways to run Quazar:

- **Emulator.** No hardware. The firmware runs on your laptop in the Xous emulator. Good for
  development and for trying the wallet.
- **Board.** The firmware runs on a Baochip-1x on the Dabao board. Signing uses the chip's
  hashing engine, its BIO cores, its true random number generator and its one-way counters, and a BIO core watches
  a tamper wire (the tripwire).

Both paths share the same chain, contracts and companion app. Read sections 1 and 2, do section 3, then section 4
(emulator) or section 5 (board), then section 6 to use the wallet.

> **The fastest way: ask Claude to run `/setup`.** In Claude Code, in this repository, `/setup`
> sets the wallet up for you: it checks the tools, starts the devnet (or reuses a running
> one) and deploys the contracts, builds and flashes the firmware to the Dabao (it tells you
> when to hold PROG and plug the board in, and checks the tripwire wire first), and starts the bridge, the device
> window and the wallet website. It stops when everything runs and the website waits for you to set the wallet up
> on the device (a new wallet or a restore, then the signing PIN). `/setup emu` uses the emulator instead of a board; `/setup
> fresh` starts a new chain. The rest of this guide explains each of those steps by hand.

> Devnet only. Quazar is a research wallet: the leanSPHINCS signature scheme is unaudited, the
> default virtual display is a development stand-in (the real panel build, `SCREEN=panel`, works), and the board runs developer-signed firmware
> (see [Security model](#9-security-model-and-current-limits)). Don't use it with real
> funds. How the wallet uses the Baochip's hardware for security, in one place:
> [HARDWARE_SECURITY.md](HARDWARE_SECURITY.md).

---

## Contents

1. [The chain: hegota-devnet](#1-the-chain-hegota-devnet)
2. [How Quazar fits together](#2-how-quazar-fits-together)
3. [Common setup (both paths)](#3-common-setup-both-paths)
4. [Path A: the emulator](#4-path-a-the-emulator)
5. [Path B: the Dabao board](#5-path-b-the-dabao-board)
6. [Using the wallet](#6-using-the-wallet)
7. [The Chrome extension and dApps](#7-the-chrome-extension-and-dapps)
8. [Testing](#8-testing)
9. [Security model and current limits](#9-security-model-and-current-limits)
10. [Verify your device](#10-verify-your-device)
11. [Troubleshooting](#11-troubleshooting)
12. [Reference](#12-reference)

---

## 1. The chain: hegota-devnet

Quazar accounts are **EIP-8141 frame-transaction accounts**. EIP-8141 is a proposed
Ethereum upgrade (part of the "Hegota" fork) that lets an account decide in its own code
how a transaction is authorised. That is what makes a post-quantum wallet possible: the
account's code checks a hash-based signature instead of ECDSA. No public network has
EIP-8141 yet, so Quazar runs on a local devnet:
**[SoarinSkySagar/hegota-devnet](https://github.com/SoarinSkySagar/hegota-devnet)**.

That repo starts a one-node Ethereum network in Docker through
[Kurtosis](https://docs.kurtosis.com/):

| Service | What it is | Why |
|---|---|---|
| **ethrex** (`bogota-devnet-2`) | execution client with EIP-8141 frame transactions from genesis | runs the chain and the frame-tx mempool |
| **lighthouse** | consensus client | produces blocks (one every 12 s) |
| **Dora** | block explorer | shows frame txs with their frames and signatures |

The chain ID is **3151908**. Accounts pre-funded with devnet ETH come from the well-known
ethereum-package mnemonic, so their keys are public on purpose: never use them anywhere else.

### Starting it

In this repo the devnet is the `devnet/` submodule (pinned to a tested commit). One
command starts it, deploys Quazar's contracts and points the companion app at it:

```bash
make devnet
```

Under the hood:

1. `make devnet-up` runs `devnet/devnet.sh up` with
   `EL_EXTRA_PARAMS="--mempool.max-verify-gas=300000"`. It (re)creates the Kurtosis enclave
   `hegota-devnet` and writes the endpoints and 21 funded keys to `devnet/funded.json`.
2. `make contracts` compiles the contracts (`forge build`).
3. `make deploy` deploys any contract that isn't already on this chain and writes the RPC
   URL, explorer URL and addresses to `companion/packages/core/src/devnet.json`.
4. `make devnet-info` prints the RPC URL, explorer URL and funded key.

**Why `max-verify-gas=300000`.** The public mempool only simulates a limited amount of gas
for a transaction's validation frames (the EIP default is 100,000). Checking one Quazar
signature in a VERIFY frame costs about 137k gas, so the devnet raises the budget to
300,000. The budget is the **sum** over all VERIFY frames of a transaction. That matters for
gas sponsorship ([6.6](#66-gas-sponsorship-someone-else-pays)).

Other devnet commands:

```bash
make devnet-info      # endpoints, chain id, funded key
make devnet-logs      # follow ethrex's log (S=cl, S=vc or S=dora for the others)
make devnet-down      # stop it and delete its data
```

`make devnet` restarts the chain from scratch every time, which wipes it. Contracts and
accounts are gone afterwards and get redeployed. To redeploy onto a chain that is already
running, use `make deploy` on its own.

Using the devnet repo on its own, outside Quazar:

```bash
git clone --recursive https://github.com/SoarinSkySagar/hegota-devnet && cd hegota-devnet
EL_EXTRA_PARAMS="--mempool.max-verify-gas=300000" ./devnet.sh up
./devnet.sh info
```

The `make` commands do exactly this inside `devnet/`. Its README covers the other options:
the ERC-8421 alternative mempool (`--alt-mempool`) and the `frame-tx` demo sender.

---

## 2. How Quazar fits together

```mermaid
flowchart LR
  subgraph laptop[Your laptop]
    W[Wallet website / Chrome extension<br/>builds transactions, no keys]
    B[Bridge: quazar_display.py<br/>USB or TCP to the device,<br/>virtual display window]
  end
  subgraph dev[Quazar device: Dabao or emulator]
    F[Firmware: Xous app<br/>decodes, shows, signs]
    K[(Seed in keystore<br/>one-way counters)]
  end
  C[(Hegota devnet<br/>QuazarAccount + LeanSphincsVerifier)]
  W -- HTTP :7630 --> B
  B -- USB HID / TCP :7610 --> F
  F --- K
  W -- JSON-RPC --> C
```

- The **device** holds the only secret, a seed made from the chip's random number
  generator. It derives one key per account, decodes every transaction itself, shows it on
  its screen and signs only after you approve on the device.
- The **bridge** carries requests between the browser and the device: browsers can't
  open USB devices, and the emulator speaks TCP. For now it also draws the device's screen
  in a window and passes your Approve / Reject presses back (the *virtual display*; with `SCREEN=panel` the screen and buttons are on the board instead and the bridge opens no window).
- The **companion** (website or Chrome extension) reads the chain, builds transactions,
  sends them to the device to be signed and broadcasts them. It never has a key.
- On chain, each wallet account is a **QuazarAccount** contract. Its VERIFY frame checks the
  device's signature with the shared **LeanSphincsVerifier** and approves the transaction.

### Cryptography: what runs where

| What | Scheme | Runs on | Why |
|---|---|---|---|
| Seed entropy (32 bytes) | hardware random numbers | Baochip **TRNG** | the only secret; made on the chip, never leaves it |
| Seed storage | AES-KWP wrapped under the chip's master key, keystore slots 302/303 | Baochip **keystore** | the stored blob is useless off this chip, and stops unwrapping if the chip's lifecycle changes |
| Seed to mnemonic to seed bytes | BIP-39 (24 words), PBKDF2-HMAC-SHA512 | main CPU | standard derivation, so a backup format exists later |
| Per-key secrets | HMAC-SHA512, label `quazar/leansphincs/v1`, per (account, key generation) | main CPU | 8 accounts × 4 keys from one seed |
| Transaction signature | **leanSPHINCS** (hash-based, post-quantum), about 77,000 Keccak permutations per signature | **CPU, combohash engine and three BIO cores together** (the hashing pool) | quantum-safe, and cheap enough to verify on chain |
| Fault checks | each signature verified by the signing units, then **verified again with the CPU's software Keccak** (signed once, not twice); a key built on the hardware units is kept only if it matches the stored public key | pool + CPU | a glitched or faulty unit can't release a signature the honest key doesn't accept |
| Chip lifecycle | developer mode, paranoid mode, PQ-boot, glitch alarms | Baochip **one-way counters** (boot-owned) | shown on the device and in the companion ([10](#10-verify-your-device)) |
| Keccak-f[1600] permutation | the core of every leanSPHINCS hash | the CPU (assembly kernel), the combohash engine (SHA3 mode) and three **BIO cores**, sharing batches of independent hashes | about 2.8 s per signature instead of about 6 s on the engine and CPU alone |
| Tamper detection (tripwire) | a random signal sent on PC11 and checked bit by bit on PC10, through a wire | the fourth **BIO core** | opening the case (cutting the wire) locks the device, even while the CPU is busy |
| Signing PIN attempts | counted before each check | Baochip **one-way counter** 232 | cutting the power can't hide a wrong guess |
| Transaction hash the device signs | keccak256 of the EIP-8141 sig-hash preimage | main CPU | the device computes it from the tx it decoded, not from a hash the laptop sends |
| Message signatures | `keccak256(0x19 0x51 ‖ chainId ‖ account ‖ hash)` over EIP-191 / EIP-712 | main CPU + engine | ERC-1271 checks; can never be confused with a transaction |
| On-chain check | leanSPHINCS verification with the `KECCAK256` opcode | EVM (LeanSphincsVerifier) | about 91k gas per VERIFY frame, the same for every signature |

**leanSPHINCS** is SLH-DSA (NIST's stateless hash-based signature, FIPS 205) on keccak256
and SHAKE256 with 18-byte hashes, with WOTS+C one-time keys and a three-layer hypertree
(heights 5, 5, 18, the top tree pruned to 2^10 leaves), as specified for Ethereum in
[ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs).
Signatures are 5,646 bytes and verify in a constant 829 Keccak permutations. Its security
rests only on the hash function, which is why it is considered safe against quantum
computers. It is **stateless**: a key allows 340,000 signatures (years of continuous signing at the
board's speed, far beyond what a wallet signs), so the device keeps no signature counter and shows no budget;
rotating to the next key starts a fresh allowance.

**The Baochip's hardware, used for real:**

- **combohash engine.** Its SHA3 mode is a bare Keccak-f[1600] permutation (absorbing and
  padding stay in software). On its own it is slightly slower than the CPU (81 µs against
  70 µs per permutation). The gain comes from running it *alongside* the CPU and the BIO cores: the signer hands
  out batches of independent hashes (whole WOTS chains, tree levels, search trials) to whichever unit is free
  (`pool.rs`). A leanSPHINCS signature (~77,000 permutations) takes about **2.8 s** on the board at the chip's default 700 MHz
  (about 2.4 s overclocked to 800 MHz, see [5.2](#52-flash-the-firmware)). Building an
  account's top tree (565,000 permutations) takes about 15 s, once per account per restart, and happens ahead: on
  the boot screen for the current account, on a KEY screen when the app switches to another, so no first signature
  waits for it. `benchmarking/` runs the CPU, the engine and four BIO cores on hash chains alone at 14.3 µs per
  permutation.
- **TRNG:** the seed's entropy.
- **One-way counters:** hardware counters that can only go up. The PIN-attempt counter
  advances before each PIN check, so cutting the power can't hide a wrong guess.
- **BIO cores.** The Baochip has four small PicoRV32 cores (700 MHz) next to the CPU that
  drive pins directly, with cycle-exact timing, 8-deep FIFOs to the CPU and their own clock
  dividers. Quazar uses all four:
  - **Tripwire (custom I/O, `biowire.rs`):** one core sends a random, never-repeating signal (seeded from the TRNG
    at every start) on PC11, about a million bits a second, and reads each bit back on PC10 through the wire that
    joins them. One wrong bit (a cut, a held or shorted pin, a different signal) latches in the core and the device
    locks ([6.9](#69-the-tripwire)). It runs on its own, whatever the CPU is doing. Hand-written assembly, checked
    against the BIO decoder's errata.
  - **Keccak workers (`biopool.rs`, three cores):** hand-written assembly Keccak-f[1600] (bit-interleaved, about
    107 µs a permutation, `firmware/bio/keccak-asm/gen_bio.py`) that runs whole hash chains on the core; the signer's
    pool feeds them with the CPU and the engine.
  - **Display and button engines** (`firmware/bio`, C): the screen's SPI and the two buttons driven by BIO cores. The
    real ST7789 stays blank with them, so the panel build draws through the chip's SPI2 instead; with
    `--features bio-selftest`, `make bio-test` still checks both engines on the board against two BIO test cores (a
    logic analyser on the SPI pins and a button presser).
- **Keystore key wrap:** the seed is stored wrapped (AES-KWP) under a master key that the
  keystore derives inside the chip and never hands out ([10.4](#104-the-seed-is-bound-to-the-chip)).

---

## 3. Common setup (both paths)

### 3.1 Get the code

```bash
git clone --recursive https://github.com/SoarinSkySagar/quazar-wallet
cd quazar-wallet
make help        # every command, grouped
```

`--recursive` also fetches the three submodules, each pinned to a tested commit:

| Submodule | What | Why it's here |
|---|---|---|
| `xous-core/` | btchip/xous-core, branch `devcon8-workshop` | the Xous OS that runs on the Baochip, its drivers (USB, keystore, combohash, BIO) and the build tool that makes flashable images; the firmware links against it |
| `devnet/` | SoarinSkySagar/hegota-devnet | the chain (section 1) |
| `contracts/lib/forge-std` | Foundry's standard library | contract tests |

### 3.2 Install everything

```bash
make install
```

1. **Tools** (`tools/install.sh`). It installs only what's missing and needs no root:
   Rust (rustup), Foundry (`forge`, `cast`) and Node.js 22 (nvm). For things that need root,
   it prints the command for your system: Python 3 with venv, Docker, Kurtosis, and on Linux
   a udev rule that lets your user open the Dabao's USB device.
2. **`make setup`:**
   - `make submodules` fetches the submodules, plus upstream xous-core's tags, because the
     image signer stamps a version from `git describe`.
   - `make deps` installs the npm packages (companion, tools) and creates a Python venv
     (`tools/.venv`) with `hidapi` (USB) and `pygame` (the device window).
   - `make toolchain` installs the Rust target and toolchain that compile for Xous on the
     Baochip (`cargo xtask install-toolkit`).
3. **`make doctor`** lists what's installed and what's missing.

Run whatever root commands `make install` printed, open a new terminal so the new tools are
on your `PATH`, and run `make doctor` until everything says `ok`.

### 3.3 Start the chain

```bash
make devnet
```

See [section 1](#1-the-chain-hegota-devnet). Keep it running. The first start downloads
the client images and takes a few minutes. Open the explorer URL that
`make devnet-info` prints to watch blocks and transactions.

The three contracts it deploys:

| Contract | What it does |
|---|---|
| `LeanSphincsVerifier` | verifies a leanSPHINCS signature: `verify(pkSeed, pkRoot, message, sig)`; one shared copy |
| `QuazarFactory` | creates QuazarAccounts at addresses that depend only on the public key (CREATE2), so an account's address is known before it exists |
| `QuazarMultisigFactory` | creates M-of-N multisig wallets |
| `TestToken` (three copies: tUSD, tBTC, tDAI) | a minimal ERC-20 with an open `mint`, so the devnet has tokens to list and send; `make deploy` deploys them and writes them to `devnet.json` |

The account contract itself, `QuazarAccount`, is written in Yul. Solidity can't emit the
new EIP-8141 opcodes (`APPROVE`, `TXPARAM`, `FRAMEPARAM`, `SIGPARAM`, `SIGDATACOPY`).

---

## 4. Path A: the emulator

**What it is.** `cargo xtask dabao-emu` runs Xous in *hosted mode*: the kernel and system
services run as processes on your laptop, and the Quazar app is compiled for your CPU instead
of the Baochip's. The app code is the same as on the board. The differences:

- **No Baochip hardware.** No combohash engine, BIO cores, TRNG or one-way counters. The
  signer falls back to software Keccak on your CPU (well under a second per signature on a laptop
  instead of about 2.8 s on the board).
- **Plain file state.** The seed and counters live in a plain file,
  `firmware/dabao-app-quazar/target/quazar-state.bin`. It is not secret and not one-way.
- **TCP instead of USB.** The device listens on TCP 127.0.0.1:7610.
- **A stand-in tripwire.** The emulator's wire always reads right, unless a file
  `<state>.tripwire-cut` exists (the end-to-end test cuts it that way).

### 4.1 Run it

```bash
make web-emu
```

This builds the emulator firmware (`make firmware-emu`) and starts, in one terminal:

1. the **emulator** (log: `firmware/dabao-app-quazar/target/emu.log`). A fresh state file has
   no wallet: the app waits for *Create a new wallet* (or a restore) in the website, then saves
   the seed in the state file and derives Account 1's key.
2. the **bridge with the device window**. It connects to the emulator on :7610 and shows
   the device's screen, which the firmware draws itself (see 4.2).
3. the **wallet website** on **http://localhost:5173**.

Ctrl+C stops all three. Other ways to run it:

```bash
make emu         # emulator + device window + bridge, no website (e.g. for the Chrome extension)
make emu-only    # the emulator alone (then `make bridge-emu` in another terminal)
make emu-reset   # forget the emulator's seed: the next start is a brand new device
```

Then go to [Using the wallet](#6-using-the-wallet).

### 4.2 The device screen (virtual display)

The window shows exactly what the firmware draws. The Quazar app renders a **240×280
colour frame** with `embedded-graphics`, the whole glass of the 1.69″ ST7789 panel. Amounts and counters use seven-segment digits. When the frame changes, the chip sends
only the changed rows, run-length encoded with a 16-colour palette (a full frame is about
3–4.5 KB). The window only turns palette indices into pixels.

The two buttons under the screen (or the Left / Right arrow keys, or 0 / 1) stand in for
the board's two physical buttons. On an approval they are Reject / Approve; on input screens
(the PIN, recovery words, word-by-word restore) they are **left = 0** and **right = 1**. An
approval waits 60 seconds, then counts as a reject.

---

## 5. Path B: the Dabao board

### 5.1 What you need

- A **Dabao** board with a Baochip-1x, and a USB-C cable.
- On Linux, the udev rule `make install` printed. Without it your user can't open the
  board's USB device:
  ```bash
  echo 'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", MODE="0660", TAG+="uaccess"' | sudo tee /etc/udev/rules.d/70-dabao.rules
  sudo udevadm control --reload
  ```
- **A jumper wire from header pin 4 (PC11) to pin 5 (PC10): the tripwire.** It's always on. Without the wire a
  device with a wallet locks itself at the first check ([6.9](#69-the-tripwire)), so fit it before flashing.
- Optional: a 1.69″ 240×280 ST7789 SPI display and two push buttons (see 5.5).

### 5.2 Flash the firmware

```bash
make flash
```

1. **Build** (`make firmware-device` runs `firmware/dabao-app-quazar/build.sh device`):
   - compiles the Quazar app for `riscv32imac-unknown-xous-elf`, the Baochip's RISC-V CPU;
   - xous-core's `cargo xtask dabao` builds the loader, the kernel and the system services
     (USB HID, keystore, BIO, ticktimer, ...), adds the Quazar app, and produces three
     **UF2** images (`loader.uf2`, `xous.uf2`, `apps.uf2` in
     `xous-core/target/riscv32imac-unknown-xous-elf/release/`), signed with xous-core's
     development keys.
2. **Bootloader.** If the board isn't in its bootloader yet, the command waits: unplug it,
   hold **PROG** and plug it back in. It then shows up as a USB drive named `BAOCHIP`
   (USB ID `1d50:6196`).
3. **Copy** the three images onto the drive. That's how UF2 flashing works: the bootloader
   writes whatever lands on the drive into flash.
4. **Boot.** `tools/flash.sh` sends `bootwait disable` and then `boot` over the
   bootloader's serial console. The first turns off boot1's "boot wait" (a one-way counter
   whose parity decides; nothing changes when it's already off), so from now on every
   normal plug-in starts Quazar directly. Holding PROG while plugging in still enters the
   bootloader for the next flash. `make flash BOOTWAIT=keep` leaves the setting alone (handy while developing: a board with
   boot wait on stops in its bootloader on every plug-in, ready for the next flash).
   The second starts Xous, and the board comes back as **Dabao HID** (`1d50:6197`).
5. **The screen opens.** `make flash` then starts the bridge and device window, so the
   board's screen appears as soon as the firmware runs.

**Overclocking (a special case).** `make flash OVERCLOCK=1` builds the images for 800 MHz (CPU 400 MHz) instead of
the default 700 MHz (CPU 350 MHz): the vendor's overclock point, with the core voltage raised from 0.81 V to 0.893 V.
Signing takes about 2.4 s instead of 2.8 s. It runs the chip outside its normal range, and a restart from 800 MHz
once left the board off USB until it was unplugged and plugged back in. The build changes the clock constant in
`xous-core` only while it compiles. Every time in this guide is at 700 MHz unless it says otherwise.

`make flash-only` flashes without opening the screen. `make boot` starts a board that's
sitting in the bootloader (the same as pressing PROG) and opens the screen.

### 5.3 What the board does on first boot

1. Xous starts the system services, then the Quazar app.
2. **Seed.** The app reads its wrapped seed from keystore slots 302/303 and has the
   keystore unwrap it. On first boot it takes 32 bytes from the **TRNG**, has the keystore
   wrap them under the chip's master key, stores the blob, and unwraps it again to make
   sure. A plain seed left by older firmware (slots 300/301) is wrapped on the first boot
   with this firmware and its plain slots are wiped, so the wallet stays the same. The seed
   never leaves the chip; no command exports it.
3. **The boot screen and Account 1's key.** The screen shows **QUAZAR** with *Booting…* and a bar. The device
   **keeps each account's public key** in its keystore (slots 306 to 313, a 32-byte record: `PK.root` and a tag only
   this seed can make), so a restart takes the public key back with two hashes and shows the account and checks
   addresses at once. The secret signing key (its top tree, about 565,000 Keccak permutations) is not stored: the
   device builds it while booting, on the hashing pool (about 15 s, the bar showing the progress), and keeps it only
   if its public key matches the stored record; otherwise it builds it again on the CPU alone. So the first
   signature after a start doesn't wait for it. The very first key of a new wallet (nothing stored to check against)
   is built on the CPU, about 40 s, with a **KEY** screen. A record of another seed (a restored wallet, a passphrase
   wallet) fails its tag and is ignored.
4. **Home screen.** It shows the account, its **ETH balance** in large digits and its
   **address**. When you pick a token in the wallet's Tokens tab, the wallet sends its balance and
   symbol (`SET_ASSET`) and the home screen shows that instead of ETH. The wallet sends the balance and address (`SET_HOME`) whenever it refreshes;
   the device recomputes the address from its own key (the factory's CREATE2 rule) and shows a
   red warning instead of an address that isn't its own. A status line appears only when there
   is something to say: *Waiting for the Quazar app* until the wallet first connects, a red
   alarm count if the chip recorded glitch or tamper alarms, or *Passphrase wallet*.
5. **Hardware jobs.** A BIO core starts watching the tripwire wire with a fresh TRNG seed; the
   combohash engine is set up for Keccak; the CPU's assembly Keccak is checked against the software one. The three
   other BIO cores are loaded with the Keccak worker for each signature (and handed back after it).

Check it any time (with a bridge running):

```bash
make info
```

This prints the seed source (`loaded from the keystore`), where the device keeps its state,
the scheme, the combohash engine, the BIO cores, the fault checks and
the chip's security state. `make security` prints just the security state.

### 5.4 Run the wallet with the board

```bash
make web
```

This starts the **bridge + device window** for USB and the **website** on
http://localhost:5173. Ctrl+C stops both. For the Chrome extension, `make bridge` starts
the bridge without the website.

Why the bridge sits in between:

- **Browsers can't open USB.** The bridge exposes the device to browsers as a small HTTP API
  on `127.0.0.1:7630`, and to command-line tools as raw frames on `:7620`.
- **Who may use it.** It accepts browser requests only from `localhost` pages and
  `chrome-extension://` origins.
- **USB pacing.** The Dabao's USB stack drops HID reports that arrive too fast, so the
  bridge spaces them 8 ms apart. It also reconnects by itself if the board is replugged.
- **Long jobs.** A request that takes a while (a signature, or a key build of about 15 s) answers `PENDING`
  with live progress. The bridge keeps polling for the result, even across the short USB
  reset that pressing PROG causes.

### 5.5 Screen and buttons: virtual or panel

```bash
make web                  # SCREEN=virtual (the default for now)
make flash SCREEN=panel   # firmware for the display on the board; the bridge runs without a window
```

`SCREEN` works on every firmware and bridge command (`firmware*`, `flash`, `boot`, `emu`,
`web*`, `bridge`). With `virtual`, the screen is a window on the laptop. That's
convenient, but **not a trust boundary**: software on the laptop could fake the screen or
the button presses, and on a development board it sees the recovery words and PIN entry too
(the device warns on those screens). With `panel`, the firmware drives the ST7789 and two
buttons on the board itself (`src/panel.rs`: SPI2 on PC0/PC1/PC3, DC on PC2, reset PB4,
backlight PB5, buttons on PB1 = left / 0 and PB2 = right / 1, to GND). This runs on the real board:
`make flash SCREEN=panel` builds the variant that draws through the chip's hardware SPI2 and polls the buttons
from the CPU (`--panel-udma`); the BIO display engine variant leaves this panel blank. The default stays `vdisplay`
(a window on the laptop) so the project runs without a panel.

**PROG as Approve.** On the board, pressing **PROG** during an approval screen approves it,
just like the on-screen Approve. It does nothing at other times.

---

## 6. Using the wallet

Everything here works the same on the emulator and the board. The only differences are
speed (the board takes about 2.8 s per signature and about 15 s, while booting or switching account, to build an account's key after each restart) and that the board's state is in real
hardware.

### 6.1 First start: "Connect your Quazar", the PIN, "Create wallet"

Open http://localhost:5173.

- **Set up your Quazar.** A new or erased device has no wallet at all, and the page says
  so. **Create a new wallet** makes the seed on the device and shows its 24 words on the
  device's own screen (6 per page; write them on paper). **Restore from recovery words**
  takes them in on the device with its two buttons (see 6.8). Nothing secret is typed in,
  shown in or stored by the page: it only keeps public keys and addresses. Then the PIN, then
  *Create wallet* below. To use a different wallet later, erase the device (Settings,
  Recovery) and set it up again; the page keeps each device's data apart.
- **Set your signing PIN.** A new (or erased) device has no PIN yet, so the page asks for
  one first: click **Set PIN on the device** and choose it there, 8 presses (left = 0,
  right = 1), then the same 8 again. The device asks for it after you approve every
  signature ([6.8](#68-pin-recovery-words-passphrase-erase)).
- **No device found.** The page shows *Connect your Quazar*. The wallet only works with a
  Quazar; there's no software-wallet or import option. It checks for the device every 3
  seconds.
- **Device found.** It shows *Create your wallet* with the device's **Account 1** address and
  its balance. Click **Create wallet**: if Account 1 isn't on chain yet, the devnet
  faucet pays to deploy it. Every account added later is deployed the same way, at once and
  without a button: it shows "Setting up the account" for a few seconds, then "Post-quantum
  account".

Inside:

- **Address.** The address comes from the device's public key: `QuazarFactory.getAddress(pkSeed,
  pkRoot, 0)`, a CREATE2 address that's known before the contract exists.
- **Per-device data.** The wallet keeps its lists (accounts, activity, multisigs, sponsor
  requests) per device, keyed by the device's first public key and the factory. Two
  devices, or the emulator and a board, never mix. When a different wallet answers than last
  time (another device, or this one restored, erased or on a passphrase) the home panel says
  so once.
- **Secrets.** The website stores only addresses, settings and history. It never sees the seed
  or a private key.

### 6.2 The home panel

The black panel copies the device's own screen language. It shows the balance in
seven-segment digits, like the device's home screen. Under it are four buttons:
**Send**, **Receive**, **Sponsor** and **Multisig**. Each opens its own screen with a **Back**
button. Below them, the **Tokens** and **Activity** tabs. **Receive** shows the account's full
address with a copy button and, on the devnet, **Get 100 devnet ETH** to fund the account from
the faucet. The copy symbol next to the address (and next to each account in the account menu)
copies the address and turns into a tick. **Settings** is the
gear in the top bar (to the left of the extension's "open in a tab" button): the signing key,
the device check, the PIN and recovery words, and the network settings.

**Tokens.** The tab lists ETH and every token with this account's balance, one compact row
each. Click a row to show that asset on the main balance above (ETH is the default); **Send**
then opens with it chosen. Under the list, a button gets 100 of the selected asset on the
devnet: **Get 100 ETH** from the faucet, or **Get 100 tUSD** (and so on) minted by the test
token. The devnet's test tokens are tUSD (6 decimals), tBTC (8) and tDAI (18). The row at
the top of the tab adds a token by contract address: paste it, the wallet reads the symbol,
name and decimals from the contract and shows them, and **Add** lists it (a "no contract" or
"not an ERC-20" address is refused with the reason). Tokens you add are kept per device, and
**Remove from the list** appears when one is selected. On the device, a token send shows the
amount in the token's units, marked "from the app" (the wallet reads the symbol and decimals
from the token and sends them along).

### 6.3 Send ETH: what happens, step by step

**Send** → recipient and amount → **Review on device**. (Under *Who pays the gas*, **I pay**
is the default; **Ask a sponsor** is section 6.6.)

**Several transfers in one transaction.** Under the form, **+ Add transaction** adds another
transfer (its own asset, recipient and amount; up to 8; **Remove** drops one). They go out as
one frame transaction: one VERIFY frame and one signature, then one SENDER frame per
transfer. The device shows each transfer on its own page (left rejects everything, right goes
to the next), then one approval and the PIN. A batch can be sponsored like a single send.

1. **The wallet builds an EIP-8141 frame transaction** (type `0x06`):
   - frame 0, **VERIFY** (`flags 3`: approve execution and payment), targeting the sender,
     with a 280k gas limit, where the account checks the signature;
   - frame 1, **SENDER**, the transfer itself, executed as the account. Its gas is
     estimated, with a separate EIP-8037 *state gas* allowance for any new storage.
   - one **ARBITRARY** signature slot of 5,646 bytes for the leanSPHINCS signature.
2. **The sig-hash preimage** goes to the device: the transaction RLP-encoded, with the
   empty signature slot replaced by its length. The wallet sends the preimage, not a hash.
3. **The device decodes the preimage itself** (`frametx.rs`, an RLP decoder). It finds the
   recipient, the amount, any contract call and its function selector, the fee cap, the
   chain and the nonce, and computes **keccak256(preimage)** itself. The laptop can't get
   a hash signed that doesn't match what the screen shows.
4. **The screen** shows the amount large, the full recipient address in four-character
   groups, which account is signing, the most it can cost in fees, the chain and nonce, and
   a 60-second bar that turns amber, then red. A transaction may carry **up to 8 calls**, and each one gets its
   own review page before the approval, so nothing can hide behind the first one. Contract calls it knows are
   shown in full: ERC-20 `transfer` / `approve` / `transferFrom`, ERC-721 and ERC-1155
   transfers, `setApprovalForAll` (with an *EVERY NFT* warning), WETH wrap / unwrap,
   multisig actions, key switches. Calls with an ERC-7730 descriptor in the signed release (tuples, arrays, enums, dates, amounts and inner calls are read on the device; typed data is not yet) are read in the descriptor's words: the page names the
   contract and the function (*Contract: DemoBoard*, *Function: post(string)*), then the descriptor's fields (every descriptor is proven by a Merkle proof to a root the firmware's release key signed; the contract address is always shown). Anything else it can't decode gets an amber **BLIND** heading.
   **Token names:** the device doesn't know tokens, so the wallet reads `symbol()` and
   `decimals()` from the token contract and sends them along; the device then shows
   *1.5 USDC\** and notes that the name and decimals come from the app. The token's address
   is always on the screen too.
5. **You approve** (on-screen button, arrow key, or PROG), **then enter the PIN** on the
   device: 8 presses. A wrong PIN signs nothing and uses one of 5 tries. **The chip starts
   signing as soon as the request arrives**, behind the approval and PIN screens, so the time
   you spend reading and pressing is signing time too. Nothing leaves the device before
   Approve and the right PIN; a reject, a timeout or a wrong PIN stops the work at once. If
   it isn't done by then, the screen shows **SIGNING** with a bar that continues from the
   work already done.
6. **Signing:**
   - **leanSPHINCS signature.** It is made once over the sig hash. On
     the board the Keccak work is shared by the CPU, the combohash engine and three BIO cores (about 2.8 s).
   - **Constant verify cost.** Every signature verifies in the same 829 permutations, so
     every one fits the 300k verify budget.
7. **Back on the laptop.** The wallet puts the 5,646-byte signature into its slot and
   broadcasts the transaction.
8. **On chain**, the account's VERIFY frame reads its stored public key and copies the
   signature (`SIGDATACOPY`). It asks the LeanSphincsVerifier to check it against the transaction's
   sig hash (`TXPARAM`), then calls `APPROVE`. About 91k gas. The SENDER frame then moves
   the ETH.
9. **Back home.** The wallet returns to the home panel with the result and the **Activity** tab open; Activity
   lists the transaction and its block (it also reads the chain, so transactions sent elsewhere, and sponsored
   ones, show up too).

A **Reject** (or the 60 s timeout) signs nothing and moves no counter. The wallet shows
*You rejected this on the device*.

### 6.4 Accounts: up to 8 from one seed

Click the account name at the top of the panel, then **Add account**. Each account index
(0–7) gets its own keys from the same seed (HMAC-SHA512 with the account index and key
generation) and its own address. The device always shows
**From: Account N**, so you can check which one signs.

**Keys follow the account you pick.** Each account has its own signing key, built once per start of the device. When
the wallet switches to an account whose key isn't built yet, the device shows a **KEY** screen (*Preparing Account N*,
about 15 s) and then that account's home screen, so its signatures are as quick as any other. A brand-new account's
very first key is built on the CPU (about 40 s), because there is no stored public key yet to check a faster build
against. The device keeps two built keys in memory; a third account evicts the least recently used one.

### 6.5 Signing keys and key switching

**Why.** leanSPHINCS keys never run out, so switching is optional: use it to retire a key
(for example after a device was out of your hands). Each account has **4 keys**
(generations), all with the same address.

- **Where.** **Settings → Signing key** shows the key in use and switches to the next one.
- **What switching does.** It signs a transaction (with the current key) that calls
  `rotateKey(pkSeed, pkRoot)` on the account itself. The account then accepts the next
  key; the address and funds stay.
- **Device check.** The device signs a switch only if the new key is **this account's own
  next key on this device**. A compromised laptop can't move your account onto its own key.
- **How the wallet knows the current key.** It reads the account's on-chain public key and
  matches it against the device's keys.

### 6.6 Gas sponsorship: someone else pays

**Send** → under *Who pays the gas* choose **Ask a sponsor** → pick one of your other accounts
or paste any Quazar account address. The sponsor opens the request from **Sponsor**.

EIP-8141 sponsorship uses the "canonical paymaster" shape: a VERIFY frame where the sender
approves **execution**, followed by a VERIFY frame where the sponsor approves **payment** and
becomes the payer. The sponsor approves in advance, so the pay frame needs no second signature check
(when this was designed, two checks didn't fit the 300k verify budget; now the sender's check is about 91k and the
pay frame about 6k):

1. **The sender signs** the sponsored transaction on their device. The screen adds **Gas paid
   by** and the fee the sponsor pays. The wallet produces a **request**: a
   `quazar-sponsor:` code or a link. If the sponsor is one of your accounts on the same
   device, the request goes straight into that account's **Sponsor** inbox.
2. **The sponsor opens the request** (Sponsor → paste the code, or open the link) and clicks
   **Pay gas on device**. Their device gets both the sponsored transaction and the sponsor's
   own **approval** transaction. It checks that the approval only calls
   `recordSponsor(<sig hash of exactly that transaction>)` on the sender's account, then
   shows a **SPONSOR** screen: whose transaction, what it does, and the most it can cost.
3. **The approval is mined.** It records "this sponsor pays for this one sig hash" in the
   **sender's** account storage, keyed by the sponsor.
4. **The sponsored transaction goes out.** The sponsor's pay frame asks the sender's account
   `sponsoredBy(sigHash, sponsor)` (about 6k gas) and approves payment.

Activity shows a sponsored transaction for both accounts: the sender's with *gas paid by …*, the sponsor's as *you
sponsored …*.

The approval lives in the sender's account because EIP-8141's validation rules let VERIFY
frames read only the transaction **sender's** storage. A sponsor reading its own storage is
rejected (`StorageReadNonSender`). The approval covers exactly one transaction, since the sig
hash fixes the nonce, calls, fees and the pay frame.

### 6.7 Multisig

**Multisig** → **Create a multisig**: list the other owners and how many approvals are
needed. Your account is added as the first owner. Creating, proposing (which counts as your
approval), approving and executing are each a transaction your device signs. Other owners
can be other Quazar accounts or any Ethereum address. Every owner account finds the
multisig by itself (the wallet reads the factory's `MultisigCreated` events), so its
proposals show up in the other accounts too, without adding the address by hand.

**Tokens.** A multisig can hold and pay out any ERC-20: the *Propose a transfer* form has an
asset picker (the tokens in your Tokens list), and a token proposal is a call to the token's
`transfer`. The wallet's token balances show under *Balance*, proposals read "20 tUSD to
0x…", and on the devnet *Fund with 100 tUSD* mints test tokens into it.

### 6.8 PIN, recovery words, passphrase, erase

Everything here happens **on the device**, with its two buttons; the wallet website only
starts it (Settings → **Recovery**) and waits. On a development board the device window draws
the screen, so the laptop sees it too, and the device says so on those screens.

- **Signing PIN: 8 binary digits.** Left button = 0, right = 1, one press per digit: 256
  possible PINs. Set in the first-time setup (entered twice) and asked **after you approve
  every signature**; the device refuses to sign without one. Each attempt advances a
  **one-way counter** *before* the PIN is checked, so cutting the power doesn't hide a wrong
  guess; a right PIN resets the count. **After 5 wrong PINs in a row signing locks**: even
  the right PIN is refused until you reset it with your words (5 tries out of 256: a thief
  guesses right about 2% of the time). The wallet itself is untouched. The PIN record is a
  salted hash in the key store.
- **Change PIN.** Settings → Recovery (Settings opens as a list of groups: Signing key, Recovery, Device check, Network and device; Recovery is a list of actions): the current PIN, then the new one twice.
- **Forgot PIN.** Settings → Recovery: enter this wallet's **24 recovery words** on the
  device (the same word-by-word search as a restore, about 12 presses a word). If they are
  this wallet's, you choose a new PIN, which also unlocks signing, and lifts a tripwire lock if the wire reads
  right again. Another wallet's words change nothing.
- **View recovery words.** The PIN again (it counts as a try), a warning, then the **24
  BIP-39 words**, 6 per page (right = next, left = back). Write them on paper. They never
  go to the laptop as data; on the virtual display the laptop sees the pixels.
- **Restore from 24 words.** Only offered while setting up a device with no wallet (to switch wallets, erase first). Each word is found by **binary
  search** over the 2,048-word list: the device shows a word from the middle of what's left
  and you answer *my word comes earlier* (left) or *this word or later* (right). 11 answers
  find any word, then you confirm it (12 presses a word, about 290 in all). The BIP-39
  checksum is checked at the end; a wrong word means start over.
- **View private key.** The PIN, a warning, then the 32 secret bytes of the selected
  account's current key as hex, 8 digits a row, on the device only. The 24 words are the
  safer backup; this key is for one account and one key generation.
- **Erase device.** Two confirmations (*KEEP* is the safe side), then the seed and PIN are
  deleted and the device goes back to having no wallet; the app then shows the setup screen
  (create a new wallet or restore). A device the tripwire locked can be erased too (it destroys the seed, so a thief
  gains nothing); restart it with the wire in place before setting up the new wallet.
- **Erase everything.** The same device erase, and the app forgets everything it saved (accounts,
  tokens, activity, multisigs, settings), keeping only the network settings. Back up the 24
  words first.

### 6.9 The tripwire

A wire from header pin 4 (PC11) to pin 5 (PC10) of the Dabao, routed so that opening the case cuts it. It is **always
on**: there is no setting, nothing to arm or disarm, and the companion only shows its state.

- **How it watches.** One of the chip's BIO cores sends a random, never-repeating signal on PC11 (a xorshift
  stream seeded from the TRNG at every start), about a million bits a second, and checks each bit as it arrives on
  PC10. PC10 has its pull-up on, so a cut wire reads a steady level. The CPU only reads the core's reports (about two
  a second); it also checks them at start, every 3 seconds while idle, before every command and right before a
  signature leaves.
- **What trips it.** A cut wire, a pin held high or low, a short, a loose contact or a signal that comes back
  different: **one wrong bit** is enough, and the core never forgets it. A core that stops reporting counts too.
- **What happens.** With a wallet on it, the device **locks**: a signature in progress stops, the PIN tries are
  burned on the one-way counter (the same lock as five wrong PINs, so it survives a restart), the screen says
  **LOCKED**, and every command but the version, the security report, the tripwire status, Forgot PIN and erase
  answers status 16. **Putting the wire back changes nothing.**
- **Unlocking.** Put the wire back, restart the device (the core starts again with a clear latch), then **Forgot
  PIN** with this wallet's 24 recovery words: the device unlocks only while the wire reads right. Without the
  words, **Erase device** (two confirmations; the seed is destroyed) and set up a new wallet after a restart.
- **No wallet yet.** There is nothing to lock: the device refuses everything until the wire reads right.
- **Limits.** It detects a cut or changed wire, not someone who bridges pin 4 to pin 5 before cutting the loop or
  feeds PC10 the signal in real time; and a wire on the header is not an enclosure yet.
- **Emulator / no free BIO core.** The CPU sends 64 random bits through the wire at each check instead.

---

## 7. The Chrome extension and dApps

```bash
make extension     # builds companion/apps/extension/dist
make bridge        # or `make emu`: the extension needs a bridge to reach the device
```

In Chrome, go to `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**
and select `companion/apps/extension/dist`.

- **Discovery.** Websites find the extension through **EIP-6963** (provider discovery) and
  talk to it through **EIP-1193** (`window.ethereum`-style requests), like MetaMask.
- **Read-only calls** (balances, `eth_call`, ...) go straight to the devnet.
- **Connecting, sending and signing** each open a Quazar approval window. You confirm there,
  then on the device.
- **`personal_sign` and EIP-712** produce a leanSPHINCS signature over
  `keccak256(0x19 0x51 ‖ chainId ‖ account ‖ hash)`. Sites check it with **ERC-1271**
  (`isValidSignature` on your account), which recomputes the same digest.
- **Sign in with Ethereum (EIP-4361).** A site's sign-in request is a `personal_sign` of a
  standard message. The approval window shows it as *Sign in with Ethereum* (site, account,
  statement, chain, nonce, expiry) and warns in red when the message names another site than
  the one asking. On the device the whole message is read in pages (7 lines each) before the
  approval and PIN. Sites verify the signature with ERC-1271 like any other.
- **Sending a transaction from a site** (`eth_sendTransaction`) opens the approval window, then
  the device screen: the same review as Send. **Batches** (`wallet_sendCalls`, EIP-5792) are
  supported: all the calls become one transaction with one signature, each call on its own
  device page. `wallet_getCapabilities` says atomic batches are supported and
  `wallet_getCallsStatus` reports the result.
- **Switching accounts** in the popup tells connected sites (`accountsChanged`).

---

## 8. Testing

```bash
make test       # unit tests, no devnet: leanSPHINCS signer, firmware, contracts, companion core
make test-emu   # the whole wallet end to end on a fresh emulator (needs the devnet)
make e2e        # contracts end to end with software leanSPHINCS keys (needs the devnet)
make screens    # every device screen as a PNG in screens/, no device needed
make bio-test   # board: the BIO display and button engines against two BIO test cores (firmware with --features bio-selftest)
```

What each one covers:

- **`make test`:**
  - the leanSPHINCS signer against the specification's known answer;
  - firmware logic: screens, the transaction decoder, the key-switch rules;
  - the Foundry contract tests;
  - the companion's frame-tx encoding.
- **`make test-emu`** starts its own emulator (with a throwaway seed) and a bridge without a
  window, then runs `tools/emu-test.mjs`, which presses the device buttons itself:
  - deploy and fund two accounts, then a send;
  - a rejected send (checks that nothing moves);
  - `personal_sign` and EIP-712, each checked through ERC-1271;
  - a sponsored send (checks the payer and that the sender paid no gas);
  - a key switch and a send with the new key;
  - a multisig create → propose → approve → execute;
  - signing refused before a PIN exists, setting the PIN, a wrong PIN (nothing signed, one
    try used, the right PIN restores the count), changing the PIN; the security report; the
    recovery words (PIN again, 4 pages); a cancelled erase. Every signature in the run is
    approved and then confirmed with the PIN;
  - batches (review pages, a rejected batch, more than 8 calls refused), clear signing (ERC-7730), Sign-In with
    Ethereum read page by page, a sponsored batch, a multisig paying out a token;
  - the tripwire: always on and can't be disarmed, a send with the wire intact, the wire cut (the idle device trips
    by itself, PIN tries 0), everything refused (status 16), and the wire put back (still locked).

  Restore, passphrase, Forgot PIN and the PIN lock are covered by the firmware tests, which drive the
  same flows with scripted button presses.

  It refuses to run if the bridge is talking to a real board, so it can never approve
  anything on your hardware.
- **`make e2e`** deploys fresh contracts and checks frame txs, rejection of tampered
  signatures, key switching and ERC-1271, using software leanSPHINCS keys.

---

## 9. Security model and current limits

**What the design protects:**

- **A PIN for every signature**, entered on the device after Approve, with a one-way
  attempt counter; 5 wrong in a row lock signing until a reset with the recovery words.
- **A backup exists.** The 24 words are shown on the device after its PIN, and a wallet can
  be restored from them on the device.
- **Opening the case locks it.** The tripwire ([6.9](#69-the-tripwire)), watched by a BIO core: one wrong bit on
  the wire locks signing for good, until a reset with the recovery words.

- **The seed stays on the chip.** It's made by the TRNG and kept in the keystore, and no
  command exports it.
- **The device decides what it signs.** It decodes each transaction itself, shows every call (up to 8, each on
  its own page) and the details, and signs only after you approve. Anything it can't
  show in full is labelled BLIND.
- **Signatures can't be repurposed.** Transaction, message and test signatures are
  domain-separated. A test signature is never valid on chain, and messages are bound to one
  account on one chain.
- **No signing state to roll back.** leanSPHINCS is stateless: there is no counter that a
  reflash or a restore could reset into reusing a key.
- **Key switches are checked.** The device switches an account only to its own next key
  (any other `rotateKey` call is refused).
- **Sponsor approvals are scoped.** Each covers one transaction, can only be signed through
  the screen that shows what it pays for, and is honoured only for a sender that is itself
  a QuazarAccount.

A security review (2026-11-13) found and fixed four holes in these rules:
1. **Free gas from anyone's account.** Any contract could pose as a sender and make a Quazar
   account pay its gas. The pay frame now checks the sender's code.
2. **Key-switch check bypass.** A `rotateKey` with extra call data, or inside a batch, got
   past the device's check. It is now refused, and the contract requires the exact length.
3. **Blind test signing.** Test signatures were valid on chain. They're now domain-separated.
4. **Hidden content.** Batches hid calls after the first, and undecoded content wasn't marked.
   Batches were refused, common calls are decoded, and the rest is labelled BLIND. (Batches came back on
   2026-12-11, with every call on its own review page.)

**Not done yet** (development build):

- **Virtual display.** In the default build (`SCREEN=virtual`) the laptop draws the screen and sends the
  button presses: malware on the laptop could fake an approval, and on a development board it sees the recovery
  words and the PIN as you enter them. The real panel build (`SCREEN=panel`) keeps both on the device.
- **8-bit PIN.** Two buttons make a binary PIN: 256 choices, 5 tries, then signing locks. It
  stops a casual thief, not someone who can reflash the board (developer mode, below).
- **Any local program can reach the bridge.** It relays to the device for any program on
  this computer (and pages on localhost or browser extensions), as before. They can read
  addresses and put requests on the screen; signing still needs Approve and the PIN on the
  device.
- **Emulator.** Its seed and counters are a plain file. It exists for development only.
- **The tripwire is a wire, not an enclosure.** It catches the loop being cut, not two pins bridged before the cut
  ([6.9](#69-the-tripwire)).
- **Devnet faucet key.** The companion config contains a public, funded devnet key for
  "Get 100 devnet ETH" and deployments. It must go before any real network.
- **Developer mode.** Quazar images are signed with xous-core's public developer key, so
  every Dabao running Quazar is in developer mode: anyone who can reflash it can run code
  that reads its storage, including the wrapped seed (which the keystore unwraps for any
  developer-signed app). [Section 10](#10-verify-your-device) explains why, and what it
  would take to leave it.
- **Unaudited.** leanSPHINCS is a proposal whose specification is still being proven; this signer and its verifier are research code.

---

## 10. Verify your device

A hardware wallet is only as trustworthy as the chip under it. Most secure chips ask you to
trust the vendor. The Baochip-1x is built so you can check it yourself, layer by layer:
the silicon, then the boot code, then the firmware, then what the firmware reports. This
section goes through each layer, with the command for it.

### 10.1 What "verifiable" means for the Baochip

- **The design is mostly open.** The RTL (source) of everything that computes on your data
  is public: the CPUs, the hash, AES and big-number engines, the BIO cores, the TRNG, the
  key store. The closed parts are the AXI bus fabric, the USB PHY and the analog blocks
  (clocks, regulators, I/O pads). They sit at the edge of the chip and are mostly wiring,
  so they can be checked from outside.
- **The physical chip can be inspected (IRIS).** Silicon is transparent to short-wave
  infrared light (about 1050 nm). A camera with its IR-blocking filter removed, pointed at
  the back of the die, sees the chip's layout through the silicon without opening it.
  This is **IRIS** (Infra-Red In-Situ inspection). The Baochip's package exposes the back
  of the die for this, and its layout is published to compare with. IRIS shows the large
  blocks and their wiring, enough to spot added circuitry (a hardware trojan), a swapped
  die or a layout that doesn't match. It can't resolve single transistors; that level is
  left to the chip's own self-tests.
- **The boot code can be checked.** boot0 (burned in at the factory, can't be changed)
  checks boot1, boot1 checks the loader, the loader checks the kernel and apps. Each
  release of boot0/boot1 is built with a reproducible toolchain, and Baochip publishes the
  expected hashes ("Baobit Audit References" in `xous-core/bao1x-boot/README.md`).
- **The chip keeps its lifecycle in one-way counters.** Counters that only boot0/boot1 can
  advance, and nothing can reset, record whether the chip has run developer-signed code,
  whether paranoid mode or post-quantum boot is on, and how many glitch alarms it saw.

Sources: [bunnie's Baochip-1x post](https://www.bunniestudios.com/blog/2026/baochip-1x-a-mostly-open-22nm-soc-for-high-assurance-applications),
[the IRIS paper](https://arxiv.org/abs/2303.07406),
[Dabao on Crowd Supply](https://www.crowdsupply.com/baochip/dabao), and in this repo
`xous-core/bao1x-boot/BOOTCHAIN.md` and `PQ.md`.

### 10.2 Developer mode, and why every Quazar board is in it

boot0 trusts four ed25519 keys: three of Baochip's and a fourth, the **developer key**,
whose private half is public (`xous-core/devkey/dev.key`). The first time a chip boots
anything signed with the developer key, boot0 **erases the chip's secret-key area** and
sets the `DEVELOPER_MODE` counter for good. From then on the chip runs any
developer-signed code, which means anyone who can reflash it can also run code that reads
whatever apps stored on it.

Quazar's images are signed with the developer key, because only Baochip holds the other
three (custom boot keys are offered for orders of 10,000+ chips). So a Dabao running
Quazar is always in developer mode, and boot1 refuses to `lockdown` (disable developer
mode) while its own signature is the developer key. Leaving developer mode needs a Quazar
release signed by Baochip, or a chip batch with Quazar's own key in boot0.

That's fine for the devnet, and the wallet says so instead of hiding it: a notice on the
companion's home panel and the details under **Settings → Device check** (the device's
`make security` report says the same).

### 10.3 Check the layers

**The silicon (IRIS).** Follow the IRIS paper and bunnie's post: a modified camera, a
1050 nm light source, the board turned over. Compare what you see with the published die
image. This needs no software and changes nothing.

**The boot code and the lifecycle counters.** Put the board in its bootloader (unplug it,
hold PROG, plug it back in), then:

```bash
make audit
```

This sends boot1's read-only `audit` command over the serial console and checks the reply:

- the SHA-512 of boot0's and boot1's code in your chip against Baochip's published
  references (a newer boot1 than this xous-core checkout knows is flagged, not failed);
- the board, boot1 version and serial number;
- developer mode (the loader is signed with the developer key; the secret-key area is
  erased), paranoid mode, PQ boot signatures required, glitch alarms.

`make audit RAW=1` also prints boot1's whole report. Afterwards, `make boot` starts Quazar.

**The firmware.** `make firmware-device` records what it built in
`firmware/dabao-app-quazar/target/firmware-hashes.txt`: the source revision
(`git describe`) and the SHA-256 of `loader.uf2`, `xous.uf2`, `apps.uf2` and the app.
The firmware reports the same revision, so you can match a board to a build.

**What the running firmware sees.** With a bridge running:

```bash
make security
```

```
chip               Baochip-1x
developer mode     yes
paranoid mode      no
PQ boot required   no
possible attacks   0
seed storage       wrapped with the chip key
firmware           v0.x-...-g1234abc
```

The same report is in the companion under **Settings → Device check**. The firmware reads
the counters at boot (and asks the keystore's own developer-mode check too), so it can
show them but not change them. On the emulator it says *emulator*: there is no chip.

### 10.4 The seed is bound to the chip

The keystore derives a **master key** inside the chip from its root secret, its
anti-readout decoy keys, its UUID and its lifecycle (`dev`, `sec`, `tampered`), and offers
AES key wrapping (AES-KWP) under it without handing the key out. Quazar stores only the
wrapped seed:

- read out of the chip's memory, or copied to another chip, the blob is useless;
- if a secure-boot chip is ever switched into developer mode (the only way to run code
  that could read the seed), its master key changes and the seed **can no longer be
  unwrapped**: it's gone instead of stolen.

On today's developer-mode Dabao this protects less: any developer-signed app can ask the
keystore to unwrap. A wallet whose seed stops unwrapping is gone from the chip (the device then starts a new wallet
and says *NEW* in `make info`); restore it from its 24 words. That only happens if the chip's lifecycle changes, not
on reflashing Quazar.

### 10.5 Fault checks

Hash-based signatures have a known weak spot: a glitch (a voltage or clock fault) during
signing can produce a faulty signature, and faulty signatures can leak key material. The
signer signs each message once and verifies the signature with the same hashing units. It does
not sign twice and compare, so a glitch off the signing path that gives a signature that
verifies yet makes a one-time key sign twice (the "grafting trees" attack) is not caught:
that needs a physical fault injector, and the second pass was dropped to halve the signing time. The firmware adds
independent checks: a signing key built on the hardware units is kept only if its public key equals the one stored
for the account (else it is built again on the CPU), and before releasing a signature it verifies it again with the
**CPU's software Keccak**. A
hash engine that is faulty or tampered with in a consistent way would pass its own checks,
but not this one. The cost is one verification on the CPU (829 Keccak permutations). On a
failure the signature is wiped and the screen shows **FAULT: Signature withheld**.

### 10.6 Hardening switches (irreversible)

boot1 has two switches that harden the chip for good. `make harden` sends them for you,
after checking the chip and asking you to type a confirmation phrase with its serial
number. They're **one-way**: nothing turns them off, on that chip, ever.

```bash
make harden WHAT=paranoid      # glitch detectors on a hair trigger; alarms past a limit wipe the chip
make harden WHAT=require-pq    # every boot stage must carry an SLH-DSA signature too
```

- **Paranoid mode** suits a device holding real funds. On a development board it's a risk:
  rough handling or noisy USB power can raise alarms, and enough alarms wipe the chip.
- **PQ boot required** makes the boot chain post-quantum like the wallet's signatures.
  Quazar's loader and kernel already carry SLH-DSA signatures (xous-core signs them with its
  PQ developer key by default), and `make harden` refuses unless boot1 and the installed
  loader do. Firmware without PQ signatures stops booting after this.

Neither leaves developer mode ([10.2](#102-developer-mode-and-why-every-quazar-board-is-in-it)).

---

## 11. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make doctor` shows something MISSING | run what `make install` printed, then open a new terminal |
| Website stays on *Connect your Quazar* | no bridge running, or no device behind it: `make web` / `make web-emu`; on the board, check `lsusb` shows `1d50:6197` |
| *Set a signing PIN on the device first* | the first-time setup's **Set PIN on the device**, or Settings → Recovery → Change PIN |
| *Wrong PIN on the device (N tries left)* | nothing was signed; try again with the right PIN, or Settings → Recovery → Forgot PIN |
| *Signing is locked after 5 wrong PINs* | Settings → Recovery → **Forgot PIN**: your 24 words on the device, then a new PIN |
| `make flash` keeps waiting for BAOCHIP | the board started the app: unplug it, hold PROG, plug it back in |
| Board stuck in the bootloader (`1d50:6196`) after flashing | `make boot`, or press PROG |
| Board stops in the bootloader on every normal plug-in | boot wait is on: `make flash` turns it off, or send `bootwait disable` on the boot1 console |
| `open failed` / permission error on USB | the udev rule from [5.1](#51-what-you-need) |
| `port 76xx is already in use` | a bridge or emulator is still running; stop it (Ctrl+C in its terminal) |
| A send fails with *prefix gas budget ... exceeds MAX_VERIFY_GAS* | the devnet was started without the 300k budget: `make devnet` |
| Addresses look wrong after `make devnet` | a fresh chain has new contract addresses; restart `make web` so it reloads `devnet.json` (if you saved Settings in the app, they override it: re-save them) |
| *No decision on the device within 60 s* | the approval timed out; nothing was signed |
| Device shows **LOCKED**, everything answers status 16 (*tripwire tripped*) | the PC11–PC10 wire was cut or missing ([6.9](#69-the-tripwire)): put it back, restart the device, then Settings → Recovery → **Forgot PIN** with your 24 words; without them, **Erase device** and set up again |
| Overclocked board (`OVERCLOCK=1`) gone from USB after a restart | unplug it and plug it back in (with boot wait on it comes up in the bootloader); flash without `OVERCLOCK=1` to go back to 700 MHz |
| After flashing, USB shows `1d50:6197` but nothing answers | the app image was larger than the app region (893,696 bytes): `build.sh` now refuses such a build; rebuild from a clean tree |
| A **KEY** screen (*Preparing Account N*) after switching accounts | normal: the device builds that account's key once per start (about 15 s; a brand-new account about 40 s) |

---

## 12. Reference

### Ports

| Port | What |
|---|---|
| 7610 | emulator's device link (TCP) |
| 7620 | bridge for command-line tools (raw device frames, relayed as they are) |
| 7630 | bridge for browsers (HTTP JSON API: `device.info`, `device.security`, `device.status`, `device.pubkey`, `device.signTx`, `device.signMessage`, `device.signSponsor`, `device.setPin`, `device.resetPin`, `device.showPhrase`, `device.restore`, `device.wipe`, `device.passphrase`, `device.tripwire`, ...) |
| 5173 | wallet website |
| 5175 | demo dApp (`make dapp`): Sign-In with Ethereum, contract calls and batches through the extension |

### Device protocol

Each message is `length u32 ‖ 0x51 ‖ command ‖ payload`. Long jobs answer `PENDING` with
progress, and the client polls `RESULT` (0x20) until the job finishes.

| Code | Command | What |
|---|---|---|
| 0x01 | GET_VERSION | firmware version |
| 0x02 | GET_PUBLIC_KEY | leanSPHINCS public key of (account, generation) |
| 0x03 | SIGN_TEST | benchmarks: signs a test digest of a host value, never valid on chain |
| 0x05 | GET_INFO | seed source, state storage, scheme, engines, approval UI |
| 0x06 | SIGN_TX | decode + show + sign a frame transaction (up to 8 calls, each on its own review page; optional token symbol / decimals hints and clear-signing descriptors) |
| 0x07 | SIGN_MESSAGE | personal_sign / EIP-712 for ERC-1271 |
| 0x08 | SIGN_SPONSOR | show a sponsored tx + sign this account's approval |
| 0x09 | GET_SECURITY | chip lifecycle (developer / paranoid / PQ boot / alarms), seed storage, PIN set and tries left, passphrase, firmware revision |
| 0x0A | SHOW_PHRASE | the PIN again, then the 24 words on the device's screen |
| 0x0B | RESTORE | 24 words entered on the device replace the seed |
| 0x0C | WIPE | erase seed and PIN (two confirmations); the device then has no wallet (NEW_WALLET or RESTORE); allowed on a tripwire-locked device |
| 0x0D | PASSPHRASE | passphrase entered on the device selects that wallet until restart |
| 0x0E | SET_PIN | choose the signing PIN on the device, or change it (current PIN first) |
| 0x0F | RESET_PIN | forgot it: this wallet's 24 words on the device, then a new PIN |
| 0x10 / 0x11 / 0x12 | KECCAK_PROBE / KECCAK_BENCH / BIO_SELFTEST | development: engine layout, Keccak timings, the BIO display/button self-test (`bio-selftest` builds) |
| 0x13 | SET_HOME | balance and address for the home screen; the device checks the address against its key; switching to an account whose key isn't built builds it first (KEY screen) |
| 0x14 | SET_ASSET | a token's balance, decimals and symbol for the home screen, shown in place of the ETH balance (an empty symbol goes back to ETH) |
| 0x15 | NEW_WALLET | a device with no wallet makes one and shows its 24 words on its own screen; every command that needs the seed answers NO_WALLET (15) until then |
| 0x16 | SHOW_KEY | account u32, generation u32: the PIN, then that key's 32 secret bytes as hex on the device's screen only |
| 0x17 | SET_CLEAR_ROOT | empty, or root (32) and the release key's signature (5,646 bytes): the root of the clear-signing descriptors (ERC-7730); taken only if the firmware's built-in release key signed it |
| 0x18 | TRIPWIRE | status (action 0; the tripwire is always on, anything else is refused): armed (always 1), tripped, the wire reads right, a BIO core watches it; answers with or without a wallet ([6.9](#69-the-tripwire)) |
| 0x20 | RESULT | the result of the running job (or PENDING with progress) |
| 0x30 / 0x31 | DISPLAY_POLL / DISPLAY_INPUT | the screen (changed rows, RLE) / a button press, for the device window |
| 0x44 / 0x45 | REBOOT / STATS | development: reset the chip (with boot wait on it comes back in the bootloader, so `tools/flash.sh` reflashes without a replug) / the signing pool's counters (`tools/sign_loop.py`) |

Every SIGN_* asks for the PIN on the device after Approve: NO_PIN (13) before one is set,
PIN_LOCKED (14) after 5 wrong in a row. A tripwire-locked device answers TRIPPED (16); a device with no wallet answers
NO_WALLET (15) to anything that needs the seed.

### Where things live

| Path | What |
|---|---|
| `crates/lean-sphincs` | leanSPHINCS signer + verifier (`no_std` + `alloc`, pluggable Keccak permutation) |
| `crates/c12` | the Keccak sponge and `Permutation` trait (and the earlier SPHINCS- C12 scheme) |
| `crates/signer` | seed → keys, digests, fault checks (stateless: no counters) |
| `firmware/dabao-app-quazar` | the Xous app: protocol, transaction decoder, screens, the hashing pool (`pool.rs`, `biopool.rs`, `hwkeccak.rs`), the tripwire (`tripwire.rs`, `biowire.rs`), key policy, PROG |
| `firmware/bio` | BIO programs: the Keccak worker's generator (`keccak-asm/gen_bio.py`), and C for the display and button engines and the self-test's capture and drive cores |
| `crates/keccak-fast` | the CPU's Keccak kernel (RISC-V assembly, bit-interleaved, lane complementing) |
| `contracts/` | LeanSphincsVerifier, QuazarAccount (Yul), factories, multisig |
| `companion/` | wallet core library, website, Chrome extension |
| `tools/` | bridge + device window, device client, deploy, flash, boot1 audit and hardening, test scripts (`sign_loop.py`: sign or approve in a loop and print the pool's counters) |
| `benchmarking/` | standalone Keccak benchmark firmware (14.3 µs per permutation) |
| `devnet/`, `xous-core/` | submodules (sections 1 and 3.1) |

See also: [HARDWARE_SECURITY.md](HARDWARE_SECURITY.md) (every hardware-based protection in one
place), [README.md](README.md) (overview and commands), [PLAN.md](PLAN.md) (design
decisions and milestones), [firmware README](firmware/dabao-app-quazar/README.md) (firmware
internals and measurements).
