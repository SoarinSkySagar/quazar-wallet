# Quazar walkthrough

From an empty machine to a working post-quantum hardware wallet. Each step gives the `make`
command to run, why it is needed, what it does, and what happens inside the wallet: which
cryptography runs where, and which Baochip hardware does the work.

There are two ways to run Quazar:

- **Emulator.** No hardware. The firmware runs on your laptop in the Xous emulator. Good for
  development and for trying the wallet.
- **Board.** The firmware runs on a Baochip-1x on the Dabao board. Signing uses the chip's
  hashing engine, its true random number generator and its one-way counters.

Both paths share the same chain, contracts and companion app. Do **Part 1** and **Part 2**
first, then **Part 3 (emulator)** or **Part 4 (board)**, then **Part 5** to use the wallet.

> Devnet only. Quazar is a research wallet: the C12 signature scheme is unaudited, the
> virtual display is a development stand-in, and the seed cannot be backed up yet (see
> [Security model](#9-security-model-and-current-limits)). Don't use it with real funds.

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
10. [Troubleshooting](#10-troubleshooting)
11. [Reference](#11-reference)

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
signature in a VERIFY frame costs about 200–218k gas, so the devnet raises the budget to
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
  C[(Hegota devnet<br/>QuazarAccount + C12Verifier)]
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
  in a window and passes your Approve / Reject presses back (the *virtual display*).
- The **companion** (website or Chrome extension) reads the chain, builds transactions,
  sends them to the device to be signed and broadcasts them. It never has a key.
- On chain, each wallet account is a **QuazarAccount** contract. Its VERIFY frame checks the
  device's signature with the shared **C12Verifier** and approves the transaction.

### Cryptography: what runs where

| What | Scheme | Runs on | Why |
|---|---|---|---|
| Seed entropy (32 bytes) | hardware random numbers | Baochip **TRNG** | the only secret; made on the chip, never leaves it |
| Seed storage | keystore application slots 300/301 | Baochip **keystore** | survives power-off; only this app reads it |
| Seed to mnemonic to seed bytes | BIP-39 (24 words), PBKDF2-HMAC-SHA512 | main CPU | standard derivation, so a backup format exists later |
| Per-key secrets | HMAC-SHA512, label `quazar/c12/v1`, per (account, key generation) | main CPU | 8 accounts × 4 keys from one seed |
| Transaction signature | **SPHINCS- C12** (hash-based, post-quantum), ~36,600 Keccak calls | **combohash engine + CPU in parallel** | quantum-safe, and cheap enough to verify on chain |
| Keccak-f[1600] permutation | the core of every C12 hash | combohash engine (SHA3 mode) and CPU together; optionally a **BIO core** | the engine and CPU each permute half of the hashes, 1.46× faster |
| Signature budget | count per key | Baochip **one-way counters** (slots 200 + account×4 + generation) | hash-based keys wear out; a counter can't be rolled back |
| Transaction hash the device signs | keccak256 of the EIP-8141 sig-hash preimage | main CPU | the device computes it from the tx it decoded, not from a hash the laptop sends |
| Message signatures | `keccak256(0x19 0x51 ‖ chainId ‖ account ‖ hash)` over EIP-191 / EIP-712 | main CPU + engine | ERC-1271 checks; can never be confused with a transaction |
| On-chain check | C12 verification with the `KECCAK256` opcode | EVM (C12Verifier) | about 200k gas per signature |

**SPHINCS- C12** is plain SPHINCS+ (the stateless hash-based design behind NIST's
SLH-DSA) using keccak256 truncated to 16 bytes, with parameters
`n=16 h=20 d=5 h'=4 a=7 k=20 w=8`. Signatures are 6,512 bytes. Its security rests only on
the hash function, which is why it is considered safe against quantum computers. The cost
is that each key is **few-time**: about 128-bit security up to 2^14 signatures. The device
allows 8,192 (2^13) per key, also under the one-way counters' ~10k write endurance, and
switches to a new key after that ([6.5](#65-signing-keys-and-key-switching)).

**The Baochip's hardware, used for real:**

- **combohash engine.** Its SHA3 mode is a bare Keccak-f[1600] permutation (absorbing and
  padding stay in software). On its own it is slightly slower than the CPU (81 µs against
  70 µs per permutation). The gain comes from running it *alongside* the CPU: the signer
  hashes two independent inputs at a time, one on each, which cuts a signature from 6.1 s to
  **4.2 s**.
- **TRNG:** the seed's entropy.
- **One-way counters:** hardware counters that can only go up. Every signature advances
  its key's counter *before* the signature is released, so the budget survives power loss
  and can't be reset.
- **BIO cores:** small PicoRV32 cores next to the CPU. Quazar runs a C Keccak on one
  (`firmware/bio-keccak`). It's correct but about 7× slower than the CPU, so it isn't
  used for speed. It's there as a second, separate piece of silicon (planned use: checking
  each signature independently).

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
| `C12Verifier` | verifies a C12 signature: `verify(pkSeed, pkRoot, message, sig)`; one shared copy |
| `QuazarFactory` | creates QuazarAccounts at addresses that depend only on the public key (CREATE2), so an account's address is known before it exists |
| `QuazarMultisigFactory` | creates M-of-N multisig wallets |

The account contract itself, `QuazarAccount`, is written in Yul. Solidity can't emit the
new EIP-8141 opcodes (`APPROVE`, `TXPARAM`, `FRAMEPARAM`, `SIGPARAM`, `SIGDATACOPY`).

---

## 4. Path A: the emulator

**What it is.** `cargo xtask dabao-emu` runs Xous in *hosted mode*: the kernel and system
services run as processes on your laptop, and the Quazar app is compiled for your CPU instead
of the Baochip's. The app code is the same as on the board. The differences:

- **No Baochip hardware.** No combohash engine, BIO cores, TRNG or one-way counters. The
  signer falls back to software Keccak on your CPU (about 30 ms per signature on a laptop
  instead of 4.2 s on the board).
- **Plain file state.** The seed and counters live in a plain file,
  `firmware/dabao-app-quazar/target/quazar-state.bin`. It is not secret and not one-way.
- **TCP instead of USB.** The device listens on TCP 127.0.0.1:7610.

### 4.1 Run it

```bash
make web-emu
```

This builds the emulator firmware (`make firmware-emu`) and starts, in one terminal:

1. the **emulator** (log: `firmware/dabao-app-quazar/target/emu.log`). On first start the app
   creates a seed and saves it in the state file, then derives Account 1's key.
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

The window shows exactly what the firmware draws. The Quazar app renders a **240×240
colour frame** with `embedded-graphics`, laid out for the 1.54″ ST7789 panel the board will
get. Amounts and counters use seven-segment digits. When the frame changes, the chip sends
only the changed rows, run-length encoded with a 16-colour palette (a full frame is about
3–4.5 KB). The window only turns palette indices into pixels.

The two buttons under the screen (or the Left / Right arrow keys) stand in for the board's
two physical buttons. An approval waits 60 seconds, then counts as a reject.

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
- Optional, later: a 1.54″ 240×240 ST7789 SPI display and two push buttons (see 5.5).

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
4. **Boot.** `tools/flash.sh` sends `boot` over the bootloader's serial console, which
   starts Xous. The board comes back as **Dabao HID** (`1d50:6197`).
5. **The screen opens.** `make flash` then starts the bridge and device window, so the
   board's screen appears as soon as the firmware runs.

`make flash-only` flashes without opening the screen. `make boot` starts a board that's
sitting in the bootloader (the same as pressing PROG) and opens the screen.

### 5.3 What the board does on first boot

1. Xous starts the system services, then the Quazar app.
2. **Seed.** The app reads keystore slots 300/301. If they're empty (first boot), it takes
   32 bytes from the **TRNG**, stores them with a checksum header, and reads them back to
   make sure. Later boots load them. The seed never leaves the chip; no command exports it.
3. **Account 1's key.** The worker thread derives Account 1's C12 public key straight away
   (about 6,000 Keccak permutations), so the first request is fast.
4. **Home screen.** It shows the signatures left on the key, the account, the key in use
   and the scheme.
5. **Hardware jobs.** The combohash engine is set up for Keccak, and a BIO core loads its
   Keccak program.

Check it any time (with a bridge running):

```bash
make info
```

This prints the seed source (`loaded from the keystore`), the counter slots, the
8,192-signature budget per key, the combohash engine and the BIO worker.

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
- **Long jobs.** A request that takes a while (signing takes about 4 s) answers `PENDING`
  with live progress. The bridge keeps polling for the result, even across the short USB
  reset that pressing PROG causes.

### 5.5 Screen and buttons: virtual now, panel later

```bash
make web                  # SCREEN=virtual (the default for now)
make flash SCREEN=panel   # firmware for the display on the board; the bridge runs without a window
```

`SCREEN` works on every firmware and bridge command (`firmware*`, `flash`, `boot`, `emu`,
`web*`, `bridge`). With `virtual`, the screen is a window on the laptop. That's
convenient, but **not a trust boundary**: software on the laptop could fake the screen or
the button presses. With `panel`, the firmware drives a display and buttons on the board
itself. The ST7789 driver isn't written yet, so a `panel` build refuses to sign for now.
Once it exists, the default becomes `panel`.

**PROG as Approve.** On the board, pressing **PROG** during an approval screen approves it,
just like the on-screen Approve. It does nothing at other times.

---

## 6. Using the wallet

Everything here works the same on the emulator and the board. The only differences are
speed (the board takes about 4 s per signature) and that the board's state is in real
hardware.

### 6.1 Pair: "Connect your Quazar" and "Create wallet"

Open http://localhost:5173.

- **No device found.** The page shows *Connect your Quazar*. The wallet only works with a
  Quazar; there's no software-wallet or import option. It checks for the device every 3
  seconds.
- **Device found.** It shows *Create your wallet* with the device's **Account 1** address and
  its signatures left. Click **Create wallet**: if Account 1 isn't on chain yet, the devnet
  faucet pays to deploy it.

Inside:

- **Address.** The address comes from the device's public key: `QuazarFactory.getAddress(pkSeed,
  pkRoot, 0)`, a CREATE2 address that's known before the contract exists.
- **Per-device data.** The wallet keeps its lists (accounts, activity, multisigs, sponsor
  requests) per device, keyed by the device's first public key and the factory. Two
  devices, or the emulator and a board, never mix.
- **Secrets.** The website stores only addresses, settings and history. It never sees the seed
  or a private key.

### 6.2 The home panel

The black panel copies the device's own screen language. It shows the balance in
seven-segment digits, the **signatures left** on the current key and **Key N of 4**. Use
**Get 1 devnet ETH** to fund an account from the faucet.

### 6.3 Send ETH: what happens, step by step

**Send** → recipient and amount → **Review on device**.

1. **The wallet builds an EIP-8141 frame transaction** (type `0x06`):
   - frame 0, **VERIFY** (`flags 3`: approve execution and payment), targeting the sender,
     with a 280k gas limit, where the account checks the signature;
   - frame 1, **SENDER**, the transfer itself, executed as the account. Its gas is
     estimated, with a separate EIP-8037 *state gas* allowance for any new storage.
   - one **ARBITRARY** signature slot of 6,512 bytes for the C12 signature.
2. **The sig-hash preimage** goes to the device: the transaction RLP-encoded, with the
   empty signature slot replaced by its length. The wallet sends the preimage, not a hash.
3. **The device decodes the preimage itself** (`frametx.rs`, an RLP decoder). It finds the
   recipient, the amount, any contract call and its function selector, the fee cap, the
   chain and the nonce, and computes **keccak256(preimage)** itself. The laptop can't get
   a hash signed that doesn't match what the screen shows.
4. **The screen** shows the amount large, the full recipient address in four-character
   groups, which account is signing, the most it can cost in fees, the chain and nonce, and
   a 60-second bar that turns amber, then red. The device allows **one call per
   transaction**, so nothing can hide behind the first one. Contract calls it knows (ERC-20
   transfer and approve, multisig actions, key switches) are shown in full. Anything it can't
   decode gets an amber **BLIND** heading.
5. **You approve** (on-screen button, arrow key, or PROG).
6. **Signing:**
   - **Counter first.** The key's **one-way counter** goes up by one before any signature
     exists. A crash can waste a slot, but can never reuse one.
   - **C12 signature.** It is made over the sig hash. On the board the Keccak work is split
     between the combohash engine and the CPU.
   - **Verify-gas guard.** If verifying this signature would need more than 1,550 Keccak
     calls (about 284k gas), the signer throws it away and signs again with the next counter
     value. Every signature it releases fits the 300k verify budget.
7. **Back on the laptop.** The wallet puts the 6,512-byte signature into its slot and
   broadcasts the transaction.
8. **On chain**, the account's VERIFY frame reads its stored public key and copies the
   signature (`SIGDATACOPY`). It asks the C12Verifier to check it against the transaction's
   sig hash (`TXPARAM`), then calls `APPROVE`. About 200–218k gas. The SENDER frame then moves
   the ETH.
9. **Activity** lists the transaction, how long the device took to sign, and the block.

A **Reject** (or the 60 s timeout) signs nothing and moves no counter. The wallet shows
*You rejected this on the device*.

### 6.4 Accounts: up to 8 from one seed

Click the account name at the top of the panel, then **Add account**. Each account index
(0–7) gets its own keys from the same seed (HMAC-SHA512 with the account index and key
generation), its own address and its own signature counters. The device always shows
**From: Account N**, so you can check which one signs.

### 6.5 Signing keys and key switching

**Why.** A C12 key is good for 8,192 signatures on the device. Each account has **4 keys**
(generations), so up to 32,768 signatures per account, with the same address throughout.

- **Warning.** From 75% used, the panel shows a warning with **Switch to key N on device**.
  **Settings → Signing key** shows usage and lets you switch any time.
- **What switching does.** It signs a transaction (with the current key) that calls
  `rotateKey(pkSeed, pkRoot)` on the account itself. The account then accepts the next
  key; the address and funds stay.
- **Device check.** The device signs a switch only if the new key is **this account's own
  next key on this device**. A compromised laptop can't move your account onto its own key.
- **Reserve.** The last **16 signatures** of every key only sign the switch (or, on the
  last key, plain ETH transfers out). A key that used all 8,192 couldn't sign anything,
  and the account's funds would be stuck for good.
- **How the wallet knows the current key.** It reads the account's on-chain public key and
  matches it against the device's keys.

### 6.6 Gas sponsorship: someone else pays

**Send** → tick **Someone else pays the gas** → pick one of your other accounts or paste any
Quazar account address.

EIP-8141 sponsorship uses the "canonical paymaster" shape: a VERIFY frame where the sender
approves **execution**, followed by a VERIFY frame where the sponsor approves **payment** and
becomes the payer. Two Quazar signature checks would cost about 430k gas, over the 300k
verify budget, so the sponsor approves in advance instead:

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

The approval lives in the sender's account because EIP-8141's validation rules let VERIFY
frames read only the transaction **sender's** storage. A sponsor reading its own storage is
rejected (`StorageReadNonSender`). The approval covers exactly one transaction, since the sig
hash fixes the nonce, calls, fees and the pay frame.

### 6.7 Multisig

**Multisig** → **Create a multisig**: list the other owners and how many approvals are
needed. Your account is added as the first owner. Creating, proposing (which counts as your
approval), approving and executing are each a transaction your device signs. Other owners
can be other Quazar accounts or any Ethereum address.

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
- **`personal_sign` and EIP-712** produce a C12 signature over
  `keccak256(0x19 0x51 ‖ chainId ‖ account ‖ hash)`. Sites check it with **ERC-1271**
  (`isValidSignature` on your account), which recomputes the same digest.
- **Switching accounts** in the popup tells connected sites (`accountsChanged`).

---

## 8. Testing

```bash
make test       # unit tests, no devnet: C12 signer, firmware, contracts, companion core
make test-emu   # the whole wallet end to end on a fresh emulator (needs the devnet)
make e2e        # contracts end to end with software C12 keys (needs the devnet)
make screens    # every device screen as a PNG in screens/, no device needed
```

What each one covers:

- **`make test`:**
  - the C12 signer against reference test vectors;
  - firmware logic: screens, the transaction decoder, the key-switch and reserve rules;
  - the Foundry contract tests;
  - the companion's frame-tx encoding.
- **`make test-emu`** starts its own emulator (with a throwaway seed) and a bridge without a
  window, then runs `tools/emu-test.mjs`, which presses the device buttons itself:
  - deploy and fund two accounts, then a send;
  - a rejected send (checks that nothing moves);
  - `personal_sign` and EIP-712, each checked through ERC-1271;
  - a sponsored send (checks the payer and that the sender paid no gas);
  - a key switch and a send with the new key;
  - a multisig create → propose → approve → execute.

  It refuses to run if the bridge is talking to a real board, so it can never approve
  anything on your hardware.
- **`make e2e`** deploys fresh contracts and checks frame txs, rejection of tampered
  signatures, key switching and ERC-1271, using software C12 keys.

---

## 9. Security model and current limits

**What the design protects:**

- **The seed stays on the chip.** It's made by the TRNG and kept in the keystore, and no
  command exports it.
- **The device decides what it signs.** It decodes each transaction itself, allows one call
  per transaction, shows the details, and signs only after you approve. Anything it can't
  show in full is labelled BLIND.
- **Signatures can't be repurposed.** Transaction, message and test signatures are
  domain-separated. A test signature is never valid on chain, and messages are bound to one
  account on one chain.
- **Key reuse can't happen.** The one-way counters stop a key being used past its budget or
  rolled back.
- **Key switches are checked.** The device switches an account only to its own next key
  (any other `rotateKey` call is refused), and keeps a reserve so a key never locks its funds.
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
   Batches are now refused, common calls are decoded, and the rest is labelled BLIND.

**Not done yet** (development build):

- **Virtual display.** Until the panel driver exists, the laptop draws the screen and sends
  the button presses. Malware on the laptop could fake an approval (it still couldn't read
  the seed).
- **No seed backup.** A lost or broken device means lost funds. The plan is to show the 24
  words once on the device's own screen, plus a PIN.
- **Emulator.** Its seed and counters are a plain file. It exists for development only.
- **Devnet faucet key.** The companion config contains a public, funded devnet key for
  "Get 1 devnet ETH" and deployments. It must go before any real network.
- **Unaudited.** C12 and its verifier are research code and not a NIST parameter set; the
  firmware images are signed with xous-core's development keys.

---

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make doctor` shows something MISSING | run what `make install` printed, then open a new terminal |
| Website stays on *Connect your Quazar* | no bridge running, or no device behind it: `make web` / `make web-emu`; on the board, check `lsusb` shows `1d50:6197` |
| `make flash` keeps waiting for BAOCHIP | the board started the app: unplug it, hold PROG, plug it back in |
| Board stuck in the bootloader (`1d50:6196`) after flashing | `make boot`, or press PROG |
| `open failed` / permission error on USB | the udev rule from [5.1](#51-what-you-need) |
| `port 76xx is already in use` | a bridge or emulator is still running; stop it (Ctrl+C in its terminal) |
| A send fails with *prefix gas budget ... exceeds MAX_VERIFY_GAS* | the devnet was started without the 300k budget: `make devnet` |
| Addresses look wrong after `make devnet` | a fresh chain has new contract addresses; restart `make web` so it reloads `devnet.json` (if you saved Settings in the app, they override it: re-save them) |
| *No decision on the device within 60 s* | the approval timed out; nothing was signed |
| *Only N signatures left ... kept for switching* | the key is in its reserve: Settings → Signing key → Switch |

---

## 11. Reference

### Ports

| Port | What |
|---|---|
| 7610 | emulator's device link (TCP) |
| 7620 | bridge for command-line tools (raw device frames) |
| 7630 | bridge for browsers (HTTP JSON API: `device.info`, `device.status`, `device.pubkey`, `device.signTx`, `device.signMessage`, `device.signSponsor`) |
| 5173 | wallet website |

### Device protocol

Each message is `length u32 ‖ 0x51 ‖ command ‖ payload`. Long jobs answer `PENDING` with
progress, and the client polls `RESULT` (0x20) until the job finishes.

| Code | Command | What |
|---|---|---|
| 0x01 | GET_VERSION | firmware version |
| 0x02 | GET_PUBLIC_KEY | C12 public key of (account, generation) |
| 0x04 | GET_STATUS | used / remaining signatures, switch recommended |
| 0x05 | GET_INFO | seed source, counters, budget, engines, approval UI |
| 0x03 | SIGN_TEST | benchmarks: signs a test digest of a host value, never valid on chain |
| 0x06 | SIGN_TX | decode + show + sign a frame transaction (one call per transaction) |
| 0x07 | SIGN_MESSAGE | personal_sign / EIP-712 for ERC-1271 |
| 0x08 | SIGN_SPONSOR | show a sponsored tx + sign this account's approval |
| 0x30 / 0x31 | DISPLAY_POLL / DISPLAY_INPUT | virtual display frames / button presses |

### Where things live

| Path | What |
|---|---|
| `crates/c12` | SPHINCS- C12 signer + verifier (`no_std`, pluggable Keccak permutation) |
| `crates/signer` | seed → keys, signature budget, digests, verify-gas guard |
| `firmware/dabao-app-quazar` | the Xous app: protocol, transaction decoder, screens, hardware Keccak, key policy, PROG |
| `firmware/bio-keccak` | Keccak in C for a BIO core |
| `contracts/` | C12Verifier, QuazarAccount (Yul), factories, multisig |
| `companion/` | wallet core library, website, Chrome extension |
| `tools/` | bridge + device window, device client, deploy, flash, test scripts |
| `devnet/`, `xous-core/` | submodules (sections 1 and 3.1) |

See also: [README.md](README.md) (overview and commands), [PLAN.md](PLAN.md) (design
decisions and milestones), [firmware README](firmware/dabao-app-quazar/README.md) (firmware
internals and measurements).
