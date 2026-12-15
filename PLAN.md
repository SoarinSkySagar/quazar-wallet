# Quazar plan

Post-quantum Ethereum hardware wallet on the Baochip-1x (Dabao board), for the
OpenSilicon Dabao hackathon. Accounts are EIP-8141 smart accounts; the device signs
frame-tx sig hashes with leanSPHINCS (n = 18, 5,646-byte signatures), and the account's VERIFY frame
checks the signature on chain and APPROVEs.

**Status (2026-12-15):** the wallet runs end to end on the Dabao with the real ST7789 and two buttons (`SCREEN=panel`):
create or restore a wallet on the device, PIN, accounts, sends and batches, gas sponsorship, multisig, personal_sign /
EIP-712 / Sign-In with Ethereum, and ERC-7730 clear signing, with the demo dApp and the Chrome extension. A signature
takes about 2.8 s at the default 700 MHz (about 2.4 s overclocked to 800 MHz with `OVERCLOCK=1`, a special case) (CPU, engine and three BIO cores together; account keys are built ahead, on the boot screen or when
the app switches account); `benchmarking/` shows the chip's hashing at 14.3 us per permutation. The fourth BIO core
runs the **tripwire** (always on): a random signal through a wire from PC11 to PC10, checked bit by bit; one wrong
bit locks the device. The unchecked boxes in M1 to M3
below are historical: the work they describe was done differently (stateless signing, the device decoding frame
transactions in `firmware/dabao-app-quazar/src/frametx.rs`).

## Hackathon judging

| Criterion | How Quazar meets it |
|---|---|
| Works | Live demo on the board: seed → deploy account → clear-signed transfer → dApp tx → multisig |
| New | Post-quantum signer on open silicon; first public use of the Baochip SHA3 (Keccak-f[1600]) engine |
| Open | Everything in this repo, reproducible devnet, test vectors |
| Uses the silicon | Keccak engine, TRNG, one-way counters (PIN tries), key storage, glitch sensors, BIO cores (three hash for the signer; one runs the tripwire as custom I/O), Xous/MMU |

## Architecture

```
dApp ──EIP-1193 / WalletConnect──▶ companion app (laptop)
                                      │ builds the frame tx
                                      ▼ USB serial
                                   Dabao (Xous app)
                                      │ parses the tx, computes the sig hash itself,
                                      │ shows a short code, waits for the PROG button,
                                      │ signs with C12 (hardware Keccak), counts signatures
                                      ▼
                                   companion app inserts the 6,512 B signature, broadcasts
                                      ▼
                                   chain: VERIFY frame → account → C12 verifier → APPROVE
```

| Component | Path (planned) | Language |
|---|---|---|
| C12 signer/verifier | `crates/c12` (done) | Rust, `no_std` |
| Frame-tx codec + sig hash | `crates/frame-tx` | Rust, `no_std` (device and companion share it) |
| Device protocol | `crates/protocol` | Rust, `no_std` |
| Device firmware | `firmware/` (Xous app for `dabao`) | Rust |
| Keccak hardware driver | `firmware/` or `crates/bao1x-keccak` | Rust |
| Account contracts | `contracts/` | Solidity (Foundry) |
| Companion app | `companion/` | TBD (Rust CLI first, then desktop UI + dApp provider) |

## Fixed decisions

- **Scheme: SPHINCS- C12** (plain SPHINCS+, keccak256 truncated to 16 B, n16 h20 d5 h'4 a7
  k20 w8 l45). 6,512 B signature, 36,618 keccak calls per signing pass.
- **Verify gas (measured on the devnet):** a full QuazarAccount VERIFY frame costs
  ≈ 75.7k + 134.5 × (verify keccak calls): 200k–218k in practice, ~225k at the worst of 5,000
  sampled signatures. Our own verifier (`contracts/src/C12.sol`) averages ~202k alone, 19%
  under the lfglabs one. Fits the proposed 300k `MAX_VERIFY_GAS` (EIPs #12644); the signer's
  gas guard re-signs anything over ~284k. Today's ethrex default is 100k: run the devnet with
  `EL_EXTRA_PARAMS="--mempool.max-verify-gas=300000"` or `--alt-mempool`.
- **Keys:** BIP-39 24-word seed → `HMAC-SHA512("quazar/c12/v1", seed)` → per (account,
  generation) C12 seeds. Rotation = next generation + `rotateKey` on chain.
- **What gets signed:** transactions sign the EIP-8141 sig hash; messages sign
  `keccak256(0x19 0x51 | chainId | account | EIP-191/712 hash)`, which the account's ERC-1271
  check rebuilds. The signer never signs a bare host-chosen 32-byte value.
- **Signing on device:** one pass + verify-after-sign (engine, then CPU). The earlier double
  signing (two passes compared, against the "grafting trees" fault attack) was dropped to
  halve the signing time; that attack now needs a physical fault injector.
- **Approval happens on the device**, never only in the companion app.
- **Signature budget:** 128-bit security to ~2^14 signatures per key. Count every signature
  in a one-way counter; warn early; rotate keys on chain.
- Hash family is keccak256 (cheap in the EVM: ~104 gas/hash vs ~256 for the SHA-256
  precompile), even though Baochip's own ready-made PQ path is SHA-2.

## Milestones

Each milestone ends with something demoable. Board-only steps are marked (board).

### M0 Signer core ✅
- [x] `quazar-c12`: keygen, sign (hardened + single pass), verify
- [x] Byte-for-byte equal to the reference C12 signer (8 vectors)
- [x] Signatures accepted by the on-chain C12 verifier
- [x] Fault-injection, tamper, keccak edge-case tests; builds for `riscv32imac-unknown-none-elf`

### M1 On-chain account (devnet, no hardware) ✅
- [x] Our own C12 Solidity verifier (`C12.sol`, written from the spec), 40 Rust vectors,
      tamper/fuzz tests; ~202k gas average
- [x] `QuazarAccount` (Yul, `verbatim` for the 8141 opcodes): VERIFY → C12 verify over
      `TXPARAM(SIG_HASH)` → APPROVE(allowed scope); `rotateKey` only from itself; ERC-1271
      over the domain-separated message digest; receives ETH
- [x] `QuazarFactory`: CREATE2, address known before deployment
- [x] Devnet end to end (`tools/m1-e2e.mjs`): transfers, tampered / wrong-key rejected,
      rotation (old key rejected after), ERC-1271; VERIFY frame 200k–218k gas
- [x] Gas guard in the signer (`quazar-signer`): re-sign with the next counter over the limit
- Devnet quirk: ethrex bogota-devnet-2 evicts a frame tx sent in the same slot its sender was
  created/funded; send a block later (the e2e script waits and re-sends)

### M1.5 Wallet signer policy (`quazar-signer`) ✅
- [x] BIP-39 seed (official vector), per-account/generation key derivation with Quazar labels
- [x] Per-key signature budget (2^14), counter persisted before a signature is released,
      rotation warning at 75%
- [x] Domain-separated signing API: `sign_frame_tx`, `sign_personal_message`, `sign_typed_data`
- [x] Intermediate WOTS+/FORS secrets wiped in `quazar-c12`
- [ ] Device `CounterStore` on one-way counters / keystore (M4)

### M2 Frame-tx codec and host signer
- [ ] Replace `FrameTxSigHash::from_host_unverified` with a sig hash the device computes from
      the decoded tx (ends blind signing)
- [ ] `crates/frame-tx`: RLP encode/decode of type 0x06, sig hash (with the empty-signature
      elision), receipts helpers; vectors from `pq-wallet/tools/send-frame-tx.mjs`
- [ ] Host CLI (software key): build → sign with `quazar-c12` → send to the devnet;
      transfer, batch, sponsored, contract deploy
- [ ] End-to-end test against the devnet in CI-style script

### M3 Device protocol + emulated device
- [ ] `crates/protocol`: framed messages over USB serial (GetPublicKey, GetAddress,
      SignFrameTx, SignMessage, GetCounter, ...), versioned, length-checked
- [ ] Emulated device on the host (same protocol, software Keccak) so the companion app
      can be built before the board
- [ ] Device-side tx parsing + "what you sign" summary + short confirmation code
- [x] Approval UI in firmware (`ui.rs`): screen + `ask() -> Approve | Reject | Timeout`, 60 s
      timeout, swappable backend; no backend = signing refused
- [x] **Temporary** `vdisplay` backend (`./build.sh --vdisplay`, default true; window =
      `tools/quazar_display.py`, also the USB bridge on :7620). Original spec: the device sends its
      screen content over USB and the companion app draws it in a "Quazar device" window with two
      buttons, Approve and Reject. Feature-flagged off by default; when on, the device reports
      `dev mode` (companion shows a permanent "DEV MODE — not secure" banner, distinct LED
      pattern) and is for devnet test keys only. PROG still approves in this mode.

### M4 Firmware on the Dabao (board)
- [x] Xous app `firmware/dabao-app-quazar` (dev: test seed, RAM counter), USB HID + emulator,
      live job progress; C12 signs on the chip and verifies (6.1 s software Keccak)
- [x] Combohash engine as Keccak-f[1600] (layout found on silicon) and **engine + CPU parallel
      hashing**, then the pool (CPU asm kernel + engine + three BIO cores): about 2.8 s per leanSPHINCS
      signature (n = 18, ~77,000 permutations); the account's top tree is built ahead (~15 s, on the boot
      screen or a KEY screen when the app switches account), checked against the stored public key
- [ ] Paced HID replies work around usb-bao1x dropping unread reports; fix upstream (retry)
- [x] Keccak engine driver (combohash func 6), validated on the board, benchmarked (81 µs vs
      70 µs software per permutation; the win is overlap with the CPU)
- [x] TRNG seed on first boot in keystore slots 300/301; per-key hardware one-way counters
      (200 + account*4 + generation; 8 accounts x 4 generations), incremented before each signature; budget 8,192/key
      (counter lines endure ~10k increments)
- [x] Seed backup/restore (the 24 words on the device screen) and PIN retry counter
- [x] PROG button approves an approval screen (Dabao, `prog.rs`); signing time on hardware
- [x] Gas sponsorship between Quazar accounts: sponsor approves on its device (SIGN_SPONSOR,
      `recordSponsor` at the sender), pay frame ~6k gas, fits the 300k verify budget; tested on
      the devnet (payer = sponsor). Companion: "Someone else pays the gas", request code/link,
      Sponsor inbox
- [x] Companion first launch: "Connect your Quazar" (no other wallet types), then Create wallet
- [x] Accounts 1..8 from one seed (companion switcher) and key rotation: `rotateKey` to the
      next generation, verified on the device against its own next key; last 16 signatures of
      each key reserved for rotation (`keypolicy.rs`); companion warns from 75% used
- [x] Screen design for the target panel, rendered on the chip (240x280, 16-colour palette,
      seven-segment amounts, coloured results; vdisplay gets RLE row updates)
- [x] Real display: **1.69" 240x280 ST7789 IPS over SPI2** (PC0 clk, PC1 data, PC2 DC, PC3 CS,
      PB4 reset, PB5 backlight, 3V3); ST7789 driver on the bao1x SPIM (as `sh1107.rs`); replaces
      the `vdisplay` backend (which then stays dev-only)
- [x] Two physical buttons on free GPIO pins (PB1 / PB2, polled by the CPU in the SPI2 panel build): **Approve** and **Reject** (the on-board RESET
      button reboots the chip, so it cannot be Reject; PROG stays as a fallback Approve)

Approval rules (same for virtual and physical buttons):
- Approve: hold ~1 s (avoids accidental presses), then sign.
- Reject: single press; the device answers `Rejected`, nothing is signed.
- Timeout (e.g. 60 s with no press) = Reject.
- Only one request is pending at a time; a new request while one is shown is refused.
- [x] BIO core Keccak worker (`firmware/bio`, C via the Zig BIO toolchain): correct,
      492 us/permutation, ~7x slower than the CPU, so not a hashing speed-up on its own
- [x] Everything at once (`benchmarking/`): the CPU assembly kernel, the engine and four hand-written assembly
      BIO workers on whole hash chains: **14.3 us per permutation** on the board, results checked against the
      reference (about 1.1 s of hashing per signature); wired into the signer (`pool.rs`, with three BIO cores, the
      fourth running the tripwire): about 2.8 s per signature
- [x] Independent verify-after-sign: every signature is verified again with the software
      Keccak on the CPU (`Policy::cpu_check`); a key built on the hardware units is kept only if its public key
      equals the stored one (`Signer::prepare_checked`), else it is built again on the CPU
- [x] Chip security state (developer / paranoid / PQ boot / alarms) on the device and in the
      companion; seed wrapped under the chip's master key; `make audit`, `make harden`
- [x] 8-digit binary signing PIN (two buttons) on every signature, locks after 5 wrong, reset
      with the 24 words; change PIN; recovery words on the device;
      restore by binary search over the word list; passphrase wallets; erase
- [x] Token symbol / decimals hints; ERC-721 /
      ERC-1155 / setApprovalForAll / transferFrom / WETH decoders
- [x] ST7789 panel + buttons on the real board: the SPI2 driver (`SCREEN=panel`, `--panel-udma`) with CPU-polled
      buttons works; the BIO display engine variant leaves this panel blank
- [x] BIO custom I/O: display engine (palette/RLE -> SPI) and button engine (debounce, hold
      time), checked on the board by capture/drive test cores (`make bio-test`)
- [x] BIO custom I/O in the shipped build: the tripwire (`biowire.rs`, M8)
- [ ] Better BIO uses: (b) buttons / OLED I/O on the real panel (the BIO display engine leaves the ST7789 blank),
      (c) glitch/timing monitor

### M5 Companion app
- [ ] Accounts, balances, history, address book, network config (devnet chain 3151908)
- [ ] Build txs: send ETH/ERC-20, deploy contract, batch, sponsored
- [ ] dApp connection: injected EIP-1193 provider and/or WalletConnect → frame txs

### M6 Normal-wallet features
- [ ] BIP-39 24-word seed (TRNG), restore, optional passphrase; derive C12 key i per account
      (replace the reference HMAC labels with Quazar labels before real keys exist)
- [ ] PIN with on-chip retry counter and wipe
- [ ] Address verification on device
- [ ] Message signing: EIP-191 / EIP-712, verified on chain via ERC-1271 `isValidSignature`
- [ ] Key rotation flow and signature-budget warnings
- [ ] Device genuineness check (attestation key signs an app challenge)
- [ ] Signed firmware updates (Baochip boot already verifies SLH-DSA-signed images)

### M7 Multisig
- [ ] On-chain-approval multisig (Safe `approveHash` style): each owner's Quazar account sends
      `approve(txHash)` (one C12 verify, fits 300k); execution checks stored approvals
- [ ] Device shows "approve tx X for multisig Y (M of N, k approved)"
- [ ] Optional: all-signatures-in-VERIFY variant for the ERC-8421 alt mempool (1M staked
      budget, ~3 C12 signatures)

### M8 BIO hardware security (when the parts arrive)

Goal: only a physical action on the device can approve, and the physical side is harder to
fake. Runs on BIO cores (custom I/O); needs the panel build (`SCREEN=panel`).

- [ ] **Physical-press-only approvals.** In the panel build, Approve and PIN digits come only
      from the BIO button engine; DISPLAY_INPUT (the laptop's "press") is refused, so laptop
      malware can't approve. Parts: ST7789 panel + 2 push-buttons (already planned).
- [ ] **Hold-to-approve.** Approve counts only after a steady hold (e.g. 1.5 s) timed by the
      button engine (it already reports `held_ms`); the screen shows "HOLD TO APPROVE" and a
      fill bar. Parts: the same buttons.
- [ ] **4-pad touch PIN.** Four capacitive pads read by a BIO core (xous-core `bio-lib`
      `captouch`): a base-4 PIN, 8 touches = 65,536 PINs (vs 256 with two buttons), still 5
      tries. Parts: copper foil tape (~$3-8 / ₹150-500 a roll; 4 pads of ~1.5 x 1.5 cm) or bare
      touch-pad PCBs (not TTP223 modules, which have their own touch chip), wires, 4 free
      BIO-capable pins (PB0-15 / PC0-15). Check `captouch.rs` for any series resistor first.
- [x] **Tamper wire** (`biowire.rs`): a BIO core sends a random signal from PC11 to PC10 through a
      wire loop and checks every bit; one wrong bit locks the device (always on, the wire going back
      changes nothing). Still open: routing it through an enclosure (3D-printed) or a mesh/foil.
- [ ] **Second entropy source** (optional): avalanche noise sampled by `bio-lib` `av_trng`,
      mixed into seed generation with the chip TRNG. Parts: transistor noise circuit + ~10-12 V
      boost module.
- [ ] (big, optional) **Air-gapped link:** optical/QR in and out instead of USB while signing.

Limit: none of these protect against someone who can reflash the board (developer mode).

### Later
- Social recovery / guardians, spending limits, allow-lists
- Classic secp256k1 account on the same device (needs PKE secp256k1 support; unchecked)
- Display-capable hardware (baosec) for full on-device tx display

## Open questions / risks

- Keccak engine on silicon: 81 µs per permutation (the RTL estimate was ~70 µs), slower than the CPU alone (70 µs);
  the win is running it next to the CPU and three BIO cores (the pool, about 2.8 s a signature); `benchmarking/`
  reaches 14.3 µs a permutation on hash chains alone.
- 300k cap is a proposal; mainnet defaults may differ per client. Alt mempool is the fallback.
- leanSPHINCS and this signer are unaudited research; leanSPHINCS is a proposal, not a NIST parameter set.
- The default build (`SCREEN=virtual`) draws the device screen and buttons on the laptop, which is not a trust
  boundary (laptop malware could fake it). The real ST7789 and two buttons work (`SCREEN=panel`); the security
  story needs that build.
- The app has to fit its RRAM region (`apps.img` at most 893,696 bytes; `build.sh` checks): the panel build is at
  about 824 KB with `panic = "abort"`; new features have about 70 KB left.
- Overclocking (`OVERCLOCK=1`: 800 MHz, CPU 400 MHz, 0.893 V) signs in about 2.4 s instead of 2.8 s but runs the chip
  outside its normal range; a soft restart from 800 MHz once hung the board until it was unplugged. Not the default.
- The process heap is capped by Xous (512 KiB by default; the app raises it to 1 MiB): two cached keys, the screen
  frames and the pool's batches peak at about 640 KiB.
