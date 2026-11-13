# Quazar: notes for coding agents

Post-quantum Ethereum hardware wallet on the Baochip-1x / Dabao board. Read `PLAN.md` for
goals, architecture and milestones; tick milestone boxes there as work lands.

## Repos and boundaries

- This repo (`~/work/baochip/quazar`) holds all wallet project code.
- `devnet/` is a submodule: SoarinSkySagar/hegota-devnet (devnet.sh, send-frame-tx.mjs, Dora
  and Skandha submodules). It is the **devnet only**: never commit inside it or add project
  code there; only bump the pinned commit here when asked. (`~/work/baochip/pq-wallet` is the
  same repo, checked out on its own.)
- `xous-core/` is a submodule: btchip/xous-core, branch `devcon8-workshop` (upstream
  betrusted-io/xous-core): Xous OS, `dabao` build target (`cargo xtask dabao <app>`), Baochip
  drivers (`libs/bao1x-api/src/sce/combohash.rs`), Baochip PQ boot (`bao1x-boot/PQ.md`,
  `slh-dsa-bao1x`). The firmware's path dependencies point into it (`../../xous-core`).
- `make help` lists the one-line commands (Makefile at the root); prefer them in docs.
- Chip RTL: github.com/baochip/baochip-1x (`rtl/modules/crypto_hash/rtl/hashcore_sha3.sv`,
  `rtl/modules/crypto_top/rtl/combohasha.sv`).
- C12 reference: github.com/lfglabs-dev/SPHINCS- (`legacy/src/SPHINCs-C12Asm.sol`,
  `script/jardin_spx_signer.py`). **No licence file: never copy its code into this repo.**
  Use it only to generate test vectors (`tools/gen_c12_vectors.py`) and to compare against.

## Commands

`/setup` (project skill, `.claude/skills/setup/SKILL.md`): devnet + contracts, flash the board (or
`/setup emu`), bridge + device window + website, then waits for the user to set the PIN.
Hardware security overview for users: `HARDWARE_SECURITY.md`.

```bash
cargo test                                   # all tests
cargo test -- --ignored                      # slow exhaustive tests
cargo clippy --all-targets                   # must stay warning-free
cargo build -p quazar-c12 -p quazar-signer --release --target riscv32imac-unknown-none-elf   # device target
(cd contracts && forge test)                 # verifier, account, factory (needs fixtures below)
cargo run --release -p quazar-c12 --example emit_vectors -- 32 > contracts/test/fixtures/c12-vectors.json
cargo run --release -p quazar-signer --example emit_1271_vectors > contracts/test/fixtures/c12-1271.json
cargo build --release -p quazar-c12-cli && node tools/m1-e2e.mjs --rpc <EL RPC>   # devnet e2e
SPHINCS_MINUS_DIR=/path/to/SPHINCS- python3 tools/gen_c12_vectors.py \
    > crates/c12/tests/vectors/c12-reference.json   # needs pycryptodome
```

Devnet: `make devnet` (runs `devnet/devnet.sh up` with `--mempool.max-verify-gas=300000`, then
`make deploy`: tools/deploy.mjs deploys missing contracts and writes the RPC/explorer URLs and
addresses to `companion/packages/core/src/devnet.json`). Chain ID 3151908, endpoints via
`make devnet-info`, funded accounts in `devnet/funded.json`. `make devnet` restarts = wipes it.

## C12 facts (do not change without updating vectors and the verifier)

- n=16, h=20, d=5, h'=4, a=7, k=20, w=8, l1=42 (low 126 bits of the node), l2=3, l=45.
- Signature 6,512 B = R word 32 (16 B value + 16 zero) | FORS 20×(16 + 7×16) | HT 5×(45×16 + 4×16).
- Every 16-byte value enters keccak as a 32-byte word (value + 16 zeros); outputs are the first
  16 bytes of the digest. ADRS 32 B: layer4 | tree8 | type4 | kp4 | ci4 | cp4 | ha4 (big-endian).
- H_msg = keccak(seed32 | root32 | R32 | msg32 | 0xFF..FC), parsed LSB-first: md[t] = 7 bits at 7t,
  tree = 16 bits at 140, leaf = 4 bits at 156.
- On chain: `verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes sig)`; pk words have
  the value in the high 16 bytes.
- Costs: keygen 5,791 keccak calls; one signing pass 36,618 (37,504 permutations); hardened
  `sign()` ~74k; verify ~990 on average. Full QuazarAccount VERIFY frame gas (devnet receipts)
  ≈ 75.7k + 134.5 × verify hashes (`quazar_signer::estimate_verify_frame_gas`): 200k–218k
  typical, ~225k worst in 5,000 samples. Our `C12.sol` alone averages ~202k.
- Key derivation (quazar-signer): `root = HMAC-SHA512("quazar/c12/v1", bip39_seed)`,
  `x = HMAC-SHA512(root, label | account_be32 | generation_be32)[..16]` for
  `sk_seed`/`sk_prf`/`pk_seed`. `SecretKey::from_master` ("JARDIN" labels) is only for the
  reference test vectors, never for real keys.
- Message digest (ERC-1271): `keccak256(0x19 0x51 | chainId(32) | account(20) | hash)`, built
  identically in `quazar_signer::digest` and `QuazarAccount.yul`.

## Firmware (firmware/dabao-app-quazar)

- Build: `./build.sh emu` (host binary for `cargo xtask dabao-emu`) or `./build.sh device`
  (riscv binary + loader/xous/apps.uf2 in xous-core's target dir, replacing the burner images).
- Flash: board in bootloader (`1d50:6196`, `BAOCHIP` mounted) -> copy the 3 uf2 + `sync`; start
  it with PROG or by writing `boot\r\n` to `/dev/ttyACM0` (1,000,000 baud). App = `1d50:6197`.
- Approval: firmware feature `vdisplay` (default; the user has no panel yet). `panel` feature
  (`./build.sh device --vdisplay=false --panel`, `SCREEN=panel`): ST7789 on SPI2 + buttons PB1/PB2
  (`panel.rs`), compile-checked only, never run on hardware. Neither -> signing refused.
  Input screens (`Screen::Input`, ui kinds 3 PIN / 4 other) take the two buttons as bits
  (left 0, right 1); flows in `flows.rs` behind the `Io` trait (unit tests script the presses):
  8-bit signing PIN (SET_PIN 0x0E set/change, RESET_PIN 0x0F = 24 words then new PIN), asked after
  Approve on every SIGN_*; NO_PIN 13 / PIN_LOCKED 14; 5 wrong -> signing locked (no wipe) until a
  reset; attempts on one-way counter 232, record in slots 304/305. SHOW_PHRASE 0x0A (PIN first),
  RESTORE 0x0B (binary search over the BIP-39 list), WIPE 0x0C, PASSPHRASE 0x0D (RAM only).
  No pairing: the bridge relays for any local client (the user chose this). Emulator tests set
  PIN 0b1011_0010, then change it.
- SIGN_TX engine bit 7 = token hints (symbol/decimals, shown "from the app").
- Signing waits on an approval screen (60 s timeout), then the PIN. `tools/quazar_display.py
  [--emu]` draws the screen + Approve/Reject and is the bridge to the device on 127.0.0.1:7620;
  the client and `dabao-tx.mjs` go through it by default. The chip renders the screen
  (`screen.rs`, embedded-graphics, 240x240, 16-colour palette, for the target 1.54" ST7789 SPI
  panel; seven-segment digits for numbers; `Screen` enum: Idle / Approval / Result); the window
  only maps palette indices to pixels. DISPLAY_POLL / DISPLAY_INPUT carry RLE rows y0..y1 (only
  changed rows when the window has the last frame) + palette. Preview: `QUAZAR_SCREENS=dir
  cargo test --release dump_screens`. On-screen REJECT / APPROVE are labels for two physical
  buttons, not touch targets.
- Client: `tools/.venv/bin/python tools/quazar_client.py [--hid|--port 7610] info|pubkey|status|
  sign-test|compare|keccak-bench` (venv: `tools/requirements.txt`, pygame + hidapi).
- On-chip state: seed (TRNG) AES-KWP wrapped by the keystore under the chip master key in app slots
  302/303 (older plain seeds in 300/301 are migrated and wiped, `storage.rs`); chip lifecycle
  (developer/paranoid/PQ-boot/alarms) read at boot by `security.rs`, CMD_GET_SECURITY 0x09, shown
  on the idle screen and in the companion; every signature re-verified with SoftKeccak on the CPU
  (`Policy::cpu_check`). Boot1 tools: `make audit` (read-only), `make harden WHAT=...`
  (IRREVERSIBLE, never run it unasked); one-way counter per key at
  200 + account*4 + generation, 8 accounts x 4 generations (each line ~10k increments; budget 8,192/key). Every device
  signature permanently advances a counter. Rotation: account contract `rotateKey` to the next
  generation, only to this device's own next key; last 16 signatures per key reserved for it
  (`keypolicy.rs`). The companion finds the current generation by matching the account's
  on-chain `publicKey()` to the device's keys. PROG approves an approval screen (`prog.rs`).
- Gas sponsorship: sponsored tx prefix = [VERIFY flags 2 sender 250k, VERIFY flags 1 sponsor
  40k]; the sponsor's account pays if `sender.sponsoredBy(sigHash, sponsor)`, set beforehand by
  the sponsor's C12 tx calling `recordSponsor(sigHash)` on the sender (EIP-8141: the validation
  prefix may SLOAD only tx.sender storage; reading the sponsor's own storage fails with
  `StorageReadNonSender`). `--mempool.max-verify-gas` caps the SUM of all VERIFY frames.
  Device: SIGN_SPONSOR (0x08). ethrex drops a frame tx whose sender's state changed in the block
  being built: the wallet re-sends in the next block. The pay frame requires
  `extcodehash(sender) == extcodehash(address())`: only a real QuazarAccount answers
  `sponsoredBy` (a security review found any contract could otherwise make an account pay).
- Device signing rules (security review, 2026-11-13): one call per tx (batches refused);
  rotateKey only as the exact checked single call (contract also requires calldatasize 68,
  recordSponsor 36); SIGN_TEST signs a domain-separated digest, never valid on chain; calls
  decoded in `calls.rs`, anything undecodable shown with an amber BLIND heading.
- usb-bao1x drops HID reports written before the host read the previous one (5 ms poll):
  replies are paced at 8 ms/report.
- Keccak backends measured: CPU 70 us, combohash engine 81 us, BIO core 492 us per permutation;
  hardened signature 6.1 s (CPU), 4.16 s (engine + CPU pairs), 38 s (BIO). Engine layout: no
  OPT3 swap, lane high half first.
- BIO custom I/O (`bioio.rs`, `bioproto.rs`): display engine (FIFO2 in, BIO pins 16-19 = PC0-3,
  opcodes cmd/data/run/pal/sync), button engine (FIFO3 out, BIO 14/13 = PB1/PB2, 1 kHz,
  10 ms debounce, event `0x8000_0000|btn<<24|held_ms`). Keccak keeps FIFO0/1. One FIFO
  mapping per process (`Fifos`). Self-test CMD 0x12 / `make bio-test` with capture + drive
  test cores. BIO translator: no const tables or folded addresses (see keccak/capture).
- BIO C code: `firmware/bio` (Zig 0.15.2 + clang2rustasm.py, copied from xous-core).
  The translator drops byte tables and `symbol+offset` addresses: use u32 tables and opaque pointers.
- Stop processes by exact PID / process group only, never broad `pkill -f` patterns.

## Rules

- `crates/c12` (and future device crates) stay `no_std`, no heap, `#![forbid(unsafe_code)]`
  unless a hardware driver needs `unsafe` (keep that in the driver crate).
- Device-side signing goes through `quazar-signer` (budget, counter persisted first, domain
  separation, gas guard), which uses hardened `sign()`; `sign_unchecked()` only for host tools
  and tests. Never add an API that signs a bare host-supplied 32-byte value.
- Account contract opcodes: ethrex bogota-devnet-2 matches the EIP-8141 text (APPROVE 0xaa,
  TXPARAM 0xb0, FRAMEPARAM 0xb3, SIGPARAM 0xb4, SIGDATACOPY 0xb5; `verbatim` puts the first
  argument on top of the stack). Foundry's EVM lacks them: test VERIFY paths on the devnet.
- Devnet quirk: a frame tx sent in the same slot its sender was created/funded is evicted;
  send it a block later.
- All hashing goes through `hash::Permutation`; a hardware backend implements only `permute`.
- Secrets: `SecretKey` zeroizes on drop; never log or print key material.
- Any change to hashing, layout or key derivation must keep `tests/kat.rs` passing or
  regenerate vectors on purpose and say so.
- Approval of a transaction must happen on the device, never only in the companion app.
- Commit only when the user asks. End commit messages with the attribution line the session
  provides.
