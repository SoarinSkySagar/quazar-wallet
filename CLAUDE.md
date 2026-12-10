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
- leanSPHINCS specification: github.com/ethereum/EthLib (`EthLib/Cryptography/Sphincs/`, Lean 4,
  CC0), pinned at commit b35d9e0. Its test vectors (with leanVM's known answer) are copied into
  `crates/lean-sphincs/tests/vectors/` (see `NOTICE.md` there).
- The wallet's earlier scheme, SPHINCS- C12 (`crates/c12`, lfglabs-dev/SPHINCS-, no licence
  file: never copy its code), is no longer used for signing; `quazar-c12`'s `hash` module (the
  `Permutation` trait, the keccak256 sponge) is still the hashing layer every crate builds on.

## Commands

`/setup` (project skill, `.claude/skills/setup/SKILL.md`): devnet + contracts, flash the board (or
`/setup emu`), bridge + device window + website, then waits for the user to set the PIN.
Hardware security overview for users: `HARDWARE_SECURITY.md`.

```bash
cargo test                                   # all tests
cargo test -- --ignored                      # slow exhaustive tests
cargo clippy --all-targets                   # must stay warning-free
cargo build -p quazar-lean-sphincs -p quazar-signer --release --target riscv32imac-unknown-none-elf   # device target
(cd contracts && forge test)                 # verifier, account, factory (needs fixtures below)
cargo run --release -p quazar-lean-sphincs --example emit_vectors -- 16 > contracts/test/fixtures/lean-vectors.json
cargo run --release -p quazar-signer --example emit_1271_vectors > contracts/test/fixtures/lean-1271.json
cargo build --release -p quazar-lean-cli && node tools/m1-e2e.mjs --rpc <EL RPC>   # devnet e2e
```

Devnet: `make devnet` (runs `devnet/devnet.sh up` with `--mempool.max-verify-gas=300000`, then
`make deploy`: tools/deploy.mjs deploys missing contracts and writes the RPC/explorer URLs and
addresses to `companion/packages/core/src/devnet.json`). Chain ID 3151908, endpoints via
`make devnet-info`, funded accounts in `devnet/funded.json`. `make devnet` restarts = wipes it.

## leanSPHINCS facts (do not change without the EthLib vectors and the verifier agreeing)

- SLH-DSA (FIPS 205) on keccak256 truncated to n = 16 bytes. FORS k = 24 trees of height a = 10.
  WOTS+C: v = 64 chains of 4 positions (w = 2), digit sum T = 128, a 4-byte counter instead of
  a checksum (the least counter whose encoding is a codeword). Hypertree layers 8 / 8 / 10
  (bottom to top), h = 26, 2^30 signatures per key (enforced by the caller).
- PK 32 B = PK.seed 16 | PK.root 16. Signature 7,740 B = R 16 | 24 × (secret 16 | path 10×16) |
  bottom, middle (counter 4 | 64×16 | 8×16) | top (counter 4 | 64×16 | 10×16).
- Hash inputs are packed (16-byte values, no padding to words):
  `Th(seed, ADRS, M) = keccak(seed16 | ADRS32 | M)[..16]`; `PRF = Th(seed, ADRS, SK.seed32)`.
  ADRS 32 B: layer4 | tree12 (4 zero + u64) | type4 | kp4 | w2 4 | w3 4 (big-endian).
- `PK.seed = keccak("leanSPHINCS" | SK.seed | 0x00)[..16]`, `SK.prf = keccak(... | 0x01)`.
  Signing is deterministic (opt_rand = PK.seed).
- On chain: `LeanSphincsVerifier.verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes sig)`;
  pk words carry the value in the high 16 bytes (low half must be zero).
- Costs: key generation 271,361 permutations (the top tree: `SigningKey` keeps all its levels,
  ~33 KiB); one signing pass 225k–268k permutations (FORS ~74k, two 256-leaf trees ~68k each,
  counter searches); the device signs once (the double-sign / compare defence against the
  grafting-trees fault attack was removed to halve the time) and verifies the result on the
  engine and again on the CPU. Verify: a constant 515 permutations / 491 keccak256 calls; the
  verifier alone ~130k gas, a full QuazarAccount VERIFY frame 136.7k (devnet receipt).
- Key derivation (quazar-signer): `root = HMAC-SHA512("quazar/leansphincs/v1", bip39_seed)`,
  `SK.seed = HMAC-SHA512(root, "sk_seed" | account_be32 | generation_be32)[..32]`
  (pinned in `crates/signer/tests/derivation-pin.txt`).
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
  reset; attempts on one-way counter 232, record in slots 304/305. Public keys: slots 306..313 hold
  each account's generation-0 key record (`Signer::public_key_record`: PK.root + a seed-keyed tag),
  loaded at boot so a restart builds no key (SET_ASSET 0x14: the token shown on the home screen). NEW_WALLET 0x15 (a brand new or erased device has no seed: it makes none by itself, answers NO_WALLET 15 to everything needing it until NEW_WALLET shows the 24 words on its screen, or RESTORE; WIPE returns to that state; GET_SECURITY v3 has a `wallet` byte), SHOW_PHRASE 0x0A (PIN first), SHOW_KEY 0x16 (PIN first, an account key's SK.seed as hex on the device only; refused in passphrase mode),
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
  (IRREVERSIBLE, never run it unasked). Signing is stateless (leanSPHINCS, 2^30 per key): no
  signature counters, no budget, no GET_STATUS (0x04 is free; the old C12 firmware's per-key
  counters 200..231 are left untouched, the PIN counter stays at 232). Rotation: account
  contract `rotateKey` to the next generation, only to this device's own next key
  (`keypolicy.rs`), optional (to retire a key). Signing runs behind the approval and PIN screens
  (scoped thread; `CANCEL` flag via `Permutation::cancelled` stops it on reject/timeout/wrong
  PIN). SET_HOME 0x13: the companion sends balance + address (+ factory, verifier, account init
  code); the device recomputes the CREATE2 address from its own key and flags a mismatch. The
  signer remembers every built key's public key, so GET_PUBLIC_KEY never rebuilds an evicted key.
  `make test-emu` runs its own bridge on 7621/7631, so a board bridge on 7620/7630 can stay up. The companion finds the current generation by matching the account's
  on-chain `publicKey()` to the device's keys. PROG approves an approval screen (`prog.rs`).
- Gas sponsorship: sponsored tx prefix = [VERIFY flags 2 sender 250k, VERIFY flags 1 sponsor
  40k]; the sponsor's account pays if `sender.sponsoredBy(sigHash, sponsor)`, set beforehand by
  the sponsor's leanSPHINCS tx calling `recordSponsor(sigHash)` on the sender (EIP-8141: the validation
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

- `crates/c12` and `crates/lean-sphincs` (and future device crates) stay `no_std` (lean-sphincs
  uses `alloc` for the cached top tree), `#![forbid(unsafe_code)]`
  unless a hardware driver needs `unsafe` (keep that in the driver crate).
- Device-side signing goes through `quazar-signer` (domain separation and
  CPU re-verification). Never add an API that signs a bare host-supplied 32-byte value.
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
