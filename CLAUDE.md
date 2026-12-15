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
- `benchmarking/`: standalone benchmark firmware for the 14 us Keccak configuration and nothing else (its own
  workspace, not built by `cargo test`); see its README.
- Chip RTL: github.com/baochip/baochip-1x (`rtl/modules/crypto_hash/rtl/hashcore_sha3.sv`,
  `rtl/modules/crypto_top/rtl/combohasha.sv`).
- leanSPHINCS specification: github.com/ethereum/lean-sphincs (`formal/Scheme/Spec.lean` is the
  normative file; also `evm/src/LeanSphincs.sol`, the generated verifier we deploy), pinned at
  commit f3b25a4 (Spec.lean identical at 164608f, which the reference Rust crate leansphincs-rs
  pins). Its known answer (`formal/Tests/Spec.lean`) is in `crates/lean-sphincs/tests/vectors/`
  (see `NOTICE.md` there). The older parameter set (n = 16, 7,740 B signatures, EthLib commit
  b35d9e0) is gone: EthLib dropped leanSPHINCS on 2026-12-04.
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

## leanSPHINCS facts (do not change without the spec's known answer and the verifier agreeing)

- SLH-DSA (FIPS 205) on keccak256 and SHAKE256, hash values n = 18 bytes. FORS k = 16 trees of
  height a = 10. WOTS+C: v = 36 chains of 16 positions (w = 16), digit sum T = 340, a 4-byte
  counter instead of a checksum (the least counter whose encoding is a codeword). Hypertree
  layers 5 / 5 / 18 (bottom to top), h = 28; the signer prunes the top tree to its first 2^10
  leaves (standard profile, b = 10: 340,000 signatures per key, enforced by the caller; b changes
  the public key). Messages are 36 bytes.
- PK 36 B = P 18 | root 18. Signature 5,646 B = R 18 | 16 × (secret 18 | path 10×18) | layer 0,
  layer 1 (counter 4 | 36×18 | 5×18) | layer 2 (counter 4 | 36×18 | 10 tree siblings + 8
  surrogates, 18×18).
- Hashes are packed: `Th(P, ADRS, x) = keccak256(P18 | ADRS22 | x)[..18]`; secrets (WOTS chain
  starts, FORS leaves, surrogates) are one SHAKE256 call each, `SHAKE256(P | ADRS | SK.seed)`.
  ADRS 22 B (compressed): layer1 | tree8 | type1 | kp4 | w2 4 | w3 4 (big-endian); types 0-6 are
  FIPS 205's, 7 ENCODING, 8 SURROGATE, 9 KEYS. H_msg = keccak256(R | P | root | FRAME | m) with
  FRAME = 0x00 0x28 "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (one block; the digest also picks the
  hypertree leaf and the 16 FORS indices, and the signer's randomizer search retries R until the leaf
  is among the kept ones, ~256 tries).
- Key: `o = SHAKE256("leanSPHINCS" | 0^6 | b | ADRS(KEYS) | SK.seed, 50)`, P = o[..18],
  SK.prf = o[18..]; signing is deterministic.
- Our messages are 32-byte digests: the 36-byte message is the digest then four zero bytes
  (`quazar_lean_sphincs::message_of`; in the account `m1 = 0`).
- On chain: `LeanSphincsVerifier.verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes sig)`
  (selector 0xf2fd7e98; the contract is upstream's generated one, renamed); key words carry the
  18 bytes in the high bytes (low 14 must be zero). The account stores them in slots 0 and 1.
- Costs (permutations, all through `hash::Permutation`, so the combohash engine does the work):
  key generation ~565,000 (the top tree: `SigningKey` keeps all its levels, ~37 KiB); one signing
  pass ~77,000 (FORS ~35k, two 32-leaf trees ~17.7k each, ~5k counter searches, ~256 randomizer
  tries); the device signs once (no double-sign defence against the grafting-trees fault attack)
  and verifies the result on the engine and again on the CPU. Verify: a constant 829 permutations
  / 812 keccak256 calls; the verifier alone ~82k gas.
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
- Approval: firmware feature `vdisplay` (default: a window on the laptop). `panel` feature: ST7789 on SPI2 +
  buttons PB1/PB2 (`panel.rs`), **run on the real board**. `SCREEN=panel` (`make flash SCREEN=panel`) builds
  `./build.sh device --vdisplay=false --panel-udma`: the screen is drawn through the chip's hardware SPI2 and the
  buttons are polled by the CPU, so the BIO cores go to signing (three) and the tripwire (one). That is the variant
  that works on the real ST7789; the BIO display engine (`--panel` alone) leaves it blank on this board. Neither ->
  signing refused. Boot screen: QUAZAR + "Booting..." with a loading bar (the current account's key progress).
  Input screens (`Screen::Input`, ui kinds 3 PIN / 4 other) take the two buttons as bits
  (left 0, right 1); flows in `flows.rs` behind the `Io` trait (unit tests script the presses):
  8-bit signing PIN (SET_PIN 0x0E set/change, RESET_PIN 0x0F = 24 words then new PIN), asked after
  Approve on every SIGN_*; NO_PIN 13 / PIN_LOCKED 14; 5 wrong -> signing locked (no wipe) until a
  reset; attempts on one-way counter 232, record in slots 304/305. Public keys: slots 306..313 hold
  each account's generation-0 key record (`Signer::public_key_record`: PK.root + a seed-keyed tag),
  loaded at boot so a restart builds no key (SET_ASSET 0x14: the token shown on the home screen). NEW_WALLET 0x15 (a brand new or erased device has no seed: it makes none by itself, answers NO_WALLET 15 to everything needing it until NEW_WALLET shows the 24 words on its screen, or RESTORE; WIPE returns to that state; GET_SECURITY v3 has a `wallet` byte), SHOW_PHRASE 0x0A (PIN first), SHOW_KEY 0x16 (PIN first, an account key's SK.seed as hex on the device only; refused in passphrase mode),
  RESTORE 0x0B (binary search over the BIP-39 list), WIPE 0x0C (also on a tripwire-locked device: it clears the trip,
  the new wallet needs a restart with the wire right), PASSPHRASE 0x0D (RAM only).
  No pairing: the bridge relays for any local client (the user chose this). Emulator tests set
  PIN 0b1011_0010, then change it.
- SIGN_TX engine bit 7 = token hints (symbol/decimals, shown "from the app").
- Signing waits on an approval screen (60 s timeout), then the PIN. `tools/quazar_display.py
  [--emu]` draws the screen + Approve/Reject and is the bridge to the device on 127.0.0.1:7620;
  the client and `dabao-tx.mjs` go through it by default. The chip renders the screen
  (`screen.rs`, embedded-graphics, 240x280 (the whole glass of the 1.69" ST7789 panel), 16-colour palette; seven-segment digits for numbers; `Screen` enum: Idle / Approval / Result); the window
  only maps palette indices to pixels. DISPLAY_POLL / DISPLAY_INPUT carry RLE rows y0..y1 (only
  changed rows when the window has the last frame) + palette. Preview: `QUAZAR_SCREENS=dir
  cargo test --release dump_screens`. On-screen REJECT / APPROVE are labels for two physical
  buttons, not touch targets.
- Client: `tools/.venv/bin/python tools/quazar_client.py [--hid|--port 7610] info|pubkey|security|
  sign-test|bench|compare|keccak-bench` (venv: `tools/requirements.txt`, pygame + hidapi); `sign-test` uses the pool
  by default (engine byte 2).
- On-chip state: seed (TRNG) AES-KWP wrapped by the keystore under the chip master key in app slots
  302/303 (older plain seeds in 300/301 are migrated and wiped, `storage.rs`); chip lifecycle
  (developer/paranoid/PQ-boot/alarms) read at boot by `security.rs`, CMD_GET_SECURITY 0x09, shown
  on the idle screen and in the companion; every signature re-verified with SoftKeccak on the CPU
  (`Policy::cpu_check`). Boot1 tools: `make audit` (read-only), `make harden WHAT=...`
  (IRREVERSIBLE, never run it unasked). Signing is stateless (leanSPHINCS, 340,000 per key, not counted): no
  signature counters, no budget, no GET_STATUS (0x04 is free; the old C12 firmware's per-key
  counters 200..231 are left untouched, the PIN counter stays at 232). Rotation: account
  contract `rotateKey` to the next generation, only to this device's own next key
  (`keypolicy.rs`), optional (to retire a key). Signing runs behind the approval and PIN screens
  (scoped thread; `CANCEL` flag via `Permutation::cancelled` stops it on reject/timeout/wrong
  PIN). SET_HOME 0x13: the companion sends balance + address (+ factory, verifier, account init
  code); the device recomputes the CREATE2 address from its own key and flags a mismatch; a SET_HOME / SET_ASSET that
  switches to an account whose key isn't built builds it first on a KEY screen (`App::show_account`). The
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
- Device signing rules (security review, 2026-11-13; batches added 2026-12-11): up to 8 calls per tx, one VERIFY frame, each call on its own review page (REJECT / NEXT) before the one approval + PIN, calls decoded in `calls.rs::page`; a long UTF-8 personal_sign message (a Sign-In with Ethereum text) is read in pages of 7 lines (up to 10 pages) instead of BLIND; 
  rotateKey only as the exact checked single call (contract also requires calldatasize 68,
  recordSponsor 36); SIGN_TEST signs a domain-separated digest, never valid on chain; calls
  decoded in `calls.rs`, anything undecodable shown with an amber BLIND heading.
- Clear signing (ERC-7730, `clear.rs`, `tools/clear-release.mjs`, `clear/*.json`): descriptors are
  compiled to signed leaves (descriptor / token), Merkle tree (keccak256, sorted pairs), root signed
  by the **release key** (`tools/.release-seed`, gitignored; leanSPHINCS; its public key is
  `firmware/.../clear_pk.bin`, committed: a new key means rebuild + reflash). The companion
  (`core/src/clear.ts`, `clear.json`) sends SET_CLEAR_ROOT (0x17: root + signature, once per device
  boot) and, with SIGN_TX engine bit 6, the descriptors a transaction needs with their proofs; the
  device refuses a bundle whose proofs fail, shows a call with a verified descriptor on review pages
  ("Words from a signed descriptor", the contract address always) and any other call the old way
  (`calls.rs` or BLIND). `make deploy` re-makes the release (leaves name the devnet's contracts).
  Supported ERC-7730 (calldata descriptors): `includes`, `$ref` and constants (resolved by the tool),
  the function's ABI with tuples and arrays (leaf kind 4 also carries the contract's name, `metadata.contractName`, and
  the function's signature, shown as "Contract: DemoBoard" / "Function: post(string)"; the leaf carries the types; the device walks paths like
  `orders.[].amount`, `[n]`, `[a:b]`, byte slices, `#.` and group fields over arrays), `@.value/@.to/@.from`,
  `visible` rules, and the formats raw, addressName, amount, tokenAmount (with threshold messages),
  date, unit, duration, enum, nftName, tokenTicker, chainId and calldata (inner calls, 2 deep). Not
  read: EIP-712 typed-data descriptors (typed data is still shown as hashes), `addressName` name
  lookups (the address is shown), tokenAmount without a token, a few enum/visible forms. On the EF
  registry (684 files, 15,987 functions) the tool compiles 96.7% (`node tools/clear-release.mjs --stats
  --registry <checkout>/registry`); the device reads real Aave and Uniswap descriptors in its tests
  (`clear/registry.rs`). A token with no signed entry shows raw units with a warning.
- Tripwire (`tripwire.rs`, `biowire.rs`, TRIPWIRE 0x18 = status only): a wire between PC11 (sender, header pin 4)
  and PC10 (receiver, pin 5), **always on**, no setting, nothing to arm or disarm. A **BIO core** watches it (the
  project's BIO I/O piece): it drives a xorshift32 stream seeded from the TRNG on PC11 (BIO 27), reads every bit back
  on PC10 (BIO 26, pull-up on), about a million bits a second, latches any wrong bit (never cleared) and reports to
  FIFO3 every 2^20 bits; a host thread reads the reports (a flagged one sets `biowire::TRIPPED` and CANCEL; no
  report for 5 s counts as a trip too). It takes one BIO core + FIFO3, so the signing pool keeps three (FIFO0..2).
  Without a free core (BIO-panel build, `bio-selftest`) or in the emulator, the CPU test (64 random bits) runs
  instead. Checked at boot, every 3 s while idle (the worker's `recv_timeout`), before every command that is not
  VERSION/INFO/SECURITY/TRIPWIRE/RESET_PIN, and right after the PIN before a signature leaves. A failed check
  **trips** (with a wallet): state saved in slot 314 (`tripwire::SLOT`), the PIN tries burned on the one-way counter
  (`storage::burn_pin_tries`, same lock as five wrong PINs), locked screen, every other command answers status 16;
  putting the wire back changes nothing. Unlock = PIN reset with the 24 words, only while the wire reads right (after
  a restart: the core's latch holds until then). No wallet yet: refused until the wire reads right, no lock. On the
  board (jumper PC11 to PC10): BIO core watching, signing 3.6 s beside it, a pulled jumper tripped it (PIN tries 0,
  status 16), the jumper put back and a restart left it locked; the PIN reset with the words wasn't run on hardware. The emulator's `SimWire` reads noise while
  `<QUAZAR_STATE>.tripwire-cut` exists (emu-test cuts it). Not covered: an attacker who relays the
  sender's pattern in real time, or who edits the keystore slots (the lock rests on the one-way counter).
- usb-bao1x drops HID reports written before the host read the previous one (5 ms poll):
  replies are paced at 8 ms/report.
- Keccak backends measured: CPU (`keccak` crate) 70 us, combohash engine 81 us, BIO core with the compiled C worker
  492 us per permutation. Engine layout: no OPT3 swap, lane high half first. The signer batches its work
  (`Permutation::permute_many_lanes` / `chains`) through the pool (`pool.rs`): the CPU assembly kernel
  (`crates/keccak-fast`), the engine and **three** BIO cores (`biopool.rs`, FIFO0..2, claimed per signature), about
  about 2.8 s per signature on the board in the panel build at 700 MHz (2.7-2.8 s measured, up to 3.7 s when the PIN
  screens are being pressed while it still signs; overclocked to 800 MHz with
  `OVERCLOCK=1` / `build.sh --overclock`, a special case: 2.32-2.44 s, see below; ≈2.0-2.2 s of it in batches; the panel renders a frame
  only when the screen changes and progress moves in 5% steps; the 16 FORS trees are built in groups of 4, their
  secrets squeezed side by side, so only ~250 permutations per signature run one at a time; 14.3 us/permutation is the pure-chain rate of
  `benchmarking/`, the signature's small batches and serial parts can't reach it). Key builds (the top tree, 565,000
  permutations, once per account per restart): with a stored public-key record the pool builds it (~13-17 s) and
  `Signer::prepare_checked` keeps it only if its public key equals the record, else the CPU builds it (~40 s; also the
  first build of a brand-new account). The worker builds the current account's key (`idle_path`, moved by SET_HOME)
  ahead, after boot (on the boot screen) and after each request (`App::prebuild`). Heap: Xous caps a process at 512 KiB;
  `main` raises it to 1 MiB (AdjustProcessLimit) because two cached keys + 280-row frames + batches peak ~640 KiB
  (going over the cap aborted the app: the multi-account freeze).
  Pool safety: `biopool::give` holds back a job's last word until the core has read the rest (waiting for level 0
  after the whole job raced with the result and dropped the BIO cores); a unit holding a job over 300 ms is left out
  and its work requeued; the loop yields while it only waits (a stalled unit used to spin it forever and freeze the
  app). STATS 0x45 (pool counters, `pool::STATS`) and REBOOT 0x44 (dev: reset, so `tools/flash.sh` reflashes a
  boot-wait board without a replug) are answered on the USB thread; `tools/sign_loop.py` signs or approves in a loop
  and prints them.
- Clock: 700 MHz fclk / CPU 350 MHz by default (the loader's `DEFAULT_FCLK_FREQUENCY` in xous-core). `OVERCLOCK=1`
  (`build.sh --overclock`) builds for 800 / 400 MHz (core 0.893 V) by changing that constant only during the build
  (never commit it in the submodule): signing ~2.4 s, no glitch alarms; a REBOOT from 800 MHz once left the board off
  USB until a power cycle. Quote 700 MHz times everywhere and the overclocked ones as the special case.
- App size: `apps.img` must fit APP_RRAM_LEN (0xDA000 + 768 = 893,696 B); a bigger image flashes fine and then never
  starts (USB up, no answer). `build.sh` checks it. SHA-512 crates are built for size, the BIO self-test is behind
  the `bio-selftest` feature and the release profile has `panic = "abort"` (no unwind tables: ~80 KB) to stay under it.
- BIO cores in the shipped builds: the tripwire core (`biowire.rs`, FIFO3, pins BIO 27/26 = PC11/PC10) and three
  Keccak workers claimed per signature (`biopool.rs`, FIFO0..2). BIO display/button engines (`bioio.rs`,
  `bioproto.rs`, `--panel` builds only): display engine (FIFO2 in, BIO pins 16-19 = PC0-3, opcodes
  cmd/data/run/pal/sync), button engine (FIFO3 out, BIO 1/2 = PB1/PB2, 1 kHz, 10 ms debounce, event
  `0x8000_0000|btn<<24|held_ms`); with them the pool gets FIFO0/1 and the tripwire falls back to the CPU. One FIFO
  mapping per process (`Fifos`). Hand-written BIO assembly: check it with
  `xous-core/libs/bio-lib/erratum_check.py` (a shift or immediate whose low five bits are 20 hangs the core). Self-test CMD 0x12 / `make bio-test` (firmware built with `--features bio-selftest`) with capture + drive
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
