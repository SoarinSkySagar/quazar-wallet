# Quazar: notes for coding agents

Post-quantum Ethereum hardware wallet on the Baochip-1x / Dabao board. Read `PLAN.md` for
goals, architecture and milestones; tick milestone boxes there as work lands.

## Repos and boundaries

- This repo (`~/work/baochip/quazar`) holds all wallet project code.
- `~/work/baochip/pq-wallet` is the **devnet only** (devnet.sh, send-frame-tx.mjs, Dora and
  Skandha submodules). Do not commit there and do not add project code there.
- `~/work/baochip/xous-core` (also upstream betrusted-io/xous-core): Xous OS, `dabao` build
  target (`cargo xtask dabao <app>`), Baochip drivers (`libs/bao1x-api/src/sce/combohash.rs`),
  Baochip PQ boot (`bao1x-boot/PQ.md`, `slh-dsa-bao1x`).
- Chip RTL: github.com/baochip/baochip-1x (`rtl/modules/crypto_hash/rtl/hashcore_sha3.sv`,
  `rtl/modules/crypto_top/rtl/combohasha.sv`).
- C12 reference: github.com/lfglabs-dev/SPHINCS- (`legacy/src/SPHINCs-C12Asm.sol`,
  `script/jardin_spx_signer.py`). **No licence file: never copy its code into this repo.**
  Use it only to generate test vectors (`tools/gen_c12_vectors.py`) and to compare against.

## Commands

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

Devnet (from `~/work/baochip/pq-wallet`): `./devnet.sh up` (default chain, frame txs from
genesis, chain ID 3151908, RPC/explorer URLs via `./devnet.sh info`, funded accounts in
`funded.json`). For C12 accounts raise the verify cap:
`EL_EXTRA_PARAMS="--mempool.max-verify-gas=300000" ./devnet.sh up`, or use `--alt-mempool`.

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
