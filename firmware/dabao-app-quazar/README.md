# dabao-app-quazar

Quazar on the dabao, first stage ("hello C12"): a Xous app that signs with SPHINCS- C12
(`quazar-signer` over `quazar-c12`, software Keccak) and answers a host over USB HID, or over
TCP in the emulator. Structure follows `ethereum-app/dabao-app-eth-burner`.

**Seed and counters (on the device):** on first boot the app creates 32 bytes of entropy from
the chip TRNG and stores it in keystore application slots 300/301 (later boots load it). Each key
has a hardware **one-way counter** (index 200 + account×8 + generation) that is incremented
before every signature, so the budget (8,192 per key) survives reboots and can't be rolled back.
Each signature permanently advances that counter. The emulator keeps both in a host file.

**Approval (virtual display):** every signing request first shows an approval screen and waits
for **Approve** or **Reject** (60 s timeout = reject); rejected or timed-out requests sign nothing
and use no counter step. Until a real OLED + buttons exist, the screen is drawn on the laptop by
`tools/quazar_display.py` (firmware built with `--vdisplay`, the default). That window is also the
bridge to the device: other tools connect through it on 127.0.0.1:7620. It is a development
stand-in, not a trust boundary: the laptop draws it. Built with `--vdisplay=false` (and no real
display), the firmware refuses to sign.

**The screen is rendered on the chip** (`src/screen.rs`, `embedded-graphics`) into a 128x64
1-bit framebuffer in the SSD1306 page layout. The window only turns those 1,024 bytes into
pixels; a real OLED will receive the same bytes. Polls return the frame only when it changed
(an unchanged poll is 14 bytes), and a button press returns the chip's new screen in the same
round trip.

**Still development:** the screen shows a confirmation code from the sig hash, not the decoded
transaction (on-device frame-tx decoding is PLAN.md M2), and the seed can't be backed up yet.
Devnet / test funds only.

| Command (`tools/quazar_client.py`) | Does |
|---|---|
| `version` | app version |
| `info` | seed origin, counter storage, budget, which Keccak engines are available |
| `pubkey [--account N] [--generation N]` | pkSeed / pkRoot (the account contract's bytes32 words) |
| `status [...]` | signatures used / remaining on that key |
| `sign-test [--hash 0x..] [--rpc URL --verifier ADDR]` | signs, then verifies with the Rust verifier (and on chain if given) |
| `bench [-n N]` | N signatures, timings |
| `keccak-probe` | runs the combohash engine on a test state in every lane layout and reports which is Keccak-f[1600] |
| `keccak-bench [-n N]` | permutation time on the CPU vs the combohash engine, plus an equality check |
| `compare` | one signature each with CPU, engine, engine+CPU; prints times |
| `sign-test --hw` / `--parallel` | sign on the combohash engine / engine and CPU together |

Long jobs answer `PENDING` with live progress (job, Keccak permutations, elapsed); the client
polls and prints a progress line, and warns if the count stops moving.

## Measured on a Dabao (2026-11-12)

| | Keccak-f[1600] | Hardened C12 signature |
|---|---|---|
| software on the CPU | 70 µs | 6,074 ms |
| combohash engine (SHA3 mode) | 81 µs | 6,841 ms |
| **engine + CPU in parallel** (paired hashes) | – | **4,162 ms (1.46×)** |
| BIO core (PicoRV32, C Keccak) | 492 µs | 38,242 ms |
| BIO core + CPU in parallel | – | 21,405 ms |

The BIO core computes Keccak-f[1600] correctly (`keccak-bench` checks it against software) but
is ~7x slower than the CPU: no pipeline (~3 cycles/instruction), 15 registers, 64-bit lanes
split into 32-bit halves. It is not a speed win for hashing; see PLAN.md for better uses.

* The engine output equals Keccak-f[1600] (`keccak-probe`): no DMA byte swap, each 64-bit lane
  stored high 32-bit half first in the SCE MSG/HOUT segments.
* One signature = two signing passes + verify-after-sign (fault hardening), ~76k permutations;
  90% of a pass runs as independent pairs, so the engine and the CPU work at the same time.
* HID: `usb-bao1x` drops a report written while the previous one is still unread (endpoint
  polled every 5 ms), so replies are paced at 8 ms per report (~1.4 s for a signature).

Protocol: see `src/protocol.rs` (`len u32 || 0x51 || cmd || payload`, 64-byte HID reports).

## Manual test

Paths below assume `~/work/baochip/{quazar,xous-core}`.

### 0. One-time setup

```bash
cd ~/work/baochip/quazar && cargo build --release -p quazar-c12-cli    # verifier used by the client
python3 -m venv tools/.venv && tools/.venv/bin/pip install -r tools/requirements.txt   # pygame + hidapi
```

Build options: `./build.sh [emu|device|all] [--vdisplay[=true|false]]` (default `--vdisplay=true`).

### 1. Emulator (no board)

```bash
cd ~/work/baochip/quazar/firmware/dabao-app-quazar && ./build.sh emu
cd ~/work/baochip/xous-core && cargo xtask dabao-emu ~/work/baochip/quazar/firmware/dabao-app-quazar/target/release/quazar
```

Wait for `listening on 127.0.0.1:7610`, then open the device window (second terminal):

```bash
cd ~/work/baochip/quazar && tools/.venv/bin/python tools/quazar_display.py --emu
```

and use the device through it (third terminal); approve or reject in the window:

```bash
cd ~/work/baochip/quazar
tools/.venv/bin/python tools/quazar_client.py info
tools/.venv/bin/python tools/quazar_client.py sign-test     # click APPROVE (or REJECT) in the window
tools/.venv/bin/python tools/quazar_client.py status
```

Stop the emulator with Ctrl-C.

### 2. Board

Build the images (this replaces the eth-burner images in xous-core's target directory):

```bash
cd ~/work/baochip/quazar/firmware/dabao-app-quazar && ./build.sh device
```

Flash: plug the dabao in (it starts in the bootloader and mounts `BAOCHIP`; if it starts the
app instead, hold PROG while plugging in), then:

```bash
cd ~/work/baochip/xous-core/target/riscv32imac-unknown-xous-elf/release
cp loader.uf2 xous.uf2 apps.uf2 /media/$USER/BAOCHIP/ && sync
```

Press PROG to start Xous with Quazar. `lsusb | grep 1d50` should show `1d50:6197 … Dabao HID`.
Open the device window (it owns the USB connection):

```bash
cd ~/work/baochip/quazar && tools/.venv/bin/python tools/quazar_display.py
```

Then, in another terminal (approve each signature in the window):

```bash
cd ~/work/baochip/quazar
tools/.venv/bin/python tools/quazar_client.py info
tools/.venv/bin/python tools/quazar_client.py sign-test --hw --parallel   # ~4 s on the chip after APPROVE
tools/.venv/bin/python tools/quazar_client.py status
```

A transaction on the devnet, approved on the device screen:

```bash
node tools/dabao-tx.mjs --rpc http://127.0.0.1:<EL port> --dora http://127.0.0.1:<Dora port>
```

The public key must equal the emulator's (same test phrase). Boot logs, including the account
0 key and signing times, are on the serial console (PB13/PB14, 1,000,000 baud).

### 3. On-chain check (optional)

With the devnet up (`./devnet.sh info` in pq-wallet gives the RPC):

```bash
cd ~/work/baochip/quazar
RPC=http://127.0.0.1:<EL RPC port>
VERIFIER=$(cast send --rpc-url $RPC --private-key 0xbcdf20249abf0ed6d944c0288fad489e33f66b3960d9e6229c1cd214ed3bbe31 --json \
  --create $(jq -r .bytecode.object contracts/out/C12.sol/C12Verifier.json) | jq -r .contractAddress)
python3 tools/quazar_client.py --hid sign-test --rpc $RPC --verifier $VERIFIER   # drop --hid for the emulator
```

Expect `rust verify VALID` and `on-chain C12Verifier.verify -> true`.

### Back to the eth-burner

```bash
cd ~/work/baochip/ethereum-app/dabao-app-eth-burner && ./build.sh device
cd ~/work/baochip/xous-core && cargo xtask dabao ../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release/eth-burner --feature usb-bao1x/generic-hid
```
