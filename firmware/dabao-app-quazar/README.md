# dabao-app-quazar

Quazar on the dabao: a Xous app that signs with leanSPHINCS
(`quazar-signer` over `quazar-lean-sphincs`, on the chip's Keccak hardware) and answers a host over USB HID, or over
TCP in the emulator. Structure follows `ethereum-app/dabao-app-eth-burner`.

**Seed and counters (on the device):** on first boot the app creates 32 bytes of entropy from
the chip TRNG, has the keystore wrap it (AES-KWP under the chip's master key, which never leaves
the keystore) and stores only the wrapped blob in keystore application slots 302/303; a plain seed
from older firmware (slots 300/301) is wrapped on the next boot and its slots wiped. Signing is
**stateless** (leanSPHINCS, 340,000 signatures per key): no signature counters and no budget. The
PIN-attempt count lives in a hardware one-way counter. The emulator keeps both in a host file.

**Accounts and key rotation:** every account (up to 8) and every key (4 per account) is derived
on the chip from the one seed. An account's address comes from its first key; the account
contract's `rotateKey(pkSeed, pkRoot)` switches it to the next key (same address and funds),
signed by the current key. `src/keypolicy.rs` keeps that safe: the device signs a rotation only
if the new key is this account's own next key on this device (a host can't move an account onto
someone else's key). Keys never run out, so a switch is only ever to retire a key.

**Gas sponsorship (EIP-8141 `[only_verify, pay]`):** another Quazar account can pay a
transaction's gas. The sender signs as usual (the screen adds "Gas paid by" and the fee the
sponsor pays). The sponsor's device gets `SIGN_SPONSOR` with both the sponsored tx and its own
approval tx: it decodes both, checks the approval's only call is `recordSponsor(sig hash of the
sponsored tx)` on that tx's sender, shows a SPONSOR screen (whose tx, what it does, the most it
can cost) and signs the approval. The sponsor's pay frame then only asks the sender's account
`sponsoredBy(sigHash, sponsor)` (~6k gas, since the validation prefix may only read the
sender's storage), so a leanSPHINCS sender plus a sponsor fit the 300k verify budget. Plain `SIGN_TX`
refuses `recordSponsor` calls, so an approval can never be signed blind. The pay frame trusts
`sponsoredBy` only from a sender running the same QuazarAccount code (equal `EXTCODEHASH`):
any other contract could answer "yes" and make the sponsor pay for its transactions.

**What the screen shows, and what the device refuses** (`src/calls.rs`, `src/keypolicy.rs`):
up to 8 calls per transaction, each on its own review page before the one approval (so nothing hides behind the
first call); plain
sends show the recipient and amount; ERC-20 `transfer` / `approve` show the recipient or
spender and the amount (UNLIMITED approvals called out); multisig propose / approve / execute /
revoke show what they do. Anything the device can't decode (an unknown function's arguments,
contract code, EIP-712 fields, the end of a long message, binary data) gets an amber
**BLIND** heading. `rotateKey` is signed only as the exact single call to this account's next
key; any other call to it is refused. `SIGN_TEST` (benchmarks) signs
`keccak256(0x19 "quazar test hash" 0x00 || hash)`, never the host's value, so a test
signature is never valid for a transaction or message.

**PROG button:** on the Dabao, pressing PROG during an approval screen approves it, exactly like
Approve on the screen (`src/prog.rs`, polls PC13 through the bao1x HAL server, 60 ms debounce,
a press held since boot is ignored). It does nothing outside an approval. The schematic notes
PROG also disconnects USB; the bridge rides out a short drop while a job runs. Not in the
emulator.

**Approval (virtual display):** every signing request first shows an approval screen and waits
for **Approve** or **Reject** (60 s timeout = reject); rejected or timed-out requests sign nothing
and use no counter step. In the default build the screen is drawn on the laptop by
`tools/quazar_display.py` (firmware built with `--vdisplay`). That window is also the
bridge to the device: other tools connect through it on 127.0.0.1:7620. It is a development
stand-in, not a trust boundary: the laptop draws it. With the real ST7789 and two buttons (the **Panel** build below) the
screen and the buttons are on the device and the bridge opens no window. Built with `--vdisplay=false` and no
panel, the firmware refuses to sign.

**The screen is rendered on the chip** (`src/screen.rs`, `embedded-graphics`) into a 240x280
framebuffer with a 16-colour palette, laid out for the whole glass of the panel: a **1.69" 240x280 ST7789
IPS (SPI)**. Amounts and counters use seven-segment digits drawn as polygons; text uses the X11
bitmap fonts. Screens: home (account, ETH balance and address from the app, the address checked against the device's own key), approval (send / contract call /
deploy / message / typed data / test hash: amount large, full recipient address, fee, chain +
nonce, a countdown bar that turns amber then red), and results (APPROVED / SIGNED green,
REJECTED / FAILED red, TIMED OUT amber). The "< REJECT" / "APPROVE >" labels at the bottom sit
over the two physical buttons (left / right); they are not touch targets.

The chip sends the window only the rows that changed, run-length encoded (`byte = colour << 4 |
run-1`, long runs `colour << 4 | 15, run-16`) with the palette: a full frame is 3-4.5 KB, a
countdown tick a few hundred bytes, an unchanged poll 14 bytes. A button press returns the
chip's new screen in the same round trip. The panel gets the same frame, each index
expanded to RGB565. Preview every screen without a device:
`QUAZAR_SCREENS=/some/dir cargo test --release dump_screens` (writes PPMs).

**Wiring** (as run on the board; Dabao header, `docs/pinout/pins.csv` in baochip/dabao; the same SPI2 pins
Baosec uses for its display, `bao1x-hal/src/board/baosec.rs`):

| ST7789 module | Dabao pin | Pad |
|---|---|---|
| SCL / SCK | 14 | PC0 (SPI2 CLK) |
| SDA / MOSI | 12 | PC1 (SPI2 D0) |
| DC | 11 | PC2 |
| CS | 10 | PC3 (SPI2 CS0) |
| RES | 34 | PB4 |
| BLK | 35 | PB5 |
| VCC | 36 | 3V3 (MT3406 buck; the panel draws ~20-40 mA) |
| GND | 38 | GND |

Buttons: left (0 / Reject) on PB1 and right (1 / Approve) on PB2 (pins 29 / 31), each to GND
(the chip's pull-ups hold them high). The driver (`src/panel.rs`) follows xous-core's SH1107
one for the SPI master.

**Signing PIN and recovery (on the device, two buttons: left = 0, right = 1):** an 8-digit
binary PIN asked after Approve on every signature (set it from the companion's first-time
setup; 5 wrong in a row lock signing until it is reset with the 24 words; attempts on a
one-way counter), Change PIN, Forgot PIN (this wallet's 24 words, then a new PIN), the 24
recovery words after the PIN, restore word by word (binary search over the BIP-39 list), a
passphrase wallet, and erase. See `src/flows.rs` and the walkthrough, section 6.8.

**Panel:** `./build.sh device --vdisplay=false --panel-udma` (what `make flash SCREEN=panel` runs) builds for the
ST7789 + two buttons wired as above (`src/panel.rs`): the screen is drawn through the chip's hardware SPI2 and the
buttons are polled by the CPU, so the BIO cores stay free for signing (three) and the tripwire (one). This is the
variant that works on the real panel.
`--panel` alone uses the BIO display engine and button engine instead, which leave this panel blank on the board.

**Still development:** devnet / test funds only.

| Command (`tools/quazar_client.py`) | Does |
|---|---|
| `version` | app version |
| `info` | seed origin, state storage, scheme, which Keccak engines are available |
| `pubkey [--account N] [--generation N]` | pkSeed / pkRoot (the account contract's bytes32 words) |
| `sign-test [--hash 0x..] [--rpc URL --verifier ADDR]` | signs, then verifies with the Rust verifier (and on chain if given) |
| `bench [-n N]` | N signatures, timings |
| `keccak-probe` | runs the combohash engine on a test state in every lane layout and reports which is Keccak-f[1600] |
| `keccak-bench [-n N]` | permutation time on the CPU vs the combohash engine, plus an equality check |
| `compare` | one signature each with CPU, engine, engine+CPU; prints times |
| `sign-test --hw` / `--parallel` | sign on the combohash engine / engine and CPU together |

Long jobs answer `PENDING` with live progress (job, Keccak permutations, elapsed); the client
polls and prints a progress line, and warns if the count stops moving.

## Measured on a Dabao

At the chip's default clock (700 MHz, CPU 350 MHz), leanSPHINCS (n = 18, about 77,000 Keccak permutations per
signature): **about 2.8 s per signature** with the CPU, the
engine and three BIO cores hashing together (`src/pool.rs`), and about **15 s to build an account's top tree** (565,000
permutations) on the same units, kept only if its root matches the account's stored public key (otherwise, and for an
account's very first key, about 40 s on the CPU). The tree is built ahead, once per account per restart: the current
account's on the boot screen, another account's on a KEY screen when the app switches to it. Per permutation: the CPU's
assembly kernel 58 µs (the `keccak` crate 70 µs), combohash engine 81 µs, a BIO core with the hand-written assembly
worker about 107 µs (three of them in the pool). The
fastest the chip has been made to go is in [`benchmarking/`](../../benchmarking): the CPU assembly kernel, the
engine and four BIO cores on whole hash chains reach 14.3 µs per permutation.

**Overclocked, a special case** (`./build.sh device --overclock`, `make flash OVERCLOCK=1`): 800 MHz, CPU 400 MHz, core
voltage 0.893 V (the vendor's overclock point; `build.sh` sets `DEFAULT_FCLK_FREQUENCY` in xous-core for that build
only). CPU 52 µs, engine 73 µs a permutation; a signature 2.32-2.44 s (mean 2.4 s), no glitch alarms, every result
checked as usual; the device clock still agrees with the host's. A soft restart from 800 MHz once left the board off
USB until a power cycle (the next try came back). Not the default.

The earlier scheme (SPHINCS- C12, 2026-11-12), for comparison of the units:

| | Keccak-f[1600] | Hardened C12 signature |
|---|---|---|
| software on the CPU | 70 µs | 6,074 ms |
| combohash engine (SHA3 mode) | 81 µs | 6,841 ms |
| **engine + CPU in parallel** (paired hashes) | – | **4,162 ms (1.46×)** |
| BIO core (PicoRV32, C Keccak) | 492 µs | 38,242 ms |
| BIO core + CPU in parallel | – | 21,405 ms |

That BIO core ran Keccak-f[1600] in C (`firmware/bio/keccak`): correct, but ~7x slower than the CPU (no pipeline,
~3 cycles/instruction, 15 registers, 64-bit lanes split into 32-bit halves). The hand-written assembly worker that
replaced it (`firmware/bio/keccak-asm/gen_bio.py`: bit-interleaved, lane complementing, whole chains on the core)
takes about 107 µs, which is what makes three BIO cores worth having in the pool.

## The BIO cores

In the shipped builds all four BIO cores work: three hash for the signer, one runs the tripwire (custom I/O).

| Core | Program | Pins (BIO = pad) | FIFO |
|---|---|---|---|
| **tripwire** (always) | `src/biowire.rs`, hand-written assembly | send 27 = PC11 (header pin 4), receive 26 = PC10 (pin 5, pull-up) | reports out on FIFO3 (the TRNG seed in) |
| **Keccak workers** (three, per signature) | `src/biofast.rs`, generated by `firmware/bio/keccak-asm/gen_bio.py` | none | FIFO k in and out for the core on FIFO k (k = 0, 1, 2), turns by event bits |
| display engine (`--panel` only) | `firmware/bio/display/main.c` | SCK 16 = PC0, MOSI 17 = PC1, DC 18 = PC2, CS 19 = PC3 | commands in on FIFO2 |
| button engine (`--panel` only) | `firmware/bio/buttons/main.c` | left 1 = PB1, right 2 = PB2 (active low, pull-ups) | events out on FIFO3 |

* **Tripwire:** the core takes a 32-bit seed from the TRNG, then forever steps a xorshift32 generator, drives its
  low bit on PC11, waits about a microsecond and reads PC10: about a million bits a second. A bit that comes back
  wrong latches a flag the core never clears; every 2^20 bits it pushes a report (the flag and a count) to FIFO3. A
  host thread reads them: a flagged report, or none for 5 s, trips the device (`src/tripwire.rs`: the PIN tries
  burned on the one-way counter, LOCKED, status 16; the wire going back changes nothing). Hand-written around the BIO
  decoder's errata; `python3 xous-core/libs/bio-lib/erratum_check.py firmware/dabao-app-quazar/src/biowire.rs`
  checks it. A build with no free core (`--panel`, `bio-selftest`) and the emulator test the wire from the CPU
  instead (64 random bits per check). On the board: the jumper pulled tripped it (PIN tries 0, status 16), put back
  and restarted it stayed locked.
* **Keccak workers** (`src/biopool.rs`): claimed for one signature at a time and handed back (scrubbed) after it. A
  job's last word is held back until the core has read the rest, so a result can't be mistaken for unread input.

The display and button engines are C (`firmware/bio`, built with `cd firmware/bio && python -m ziglang build
-Dmodule=<name>`, Zig 0.15.2; the generated `<name>/<name>.rs` is checked in). The real ST7789 stays blank with the
display engine, so the panel build in use (`--panel-udma`) doesn't load them:

* **Display engine** (`src/bioproto.rs` encodes, `src/bioio.rs` drives): command words, bits
  31:28 the opcode: `0x1` command byte (DC low), `0x2` data byte, `0x3` run (palette index,
  count), `0x4` palette entry (RGB565), `0x6` sync (echoed on FIFO3). The core expands each
  run to RGB565, high byte first, SPI mode 0; its clock divider sets SCK (quantum = 2 ×
  SCK). The `--panel` build (`src/panel.rs`) uses it at 10 MHz and falls back to the uDMA SPI
  master if the BIO can't be claimed.
* **Button engine:** a 1 kHz quantum; a level counts after 10 stable samples; on each
  release it pushes `0x8000_0000 | button << 24 | held_ms`. The `--panel` build turns those into
  the same inputs as the window's buttons (right = 1 / Approve).
* **Measured on a Dabao** (BIO clock 700 MHz, `make bio-test`): the SPI output is bit-exact
  (every byte and DC level) at 250 kHz, 1 MHz and 4 MHz SCK; throughput 1.0 / 4.0 / 9.6
  Mbit/s at 1 / 4 / 10 MHz, topping out at ~12.8 Mbit/s (a full 240×240 frame in ~72 ms, a
  typical row update a few ms). 40 rows (19,211 bytes on the wire) take 28 words from the
  CPU. Buttons: taps, holds, bounce and two-button presses reported to the millisecond; a
  3 ms glitch never counts. Cores start before their pins are connected (a pin mapped first
  showed its power-on level for a moment: a stray SCK edge the test caught).
* **Signing screen:** after Approve and the PIN, a SIGNING screen shows a progress bar driven
  by the Keccak permutation count (~77k per signature). Measured on the board,
  signing takes about 2.8 s with the bar updating.
* **Self-test** (`make bio-test`, CMD 0x12, firmware built with `--features bio-selftest`, not in a panel build): a capture core samples
  SCK/MOSI/DC at full speed and returns the bytes, compared with the model in
  `bioproto.rs` (itself checked against the uDMA driver's byte stream) at several SPI
  clocks; a drive core pulls the button pins low in timed patterns (tap, hold, bounce,
  3 ms glitch, both) and the reported presses are checked.

* The engine output equals Keccak-f[1600] (`keccak-probe`): no DMA byte swap, each 64-bit lane
  stored high 32-bit half first in the SCE MSG/HOUT segments.
* One signature = one signing pass (~77k permutations, in batches through the pool) + a verification with the
  signing units, then one more verification with the software Keccak on the CPU (`Policy::cpu_check`, 829
  permutations) so a faulty hash unit can't release a bad signature. A key built on the pool is kept only if its
  public key equals the stored record.
* The app must fit its RRAM region (`apps.img` at most 893,696 bytes; `build.sh` refuses a bigger one, which would
  flash and then never start); the release profile has `panic = "abort"` and size-optimised SHA-512 for that. Xous
  caps the process heap at 512 KiB; `main` raises it to 1 MiB (two cached keys, screen frames and batches peak at
  about 640 KiB).
* HID: `usb-bao1x` drops a report written while the previous one is still unread (endpoint
  polled every 5 ms), so replies are paced at 8 ms per report (~1.4 s for a signature).

Protocol: see `src/protocol.rs` (`len u32 || 0x51 || cmd || payload`, 64-byte HID reports).

## Manual test

Paths below assume this repository at `~/work/baochip/quazar`, with its `xous-core` submodule. The `make` targets
(`make flash`, `make web`, `make emu`, ...) do all of this for you; these are the steps underneath.

### 0. One-time setup

```bash
cd ~/work/baochip/quazar && cargo build --release -p quazar-lean-cli    # verifier used by the client
python3 -m venv tools/.venv && tools/.venv/bin/pip install -r tools/requirements.txt   # pygame + hidapi
```

Build options: `./build.sh [emu|device|all] [--vdisplay[=true|false]]` (default `--vdisplay=true`).

### 1. Emulator (no board)

```bash
cd ~/work/baochip/quazar/firmware/dabao-app-quazar && ./build.sh emu
cd ~/work/baochip/quazar/xous-core && cargo xtask dabao-emu ~/work/baochip/quazar/firmware/dabao-app-quazar/target/release/quazar
```

Wait for `listening on 127.0.0.1:7610`, then open the device window (second terminal):

```bash
cd ~/work/baochip/quazar && tools/.venv/bin/python tools/quazar_display.py --emu
```

and use the device through it (third terminal); approve or reject in the window:

```bash
cd ~/work/baochip/quazar
tools/.venv/bin/python tools/quazar_client.py info
tools/.venv/bin/python tools/quazar_client.py sign-test     # click APPROVE (or REJECT) in the window, then the PIN
```

Stop the emulator with Ctrl-C.

### 2. Board

Build the images (this replaces the eth-burner images in xous-core's target directory):

```bash
cd ~/work/baochip/quazar/firmware/dabao-app-quazar && ./build.sh device
```

Fit the tripwire first: a jumper wire from header pin 4 (PC11) to pin 5 (PC10). It's always on; without it a device
with a wallet locks itself.

Flash: plug the dabao in (it starts in the bootloader and mounts `BAOCHIP`; if it starts the
app instead, hold PROG while plugging in), then:

```bash
cd ~/work/baochip/quazar/xous-core/target/riscv32imac-unknown-xous-elf/release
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
tools/.venv/bin/python tools/quazar_client.py sign-test   # ~2.8 s on the chip (the pool), approved + PIN on the device
```

A transaction on the devnet, approved on the device screen:

```bash
node tools/dabao-tx.mjs --rpc http://127.0.0.1:<EL port> --dora http://127.0.0.1:<Dora port>
```

The board's seed comes from its own TRNG, so its keys differ from the emulator's. Boot logs, including the account
0 key and signing times, are on the serial console (PB13/PB14, 1,000,000 baud). `tools/sign_loop.py` signs (or
approves what another tool sends) in a loop and prints the pool's counters (STATS 0x45) for each signature.

### 3. On-chain check (optional)

With the devnet up (`make devnet-info` gives the RPC):

```bash
cd ~/work/baochip/quazar
RPC=http://127.0.0.1:<EL RPC port>
VERIFIER=$(cast send --rpc-url $RPC --private-key 0xbcdf20249abf0ed6d944c0288fad489e33f66b3960d9e6229c1cd214ed3bbe31 --json \
  --create $(jq -r .bytecode.object contracts/out/LeanSphincs.sol/LeanSphincsVerifier.json) | jq -r .contractAddress)
python3 tools/quazar_client.py --hid sign-test --rpc $RPC --verifier $VERIFIER   # drop --hid for the emulator
```

Expect `rust verify VALID` and `on-chain LeanSphincsVerifier.verify -> true`.

### Back to the eth-burner

```bash
cd ~/work/baochip/ethereum-app/dabao-app-eth-burner && ./build.sh device
cd ~/work/baochip/xous-core && cargo xtask dabao ../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release/eth-burner --feature usb-bao1x/generic-hid
```
