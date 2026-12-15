---
name: setup
description: Get the Quazar demo ready end to end. Starts the Hegota devnet (or reuses a running one) and deploys the contracts, builds and flashes the firmware to the Dabao board (or uses the emulator), and starts the bridge, the device window and the wallet website, leaving everything waiting for the user to set the wallet up (wallet, then PIN) in the website. Use when the user runs /setup or asks to set up, prepare or start the wallet or the demo.
argument-hint: "[emu] [fresh]"
---

# /setup: the Quazar demo, ready to use

Bring the whole stack up from this repository's root (the folder with the `Makefile`), then
stop with everything running and the website waiting for the user. Everything goes through
`make` (see `make help` and `walkthrough.md`).

Arguments (optional, any order):
- `emu`: use the emulator instead of the Dabao board (skip flashing).
- `fresh`: restart the devnet from a new chain even if one is running (wipes its state).

Works on Linux and macOS. Where commands differ, both are given: check `uname` first.

Track the steps with a task list and tell the user in one line what each step is doing.
Long builds and the devnet start take minutes: run them in the background and wait for them
to finish rather than polling.

## Rules

- Never run `make harden`, `make devnet-down`, `make emu-reset`, `make clean`, or anything that
  changes one-way counters or deletes data, unless the user asks for that by name.
- Stop processes only by PID or process group, never with broad `pkill -f` patterns.
- Don't commit, push or edit project files: this skill only builds and runs.
- If a step fails, show the last lines of its output, say what it means (the walkthrough's
  Troubleshooting table, section 11, covers the usual causes) and stop; don't guess around it.

## 1. Tools

Run `make doctor`.
- `MISSING` git / cargo / node / python3 / forge: run `make install` (it installs what needs no
  root and prints the commands for the rest), then `make doctor` again. Commands that need
  `sudo` (Docker, Kurtosis, the udev rule) are for the user to run: show them and stop.
- `MISSING` submodule or `tools/.venv`: `make setup`.
- Check Docker answers: `docker info >/dev/null`. If not, ask the user to start Docker.

## 2. Devnet (Hegota: ethrex + lighthouse + Dora explorer)

Find out whether a devnet is already running:

```bash
RPC=$(node -p "require('./devnet/funded.json').rpcUrl" 2>/dev/null)
[ -n "$RPC" ] && cast block-number --rpc-url "$RPC"
```

- Answers with a block number and `fresh` was not asked: reuse it. Run `make deploy` (deploys
  only the contracts that are missing and updates `companion/packages/core/src/devnet.json`).
- No answer, or `fresh`: run `make devnet` in the background (a fresh chain, then the
  contracts; several minutes). Wait for it to finish, then check the block number again.

Note the RPC and explorer URLs from `make devnet-info` for the final summary.

## 3. Nothing else running

`make web` / `make web-emu` refuse to start when their ports are taken. Check
Linux: `ss -ltn | grep -E ':(7610|7620|7630|5173) '`; macOS:
`lsof -nP -iTCP -sTCP:LISTEN | grep -E ':(7610|7620|7630|5173) '`. If something holds them:
- a stack this session started earlier: stop that process group by its PID;
- anything else: tell the user what holds the port (`ss -ltnp`, or `lsof` on macOS) and ask
  before stopping it.

## 4a. Board (default)

1. Find the Dabao. Linux: `lsusb | grep -i 1d50:61`. macOS:
   `ioreg -p IOUSB -l -w0 | grep -E '"idVendor" = 7504|"USB Product Name"'` (0x1d50 = 7504;
   product 0x6196 = 24982 bootloader, 0x6197 = 24983 app), or just check for the
   `/Volumes/BAOCHIP` drive, which only the bootloader shows.
   - `1d50:6196`: in its bootloader, ready to flash.
   - `1d50:6197`: running an app. To flash it must restart in its bootloader: ask the user to
     **unplug it, hold PROG, and plug it back in** (they can do that while the build runs).
   - Nothing: ask the user to plug it in holding PROG. If they say there is no board, continue
     with the emulator (4b) and say so.
   - **The tripwire wire.** Ask the user to confirm a jumper wire joins header pin 4 (PC11) and pin 5 (PC10) before
     flashing. The tripwire is always on: a device with a wallet and no wire locks itself at its first check, and
     only the 24-word PIN reset (or erasing the device) undoes that. Don't flash until they confirm. (If a Quazar app
     is already running, `curl -s -H 'content-type: application/json' -d '{"method":"device.tripwire","params":{}}' http://127.0.0.1:7630/rpc`
     through a bridge shows `wireOk`.)
2. Run `make flash-only` in the background: it builds the firmware (several minutes the first
   time), waits up to 3 minutes for the `BAOCHIP` drive, copies the images, turns boot1's
   "boot wait" off (so every normal plug-in starts Quazar; PROG still enters the bootloader)
   and starts the app. If the user says they're developing and want the board to stop in its
   bootloader on every plug-in, use `make flash-only BOOTWAIT=keep` instead.
   Don't pass `OVERCLOCK=1` (800 MHz, out of the chip's normal range) unless the user asks for overclocking by name.
   When it finishes, check the board shows as `1d50:6197` (`lsusb`, or `ioreg` on macOS;
   `flash.sh` itself reports "Quazar is running" where `lsusb` exists). If the board stays in the bootloader
   (`1d50:6196`), run `make boot` once, or ask the user to press PROG. The board then shows QUAZAR and *Booting…*
   for about 15 s while it builds Account 1's key (only once a wallet exists); that's normal.
3. Start the stack in the background: `make web` (bridge + device window + website). With the ST7789 and the two
   buttons wired to the board (or if the user asks for "the board's own display"), pass `SCREEN=panel` to
   `make flash-only` and `make web`: the firmware then draws through the chip's SPI2, the buttons are on the board and
   no window opens. (`SCREEN=panel` is not "headless" in the sense of no display: it is the real screen.) It keeps
   running: never wait for it to exit. If a terminal-tab tool is available, prefer running it
   there so the user can see its output and stop it with Ctrl+C.

## 4b. Emulator (`emu`, or no board)

Run `make web-emu` in the background: it builds the emulator firmware, starts the emulator,
the bridge with the device window, and the website. It keeps running.

## 5. Check it works

Wait until the ports answer (up to about 2 minutes on a first build):

```bash
curl -s -m 3 http://127.0.0.1:7630/        # the bridge: {"quazar": "bridge", ...}
curl -s -m 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/   # the website: 200
```

Then ask the device itself, through the bridge:

```bash
make security
```

It should print the chip (`Baochip-1x`, or `emulator`), developer mode, the seed storage, whether a wallet is on
the device, and `PIN not set` or `PIN set`. If it fails, show the bridge's output from the background job. On the
board also check the tripwire through the bridge (`device.tripwire`, as above): `tripped` must be false and
`wireOk` true; if it's tripped, tell the user (walkthrough 6.9: put the wire back, restart, then Forgot PIN with
the 24 words, or erase the device).

## 6. Hand over

Tell the user, briefly:
- The wallet website: http://localhost:5173. The device window is open on this computer (on the
  board it shows the chip's own screen; its two buttons are left = 0 / Reject and right = 1 /
  Approve).
- What's next on the website, depending on `make security`:
  - **No wallet on the device**: **Create a new wallet** (the device shows the 24 words on its own screen: write
    them down) or **Restore from recovery words**; then **Set PIN on the device** (8 presses, left = 0, right = 1,
    then the same 8 again); then **Create wallet** deploys Account 1.
  - **Wallet, PIN not set**: **Set PIN on the device**, then **Create wallet**.
  - **Wallet and PIN set**: the wallet opens, or offers **Create wallet** on first use in this browser.
- The tripwire is always on: keep the pin 4 – pin 5 wire in place; cutting it locks the device.
- The devnet RPC and explorer URLs.
- How to stop it: Ctrl+C in the stack's terminal, or ask to stop it (stop the process group of
  the background job by its PID). The devnet keeps running until `make devnet-down`.
