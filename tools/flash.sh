#!/usr/bin/env bash
# Flash the Dabao with the images built by `make firmware-device`, then start it.
#
#   tools/flash.sh            copy loader/xous/apps.uf2 to the BAOCHIP drive, then boot
#   tools/flash.sh --boot     only send `boot` to a board sitting in the bootloader
#   --keep-bootwait           leave boot1's boot wait as it is (make ... BOOTWAIT=keep)
#   --bootwait-on             turn boot wait ON (make ... BOOTWAIT=on): every plug-in or reset stops in
#                             the bootloader, so no PROG is needed to flash; `make boot` starts the app
#
# When the board is running an app that knows REBOOT (0x44, the bench firmware) and the bridge is up on
# 127.0.0.1:7620, this asks it to reset first: with boot wait on it comes back as the BAOCHIP drive, so
# flashing needs neither PROG nor a replug.
#
# The board shows up as a USB drive named BAOCHIP in its bootloader (USB 1d50:6196). If it
# starts the app instead, hold PROG while plugging it in. After the copy, `boot` on its
# serial console starts Xous with Quazar (USB 1d50:6197), like pressing PROG.
#
# It also turns boot1's "boot wait" off (`bootwait disable`, a one-way counter toggled by
# parity; nothing changes when it is already off), so the board starts Quazar on every normal
# plug-in. Holding PROG while plugging in still enters the bootloader for the next flash.
# --keep-bootwait (make ... BOOTWAIT=keep) leaves the setting as it is.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGES="$ROOT/xous-core/target/riscv32imac-unknown-xous-elf/release"

find_drive() {
    for d in "/media/${USER:-}/BAOCHIP" "/run/media/${USER:-}/BAOCHIP" /Volumes/BAOCHIP; do
        [ -d "$d" ] && { echo "$d"; return 0; }
    done
    return 1
}

find_serial() {
    for p in /dev/ttyACM* /dev/cu.usbmodem*; do
        [ -e "$p" ] && { echo "$p"; return 0; }
    done
    return 1
}

boot() {
    local tty
    tty=$(find_serial) || { echo "no serial port for the bootloader: press PROG on the board to start it" >&2; return 1; }
    if [ "$(uname)" = Darwin ]; then stty -f "$tty" 115200 raw -echo; else stty -F "$tty" 115200 raw -echo; fi
    if [ "$BOOTWAIT_ON" = 1 ]; then
        printf 'bootwait enable\r' > "$tty"
        sleep 1
        echo "boot wait on: every plug-in or reset stops in the bootloader (no PROG needed to flash)"
    elif [ "$KEEP_BOOTWAIT" != 1 ]; then
        # start Quazar on every normal plug-in from now on (idempotent)
        printf 'bootwait disable\r' > "$tty"
        sleep 1
        echo "boot wait off: a normal plug-in starts Quazar (hold PROG for the bootloader)"
    fi
    printf 'boot\r' > "$tty"
    echo "sent boot to $tty"
    if command -v lsusb >/dev/null; then
        for _ in $(seq 1 30); do
            lsusb | grep -q 1d50:6197 && { echo "Quazar is running (USB 1d50:6197)"; return 0; }
            sleep 1
        done
        echo "the board did not come up as 1d50:6197 yet: press PROG if it stays in the bootloader" >&2
    fi
}

ONLY_BOOT=0 KEEP_BOOTWAIT=0 BOOTWAIT_ON=0
for a in "$@"; do
    case "$a" in
        --boot) ONLY_BOOT=1 ;;
        --keep-bootwait) KEEP_BOOTWAIT=1 ;;
        --bootwait-on) BOOTWAIT_ON=1 ;;
        *) echo "usage: $0 [--boot] [--keep-bootwait] [--bootwait-on]" >&2; exit 2 ;;
    esac
done
if [ $ONLY_BOOT = 1 ]; then boot; exit; fi

for f in loader xous apps; do
    [ -f "$IMAGES/$f.uf2" ] || { echo "$IMAGES/$f.uf2 missing: run 'make firmware-device'" >&2; exit 1; }
done

if ! drive=$(find_drive) && lsusb 2>/dev/null | grep -q 1d50:6197; then
    # the app is running: ask it to reset (REBOOT 0x44; apps without it just answer "unknown command")
    if "$ROOT/tools/.venv/bin/python" - <<'PY' 2>/dev/null
import socket, struct, sys
try:
    s = socket.create_connection(("127.0.0.1", 7620), timeout=3)
    body = bytes([0x51, 0x44])  # MSG_TYPE, CMD_REBOOT
    s.sendall(struct.pack(">I", len(body)) + body)
    n = struct.unpack(">I", s.recv(4))[0]
    r = s.recv(n)
    sys.exit(0 if len(r) > 1 and r[1] == 0 else 1)
except Exception:
    sys.exit(1)
PY
    then
        echo "asked the running app to reset"
        for _ in $(seq 1 20); do drive=$(find_drive) && break; sleep 1; done
    fi
fi
if [ -z "${drive:-}" ] && ! drive=$(find_drive); then
    echo "Waiting for the BAOCHIP drive: unplug the Dabao, hold PROG and plug it back in..."
    for _ in $(seq 1 180); do
        drive=$(find_drive) && break
        sleep 1
    done
    [ -n "${drive:-}" ] || { echo "no BAOCHIP drive after 3 minutes" >&2; exit 1; }
fi

echo "flashing $drive"
cp "$IMAGES/loader.uf2" "$IMAGES/xous.uf2" "$IMAGES/apps.uf2" "$drive/"
sync
echo "copied loader.uf2, xous.uf2, apps.uf2"
sleep 1
boot
