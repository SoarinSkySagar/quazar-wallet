#!/bin/bash
# Build the benchmark firmware for the Dabao. It replaces the wallet app in the images: flash the wallet again
# afterwards (`make flash` at the repository root).
#   ./build.sh     riscv binary, then loader/xous/apps.uf2 in xous-core's target directory
set -e
cd "$(dirname "$0")"
XOUS=$(cd ../../xous-core 2>/dev/null && pwd) || { echo "xous-core submodule missing" >&2; exit 1; }
cargo build --release --target riscv32imac-unknown-xous-elf
app_elf="$(pwd)/target/riscv32imac-unknown-xous-elf/release/quazar-bench"
(cd "$XOUS" && cargo xtask dabao "$app_elf" --feature usb-bao1x/generic-hid)
echo "device images: $XOUS/target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2"
echo "flash them with ../../tools/flash.sh (hold PROG while plugging the board in), then: python3 ../keccak_bench.py"
