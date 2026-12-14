#!/bin/bash
# Build the TEMPORARY Keccak benchmark firmware for the Dabao (it replaces the wallet app in the
# images: rebuild and flash the wallet firmware afterwards, `firmware/dabao-app-quazar/build.sh device`).
#   ./build.sh device   riscv binary + loader/xous/apps.uf2 in xous-core's target dir
#   ./build.sh host     native binary (no engine): runs the CPU variants over TCP :7610 for a quick check
set -e
cd "$(dirname "$0")"
XOUS=$(cd ../../xous-core 2>/dev/null && pwd) || { echo "xous-core submodule missing" >&2; exit 1; }
what=${1:-device}
if [ "$what" = host ]; then
    cargo build --release
    echo "host binary: $(pwd)/target/release/quazar-bench"
    exit 0
fi
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x
app_elf="$(pwd)/target/riscv32imac-unknown-xous-elf/release/quazar-bench"
(cd "$XOUS" && cargo xtask dabao "$app_elf" --feature usb-bao1x/generic-hid)
echo "device images: $XOUS/target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2"
