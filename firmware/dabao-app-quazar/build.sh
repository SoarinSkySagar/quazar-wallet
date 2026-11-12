#!/bin/bash
# Build the Quazar dabao app, for the emulator and/or the device, then the dabao image.
# Expects xous-core next to quazar (../../../xous-core) with the Xous toolchain installed
# (`cargo xtask install-toolkit` in xous-core).
#   ./build.sh emu      host binary, then run:   (cd $XOUS && cargo xtask dabao-emu $APP_HOST)
#   ./build.sh device   riscv binary + loader.uf2 / xous.uf2 / apps.uf2 (xous-core target dir)
#   ./build.sh          both
set -e
cd "$(dirname "$0")"
XOUS=$(cd ../../../xous-core && pwd)
what=${1:-all}
case "$what" in emu|device|all) ;; *) echo "usage: $0 [emu|device|all]" >&2; exit 2 ;; esac
if [ "$what" = emu ] || [ "$what" = all ]; then
    cargo build --release
    echo "emulator binary: $(pwd)/target/release/quazar"
    echo "run it:          (cd $XOUS && cargo xtask dabao-emu $(pwd)/target/release/quazar)"
fi
if [ "$what" = device ] || [ "$what" = all ]; then
    cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x
    app_elf="$(pwd)/target/riscv32imac-unknown-xous-elf/release/quazar"
    (cd "$XOUS" && cargo xtask dabao "$app_elf" --feature usb-bao1x/generic-hid)
    echo "device images:   $XOUS/target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2"
fi
