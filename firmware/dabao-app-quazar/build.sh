#!/bin/bash
# Build the Quazar dabao app, for the emulator and/or the device, then the dabao image.
# Uses the xous-core submodule (quazar/xous-core; `make setup` fetches it) and the Xous
# toolchain (`make toolchain`, i.e. `cargo xtask install-toolkit` in xous-core).
#   ./build.sh emu      host binary, then run:   (cd $XOUS && cargo xtask dabao-emu $APP_HOST)
#   ./build.sh device   riscv binary + loader.uf2 / xous.uf2 / apps.uf2 (xous-core target dir)
#   ./build.sh          both
# Options:
#   --vdisplay[=true|false]   approval screen on the laptop (tools/quazar_display.py).
#                             Default: true (no real display yet). With false the firmware has no
#                             approval UI and refuses to sign.
set -e
cd "$(dirname "$0")"
XOUS=$(cd ../../xous-core 2>/dev/null && pwd) || { echo "xous-core submodule missing: run 'make setup' (or git submodule update --init xous-core)" >&2; exit 1; }
what=all
vdisplay=true
for arg in "$@"; do
    case "$arg" in
        emu|device|all) what=$arg ;;
        --vdisplay|--vdisplay=true) vdisplay=true ;;
        --vdisplay=false|--no-vdisplay) vdisplay=false ;;
        *) echo "usage: $0 [emu|device|all] [--vdisplay[=true|false]]" >&2; exit 2 ;;
    esac
done
if [ "$vdisplay" = true ]; then
    feat_default=()
    echo "approval UI: virtual display (run tools/quazar_display.py on the laptop)"
else
    feat_default=(--no-default-features)
    echo "approval UI: none (signing will be refused until a real display backend exists)"
fi
if [ "$what" = emu ] || [ "$what" = all ]; then
    cargo build --release "${feat_default[@]}"
    echo "emulator binary: $(pwd)/target/release/quazar"
    echo "run it:          (cd $XOUS && cargo xtask dabao-emu $(pwd)/target/release/quazar)"
fi
if [ "$what" = device ] || [ "$what" = all ]; then
    cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x "${feat_default[@]}"
    app_elf="$(pwd)/target/riscv32imac-unknown-xous-elf/release/quazar"
    (cd "$XOUS" && cargo xtask dabao "$app_elf" --feature usb-bao1x/generic-hid)
    echo "device images:   $XOUS/target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2"
fi
