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
#                             approval UI and refuses to sign, unless --panel.
#   --panel-udma              like --panel, drawing through the chip's hardware SPI (uDMA SPI2) and
#                             polling the buttons from the CPU instead of using the BIO engines
#   --panel                   the ST7789 panel + two buttons on the board through the BIO display and button
#                             engines (they leave the real panel blank: use --panel-udma). Use with --vdisplay=false.
#   --overclock               device images at 800 MHz (CPU 400 MHz) instead of 700 / 350: the vendor's overclock
#                             point (core voltage 0.893 V). A special case: out of the chip's normal range. The
#                             loader's clock constant in xous-core is changed for this build only and put back.
set -e
cd "$(dirname "$0")"
XOUS=$(cd ../../xous-core 2>/dev/null && pwd) || { echo "xous-core submodule missing: run 'make setup' (or git submodule update --init xous-core)" >&2; exit 1; }
what=all
vdisplay=true
panel=false
udma=false
overclock=false
for arg in "$@"; do
    case "$arg" in
        emu|device|all) what=$arg ;;
        --vdisplay|--vdisplay=true) vdisplay=true ;;
        --vdisplay=false|--no-vdisplay) vdisplay=false ;;
        --panel) panel=true ;;
        --panel-udma) panel=true; udma=true ;;
        --overclock) overclock=true ;;
        *) echo "usage: $0 [emu|device|all] [--vdisplay[=true|false]] [--panel|--panel-udma] [--overclock]" >&2; exit 2 ;;
    esac
done
if [ "$vdisplay" = true ]; then
    feat_default=()
    echo "approval UI: virtual display (run tools/quazar_display.py on the laptop)"
elif [ "$panel" = true ]; then
    feat_default=(--no-default-features)
    echo "approval UI: the ST7789 panel and two buttons on the board"
else
    feat_default=(--no-default-features)
    echo "approval UI: none (signing is refused)"
fi
panel_feat=()
[ "$panel" = true ] && panel_feat=(--features panel)
[ "$udma" = true ] && panel_feat=(--features panel,panel-udma)
# the source revision the device reports (CMD_GET_SECURITY, info): compare it with the release
export QUAZAR_GIT=$(git -C ../.. describe --always --dirty --tags 2>/dev/null || echo unknown)
echo "firmware id: $QUAZAR_GIT"
if [ "$what" = emu ] || [ "$what" = all ]; then
    cargo build --release "${feat_default[@]}"
    echo "emulator binary: $(pwd)/target/release/quazar"
    echo "run it:          (cd $XOUS && cargo xtask dabao-emu $(pwd)/target/release/quazar)"
fi
if [ "$what" = device ] || [ "$what" = all ]; then
    cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x "${panel_feat[@]}" "${feat_default[@]}"
    app_elf="$(pwd)/target/riscv32imac-unknown-xous-elf/release/quazar"
    # the board's clock: the loader (and the timers and services that follow it) read DEFAULT_FCLK_FREQUENCY
    clk_file="$XOUS/libs/bao1x-api/src/offsets/dabao.rs"
    if [ "$overclock" = true ]; then
        echo "clock: 800 MHz (CPU 400 MHz): OVERCLOCKED, the vendor's overclock point, core voltage 0.893 V"
        cp "$clk_file" "$clk_file.quazar-orig"
        # put the file back with a fresh timestamp: `mv` keeps the old one, and cargo would then keep the 800 MHz loader
        # in later default builds
        trap 'mv -f "$clk_file.quazar-orig" "$clk_file"; touch "$clk_file"' EXIT
        sed -i.bak 's/^pub const DEFAULT_FCLK_FREQUENCY: u32 = 700_000_000;/pub const DEFAULT_FCLK_FREQUENCY: u32 = 800_000_000;/' "$clk_file" && rm -f "$clk_file.bak"
        grep -q "DEFAULT_FCLK_FREQUENCY: u32 = 800_000_000" "$clk_file" || { echo "could not set the 800 MHz clock in $clk_file" >&2; exit 1; }
    else
        echo "clock: 700 MHz (CPU 350 MHz), the default"
    fi
    (cd "$XOUS" && cargo xtask dabao "$app_elf" --feature usb-bao1x/generic-hid)
    if [ "$overclock" = true ]; then
        mv -f "$clk_file.quazar-orig" "$clk_file"
        touch "$clk_file"
        trap - EXIT
    fi
    echo "device images:   $XOUS/target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2"
    # The app must fit its RRAM region (bao1x-api offsets/dabao.rs: APP_RRAM_LEN = 0xDA000 + SIGBLOCK_LEN 768).
    # A larger apps.img is flashed without complaint, then the app never starts (USB comes up, nothing answers).
    app_img="$XOUS/target/riscv32imac-unknown-xous-elf/release/apps.img"
    app_max=$((0xDA000 + 768))
    app_size=$(wc -c < "$app_img")
    if [ "$app_size" -gt "$app_max" ]; then
        echo "apps.img is $app_size bytes, over the app region ($app_max): the board would not start it" >&2
        exit 1
    fi
    echo "apps.img:        $app_size of $app_max bytes"
    # what was built, for comparing a flashed board or another build with this one
    imgs="$XOUS/target/riscv32imac-unknown-xous-elf/release"
    # sha256sum on Linux, shasum on macOS
    sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
    { echo "firmware $QUAZAR_GIT$([ "$overclock" = true ] && echo ' (overclocked: 800 MHz)')"; (cd "$imgs" && sha loader.uf2 xous.uf2 apps.uf2); (cd "$(dirname "$app_elf")" && sha quazar); } \
        > target/firmware-hashes.txt
    echo "image hashes:    $(pwd)/target/firmware-hashes.txt"
fi
