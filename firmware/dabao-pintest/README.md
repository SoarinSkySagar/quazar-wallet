# dabao-pintest: breadboard continuity tester

A temporary Xous app (not part of Quazar) for checking breadboard wiring on the Dabao. Every
header GPIO is an input with its pull-up on. Once a second it reports, on the USB serial console:

- pins **connected to GND** (they read low);
- pins **connected together** (driving one low pulls the others low).

Pins checked, by silkscreen label: PB1 PB2 PB3 PB4 PB5 PB11 PB12 PC0 PC1 PC2 PC3 PC7 PC8 PC9 PC10
PC11 PC12. PB13/PB14 (UART2) and PC13 (PROG) are left out.

With Quazar's tripwire jumper fitted, PC10 and PC11 show up as connected together: that's expected.

**Only wire GPIOs to each other or to GND.** A GPIO wired to 3V3 is shorted for a moment when
the tester drives it low. Never connect 3V3, VSYS or VBUS to a pin under test.

```bash
cd firmware/dabao-pintest && cargo build --release --target riscv32imac-unknown-xous-elf --features bao1x
(cd ../../xous-core && cargo xtask dabao "$PWD/../firmware/dabao-pintest/target/riscv32imac-unknown-xous-elf/release/pintest")
../../tools/flash.sh          # hold PROG while plugging in; it warns that 1d50:6197 (Quazar) did not appear
screen /dev/ttyACM0 1000000   # the console (or any serial terminal)
```

The images replace Quazar's in xous-core's target directory: rebuild and flash Quazar afterwards
(`./build.sh device` in `firmware/dabao-app-quazar`, then `tools/flash.sh`). The seed and PIN live
in the chip's keystore and are not touched by either flash.
