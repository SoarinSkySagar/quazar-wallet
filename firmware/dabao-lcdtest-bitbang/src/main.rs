//! ST7789 wiring test for the Dabao (temporary; not part of Quazar).
//!
//! The CPU bit-bangs SPI mode 0 on plain GPIO (no BIO engine, no uDMA), so it tests the wires and
//! the display, nothing else. After the ST7789 power-up it draws four 24-row bands (red, green,
//! blue, white) and repeats them forever. Each GPIO write is a message to the chip's HAL server,
//! so a band takes a few seconds. Progress goes to the USB serial console
//! (`screen /dev/ttyACM0 1000000`).
//!
//! Wiring (Dabao pad, display label): PC0 SCL, PC1 SDA, PC2 DC, PC3 CS, PB4 RES, PB5 BLK;
//! display VCC and F-CS to 3V3, GND to GND.
//!
//! The bands are at frame-memory rows 40.., which is visible whether the panel's first row sits at
//! memory row 0 or 20.

use bao1x_api::{IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort, IoxValue};
use std::time::{Duration, Instant};

const SCK: u16 = 1 << 0;
const MOSI: u16 = 1 << 1;
const DC: u16 = 1 << 2;
const CS: u16 = 1 << 3;
const PC_ALL: u16 = SCK | MOSI | DC | CS;
const RES: u8 = 4;
const BLK: u8 = 5;

struct Spi<'a> {
    iox: &'a IoxHal,
    bits: u64,
}

impl Spi<'_> {
    /// One byte, MSB first, SPI mode 0: data and SCK low together, then SCK high.
    fn byte(&mut self, b: u8, dc: bool) {
        for i in (0..8).rev() {
            let data = if b >> i & 1 == 1 { MOSI } else { 0 };
            self.iox.set_gpio_bank_value(IoxPort::PC, data | if dc { DC } else { 0 }, PC_ALL);
            self.iox.set_gpio_bank_value(IoxPort::PC, SCK, SCK);
        }
        self.bits += 8;
    }

    fn command(&mut self, cmd: u8, args: &[u8]) {
        self.byte(cmd, false);
        for &a in args {
            self.byte(a, true);
        }
    }

    /// Fill frame-memory rows `y0..=y1` over the full width with one RGB565 colour.
    fn fill(&mut self, rgb: u16, y0: u16, y1: u16) {
        self.command(0x2A, &[0, 0, 0, 239]);
        self.command(0x2B, &[(y0 >> 8) as u8, y0 as u8, (y1 >> 8) as u8, y1 as u8]);
        self.command(0x2C, &[]);
        let (hi, lo) = ((rgb >> 8) as u8, rgb as u8);
        for _ in 0..240 * (y1 - y0 + 1) {
            self.byte(hi, true);
            self.byte(lo, true);
        }
    }
}

/// Ask the log server to mirror the console to the USB serial port (log server opcode 4).
fn hook_usb_console() -> bool {
    let Some(sid) = xous::SID::from_bytes(b"xous-log-server ") else { return false };
    let Ok(conn) = xous::connect(sid) else { return false };
    for _ in 0..30 {
        if let Ok(xous::Result::Scalar1(1)) = xous::send_message(conn, xous::Message::new_blocking_scalar(4, 0, 0, 0, 0)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let mirrored = hook_usb_console();
    std::thread::sleep(Duration::from_secs(5));
    if !mirrored {
        log::warn!("lcdtest: the USB console mirror could not be hooked");
    }
    println!("ST7789 wiring test: CPU bit-bang SPI on PC0 SCL, PC1 SDA, PC2 DC, PC3 CS, PB4 RES, PB5 BLK");

    let iox = IoxHal::new();
    // levels first (CS high, SCK low, RES high, backlight on), then the pins become outputs
    iox.set_gpio_bank_value(IoxPort::PC, CS, PC_ALL);
    iox.set_gpio_pin_value(IoxPort::PB, RES, IoxValue::High);
    iox.set_gpio_pin_value(IoxPort::PB, BLK, IoxValue::High);
    for (port, pin) in [(IoxPort::PC, 0u8), (IoxPort::PC, 1), (IoxPort::PC, 2), (IoxPort::PC, 3), (IoxPort::PB, RES), (IoxPort::PB, BLK)] {
        iox.setup_pin(port, pin, Some(IoxDir::Output), Some(IoxFunction::Gpio), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive4mA));
    }
    let sleep = |ms| std::thread::sleep(Duration::from_millis(ms));

    println!("reset pulse on RES (PB4)");
    iox.set_gpio_pin_value(IoxPort::PB, RES, IoxValue::High);
    sleep(10);
    iox.set_gpio_pin_value(IoxPort::PB, RES, IoxValue::Low);
    sleep(30);
    iox.set_gpio_pin_value(IoxPort::PB, RES, IoxValue::High);
    sleep(150);

    // CS low for the whole session
    iox.set_gpio_bank_value(IoxPort::PC, 0, PC_ALL);
    let mut spi = Spi { iox: &iox, bits: 0 };
    println!("ST7789 init: SWRESET, SLPOUT, COLMOD 16 bit, MADCTL 0, INVON, NORON, DISPON");
    spi.command(0x01, &[]);
    sleep(150);
    spi.command(0x11, &[]);
    sleep(120);
    spi.command(0x3A, &[0x55]);
    spi.command(0x36, &[0x00]);
    spi.command(0x21, &[]);
    spi.command(0x13, &[]);
    spi.command(0x29, &[]);
    sleep(30);

    let bands = [("red", 0xF800u16, 40u16), ("green", 0x07E0, 100), ("blue", 0x001F, 160), ("white", 0xFFFF, 220)];
    let mut pass = 0u32;
    loop {
        pass += 1;
        for (name, rgb, y0) in bands {
            let t = Instant::now();
            let bits0 = spi.bits;
            spi.fill(rgb, y0, y0 + 23);
            let secs = t.elapsed().as_secs_f32();
            println!("[pass {pass}] {name} band at rows {y0}..{}: {:.1} s ({:.0} kbit/s)", y0 + 23, secs, (spi.bits - bits0) as f32 / secs / 1000.0);
        }
        sleep(3000);
    }
}
