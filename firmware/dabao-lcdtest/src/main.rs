//! ST7789 + two-button wiring test for the Dabao (temporary; not part of Quazar).
//!
//! Drives the panel through the chip's hardware SPI (uDMA SPI2, the same setup as Quazar's
//! `panel.rs`) and shows both buttons live, so the wiring can be checked by eye:
//!
//!   * top half = the LEFT button (PB1), marked with a digit "1";
//!   * bottom half = the RIGHT button (PB2), marked with a digit "2" (halves as the panel's memory
//!     rows run: the display's connector edge is its top);
//!   * the big box is dark grey, and bright GREEN while the button is held;
//!   * under the box, one white tick per press counted (up to 19).
//!
//! A press counts after 3 consecutive pressed reads at 5 ms (15 ms debounce). Every event is also
//! printed on the USB serial console (`screen /dev/ttyACM0 1000000`). A button that reads pressed
//! when the test starts is reported as stuck (both wires on the same pair of legs, or a short).
//!
//! Wiring (Dabao pad, display label): PC0 SCL, PC1 SDA, PC2 DC, PC3 CS, PB4 RES, PB5 BLK; display
//! VCC and F-CS to 3V3, GND to GND; left button PB1 to GND, right button PB2 to GND.

use bao1x_api::{
    HalOpcode, IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort, IoxValue, PeriphId,
    SpimChannel, SERVER_NAME_BAO1X_HAL,
};
use bao1x_hal::udma::{Spim, SpimClkPha, SpimClkPol, SpimCs, SpimEndian};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant};

const SPI_PORT: IoxPort = IoxPort::PC;
const SCK: u8 = 0;
const MOSI: u8 = 1;
const DC: u8 = 2;
const CS: u8 = 3;
const CTRL_PORT: IoxPort = IoxPort::PB;
const RES: u8 = 4;
const BLK: u8 = 5;
const BUTTON_PINS: [u8; 2] = [1, 2];
const SPI_HZ: u32 = 4_000_000;
const CHUNK_BYTES: usize = 7_680;

/// Frame-memory row where the visible part of a 240x280 panel starts.
const GRAM_Y: u16 = 20;

const GREY: u16 = 0x39E7;
const GREEN: u16 = 0x07E0;
const WHITE: u16 = 0xFFFF;
const BLACK: u16 = 0x0000;
const BLUE: u16 = 0x001F;
const MAGENTA: u16 = 0xF81F;
const RED: u16 = 0xF800;

/// Live level of each button (debounced) and presses counted, shared with the draw loop.
static LIVE: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
static COUNT: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static STUCK: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

struct Panel {
    spim: Spim,
    iox: IoxHal,
}

impl Panel {
    fn new() -> Option<Self> {
        let iox = IoxHal::new();
        let out = |port, pin, f| {
            iox.setup_pin(port, pin, Some(IoxDir::Output), Some(f), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive2mA))
        };
        out(SPI_PORT, SCK, IoxFunction::AF2);
        out(SPI_PORT, MOSI, IoxFunction::AF2);
        out(SPI_PORT, CS, IoxFunction::AF2);
        out(SPI_PORT, DC, IoxFunction::Gpio);
        out(CTRL_PORT, RES, IoxFunction::Gpio);
        out(CTRL_PORT, BLK, IoxFunction::Gpio);
        // ungate the SPI master's clock (bao1x HAL server)
        let xns = xous_names::XousNames::new().ok()?;
        let hal = xns.request_connection_blocking(SERVER_NAME_BAO1X_HAL).ok()?;
        xous::send_message(
            hal,
            xous::Message::new_blocking_scalar(
                HalOpcode::ConfigureUdmaClock as usize,
                PeriphId::from(SpimChannel::Channel2) as u32 as usize,
                1,
                0,
                0,
            ),
        )
        .ok()?;
        // safety: the clock is on, and the channel is ours (nothing else uses SPI2 on a Dabao)
        let mut spim = unsafe {
            Spim::new(
                SpimChannel::Channel2,
                SPI_HZ,
                bao1x_api::PERCLK / 2,
                SpimClkPol::LeadingEdgeRise,
                SpimClkPha::CaptureOnLeading,
                SpimCs::Cs0,
                0,
                0,
                None,
                CHUNK_BYTES,
                0,
                None,
                None,
            )?
        };
        spim.set_endianness(SpimEndian::MsbFirst);
        Some(Panel { spim, iox })
    }

    fn send(&mut self, data: &[u8]) {
        self.spim.tx_data_async(data, true, false);
        self.spim.tx_data_await(false);
    }

    fn command(&mut self, cmd: u8, args: &[u8]) {
        self.iox.set_gpio_pin_value(SPI_PORT, DC, IoxValue::Low);
        self.send(&[cmd]);
        if !args.is_empty() {
            self.iox.set_gpio_pin_value(SPI_PORT, DC, IoxValue::High);
            self.send(args);
        }
    }

    /// ST7789 power-up: hardware reset, wake, 16-bit colour, inverted (IPS), display on.
    fn init(&mut self) {
        let sleep = |ms| std::thread::sleep(Duration::from_millis(ms));
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::High);
        sleep(5);
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::Low);
        sleep(20);
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::High);
        sleep(150);
        self.command(0x01, &[]); // SWRESET
        sleep(150);
        self.command(0x11, &[]); // SLPOUT
        sleep(120);
        self.command(0x3A, &[0x55]); // COLMOD: 16 bits per pixel
        self.command(0x36, &[0x00]); // MADCTL
        self.command(0x21, &[]); // INVON
        self.command(0x13, &[]); // NORON
        self.command(0x29, &[]); // DISPON
        self.iox.set_gpio_pin_value(CTRL_PORT, BLK, IoxValue::High);
    }

    /// Fill a rectangle (x, y in the visible 240x280 area) with one RGB565 colour.
    fn rect(&mut self, x: u16, y: u16, w: u16, h: u16, rgb: u16) {
        if w == 0 || h == 0 {
            return;
        }
        let (x1, y0) = (x + w - 1, y + GRAM_Y);
        let y1 = y0 + h - 1;
        self.command(0x2A, &[(x >> 8) as u8, x as u8, (x1 >> 8) as u8, x1 as u8]);
        self.command(0x2B, &[(y0 >> 8) as u8, y0 as u8, (y1 >> 8) as u8, y1 as u8]);
        self.command(0x2C, &[]);
        self.iox.set_gpio_pin_value(SPI_PORT, DC, IoxValue::High);
        let chunk: Vec<u8> = std::iter::repeat_n(rgb.to_be_bytes(), CHUNK_BYTES / 2).flatten().collect();
        let mut left = w as usize * h as usize * 2;
        while left > 0 {
            let n = left.min(chunk.len());
            self.send(&chunk[..n]);
            left -= n;
        }
    }

    /// A seven-segment digit 1 or 2, 40 x 64, in `rgb`.
    fn digit(&mut self, d: u8, x: u16, y: u16, rgb: u16) {
        const W: u16 = 40;
        const H: u16 = 64;
        const T: u16 = 8;
        let (a, b, c, dd, e, f, g) = match d {
            1 => (false, true, true, false, false, false, false),
            _ => (true, true, false, true, true, false, true),
        };
        if a {
            self.rect(x, y, W, T, rgb);
        }
        if b {
            self.rect(x + W - T, y, T, H / 2, rgb);
        }
        if c {
            self.rect(x + W - T, y + H / 2, T, H / 2, rgb);
        }
        if dd {
            self.rect(x, y + H - T, W, T, rgb);
        }
        if e {
            self.rect(x, y + H / 2, T, H / 2, rgb);
        }
        if f {
            self.rect(x, y, T, H / 2, rgb);
        }
        if g {
            self.rect(x, y + H / 2 - T / 2, W, T, rgb);
        }
    }
}

/// Top of button `k`'s half of the screen.
fn half(k: usize) -> u16 {
    k as u16 * 140
}

fn draw_static(p: &mut Panel) {
    p.rect(0, 0, 240, 280, BLACK);
    // a coloured edge stripe per half, and a divider
    p.rect(0, half(0), 4, 138, BLUE);
    p.rect(0, half(1), 4, 140, MAGENTA);
    p.rect(0, 138, 240, 3, WHITE);
}

fn draw_state(p: &mut Panel, k: usize, drawn_ticks: &mut u32) {
    let y = half(k);
    let live = LIVE[k].load(Relaxed);
    let stuck = STUCK[k].load(Relaxed);
    let colour = if stuck { RED } else if live { GREEN } else { GREY };
    p.rect(12, y + 8, 216, 80, colour);
    p.digit(k as u8 + 1, 100, y + 16, WHITE);
    // one tick per counted press, drawn as they come
    let count = COUNT[k].load(Relaxed).min(19);
    while *drawn_ticks < count {
        p.rect(12 + *drawn_ticks as u16 * 11, y + 100, 8, 16, WHITE);
        *drawn_ticks += 1;
    }
}

/// Spare header pins watched on the console only: touch a jumper from GND to a pin's row and the
/// console says which pin went low. Used to find a pin that really makes contact. (The display
/// pins PC0-PC3 / PB4 / PB5, the two buttons and the UART pins PB13 / PB14 are left out.)
const SPARE: [(&str, IoxPort, u8); 10] = [
    ("PB3", IoxPort::PB, 3),
    ("PB11", IoxPort::PB, 11),
    ("PB12", IoxPort::PB, 12),
    ("PC7", IoxPort::PC, 7),
    ("PC8", IoxPort::PC, 8),
    ("PC9", IoxPort::PC, 9),
    ("PC10", IoxPort::PC, 10),
    ("PC11", IoxPort::PC, 11),
    ("PC12", IoxPort::PC, 12),
    ("PC13", IoxPort::PC, 13),
];

fn buttons_thread() {
    let iox = IoxHal::new();
    for (_, port, pin) in SPARE {
        iox.setup_pin(port, pin, Some(IoxDir::Input), Some(IoxFunction::Gpio), Some(IoxEnable::Enable), Some(IoxEnable::Enable), None, None);
    }
    let mut spare_low = [false; SPARE.len()];
    let mut spare_run = [0u32; SPARE.len()];
    for pin in BUTTON_PINS {
        iox.setup_pin(CTRL_PORT, pin, Some(IoxDir::Input), Some(IoxFunction::Gpio), Some(IoxEnable::Enable), Some(IoxEnable::Enable), None, None);
    }
    std::thread::sleep(Duration::from_millis(20));
    let names = ["left (PB1)", "right (PB2)"];
    let mut run = [0u32; 2]; // consecutive reads at the other level
    let mut pressed_at = [Instant::now(), Instant::now()];
    for (k, pin) in BUTTON_PINS.into_iter().enumerate() {
        if matches!(iox.get_gpio_pin_value(CTRL_PORT, pin), IoxValue::Low) {
            STUCK[k].store(true, Relaxed);
            println!("{} reads LOW at start: stuck pressed (both wires on the same pair of legs, or shorted to GND)", names[k]);
        }
    }
    loop {
        for (k, pin) in BUTTON_PINS.into_iter().enumerate() {
            let low = matches!(iox.get_gpio_pin_value(CTRL_PORT, pin), IoxValue::Low);
            let live = LIVE[k].load(Relaxed);
            if low != live {
                run[k] += 1;
                if run[k] >= 3 {
                    run[k] = 0;
                    LIVE[k].store(low, Relaxed);
                    if low {
                        // a button that was stuck low and is now seen high again is fine
                        let n = COUNT[k].fetch_add(1, Relaxed) + 1;
                        pressed_at[k] = Instant::now();
                        println!("{} pressed (press #{n})", names[k]);
                    } else {
                        STUCK[k].store(false, Relaxed);
                        println!("{} released after {} ms", names[k], pressed_at[k].elapsed().as_millis());
                    }
                }
            } else {
                run[k] = 0;
            }
        }
        for (i, (name, port, pin)) in SPARE.into_iter().enumerate() {
            let low = matches!(iox.get_gpio_pin_value(port, pin), IoxValue::Low);
            if low != spare_low[i] {
                spare_run[i] += 1;
                if spare_run[i] >= 3 {
                    spare_run[i] = 0;
                    spare_low[i] = low;
                    println!("spare pin {name} went {}", if low { "LOW (connected to GND)" } else { "high" });
                }
            } else {
                spare_run[i] = 0;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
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

/// Wait until the bao1x HAL server is registered: apps start alongside the services, and
/// `IoxHal::new` panics if it asks too early.
fn wait_for_hal() -> bool {
    let Ok(xns) = xous_names::XousNames::new() else { return false };
    for _ in 0..200 {
        if xns.request_connection(SERVER_NAME_BAO1X_HAL).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    std::panic::set_hook(Box::new(|info| println!("lcdtest PANIC: {info}")));
    std::thread::spawn(|| {
        hook_usb_console();
        std::thread::sleep(Duration::from_secs(2));
        println!("lcdtest: console hooked; waiting for the HAL server, then the display and buttons");
    });
    if !wait_for_hal() {
        println!("lcdtest: the bao1x HAL server never appeared");
    }
    println!("lcdtest: HAL server is up");
    std::thread::Builder::new().name("buttons".into()).spawn(buttons_thread).expect("buttons thread");

    let Some(mut panel) = Panel::new() else {
        println!("lcdtest: SPI2 or the HAL server unavailable: no screen");
        loop {
            std::thread::sleep(Duration::from_secs(5));
        }
    };
    // Wiring mode: reset, init and flash the four colours over and over until a button is pressed,
    // so a loose display wire can be found by wiggling jumpers while it runs: the colours appear
    // the moment every line makes contact.
    let presses = || COUNT[0].load(Relaxed) + COUNT[1].load(Relaxed);
    let baseline = presses();
    println!("lcdtest: wiring mode: colours repeat until a button is pressed; wiggle the display wires now");
    let mut cycle = 0u32;
    'wiring: loop {
        cycle += 1;
        println!("[wiring cycle {cycle}] reset + init + red, green, blue, white");
        panel.init();
        for rgb in [RED, GREEN, BLUE, WHITE] {
            panel.rect(0, 0, 240, 280, rgb);
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(50));
                if presses() != baseline {
                    break 'wiring;
                }
            }
        }
    }
    println!("lcdtest: button pressed, showing the button test");
    panel.init();
    draw_static(&mut panel);
    let mut ticks = [0u32; 2];
    let mut last = ([false; 2], [u32::MAX; 2], [false; 2]);
    // first draw of both halves
    let mut beat = Instant::now();
    loop {
        let now = (
            [LIVE[0].load(Relaxed), LIVE[1].load(Relaxed)],
            [COUNT[0].load(Relaxed), COUNT[1].load(Relaxed)],
            [STUCK[0].load(Relaxed), STUCK[1].load(Relaxed)],
        );
        if now != last {
            for k in 0..2 {
                if now.0[k] != last.0[k] || now.1[k] != last.1[k] || now.2[k] != last.2[k] {
                    draw_state(&mut panel, k, &mut ticks[k]);
                }
            }
            last = now;
        }
        if beat.elapsed() >= Duration::from_secs(10) {
            beat = Instant::now();
            println!(
                "[10 s] left PB1: {} presses{}, right PB2: {} presses{}",
                now.1[0],
                if now.0[0] { " (held)" } else { "" },
                now.1[1],
                if now.0[1] { " (held)" } else { "" }
            );
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}
