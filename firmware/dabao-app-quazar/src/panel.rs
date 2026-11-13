//! The real screen and buttons on the board (cargo feature `panel`): a 240x240 ST7789 IPS
//! panel on SPI and two push buttons.
//!
//! **Untested on hardware**: written against the ST7789 datasheet and xous-core's SH1107 driver
//! (`bao1x-hal/src/sh1107.rs`, same SPI master and pins as the Baosec display); check it once
//! the panel is wired. Until then the default build keeps the virtual display.
//!
//! Wiring (firmware README): SPI2 on PC0 (SCK), PC1 (MOSI), PC3 (CS0); DC on PC2; RES on PB4;
//! backlight on PB5; buttons from PB1 (left, 0 / Reject) and PB2 (right, 1 / Approve) to GND,
//! with the chip's pull-ups.
//!
//! The UI renders the same 16-colour framebuffer as for the virtual display (`screen.rs`); this
//! thread sends the rows that changed and turns button presses into the same inputs as the
//! window's buttons (`Ui::press`).
//!
//! **Custom I/O on the BIO cores (first choice).** One BIO core is the display engine: the CPU
//! sends it 4-bit colour runs (`bioproto.rs`) and the core expands them to RGB565 and clocks
//! the SPI itself, DC and chip select included. Another BIO core is the button engine: it
//! samples both buttons every millisecond, debounces them and reports each press with how
//! long it was held. The CPU never touches a pixel bit or polls a button, so the screen and
//! the buttons keep working while it signs. If the BIO can't be claimed, the uDMA SPI master
//! and CPU polling below take over.

use crate::screen::{Frame, HEIGHT, PALETTE, WIDTH};
use crate::ui;
use bao1x_api::{
    HalOpcode, IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort, IoxValue,
    PeriphId, SpimChannel, SERVER_NAME_BAO1X_HAL,
};
use bao1x_hal::udma::{Spim, SpimClkPha, SpimClkPol, SpimCs, SpimEndian};
use std::time::Duration;

const SPI_PORT: IoxPort = IoxPort::PC;
const SCK: u8 = 0;
const MOSI: u8 = 1;
const DC: u8 = 2;
const CS: u8 = 3;
const CTRL_PORT: IoxPort = IoxPort::PB;
const RES: u8 = 4;
const BLK: u8 = 5;
const BTN_LEFT: u8 = 1;
const BTN_RIGHT: u8 = 2;
const SPI_HZ: u32 = 16_000_000;
/// Rows per SPI transfer: 16 rows x 240 px x 2 bytes = 7,680 bytes.
const ROWS_PER_CHUNK: usize = 16;
const CHUNK_BYTES: usize = ROWS_PER_CHUNK * WIDTH as usize * 2;
const POLL: Duration = Duration::from_millis(15);
/// SPI clock of the BIO display engine (checked by the BIO self-test's capture core).
const BIO_SCK_HZ: u32 = 10_000_000;
/// Consecutive pressed reads before a press counts (debounce: 3 x 15 ms).
const PRESS_READS: u32 = 3;

struct Panel {
    spim: Spim,
    iox: IoxHal,
}

impl Panel {
    fn new() -> Option<Self> {
        let iox = IoxHal::new();
        let out = |port, pin, f| iox.setup_pin(port, pin, Some(IoxDir::Output), Some(f), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive2mA));
        out(SPI_PORT, SCK, IoxFunction::AF2);
        out(SPI_PORT, MOSI, IoxFunction::AF2);
        out(SPI_PORT, CS, IoxFunction::AF2);
        out(SPI_PORT, DC, IoxFunction::Gpio);
        out(CTRL_PORT, RES, IoxFunction::Gpio);
        out(CTRL_PORT, BLK, IoxFunction::Gpio);
        for pin in [BTN_LEFT, BTN_RIGHT] {
            iox.setup_pin(CTRL_PORT, pin, Some(IoxDir::Input), Some(IoxFunction::Gpio), Some(IoxEnable::Enable), Some(IoxEnable::Enable), None, None);
        }
        // ungate the SPI master's clock (bao1x HAL server)
        let xns = xous_names::XousNames::new().ok()?;
        let hal = xns.request_connection_blocking(SERVER_NAME_BAO1X_HAL).ok()?;
        xous::send_message(
            hal,
            xous::Message::new_blocking_scalar(HalOpcode::ConfigureUdmaClock as usize, PeriphId::from(SpimChannel::Channel2) as u32 as usize, 1, 0, 0),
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
        self.command(0x36, &[0x00]); // MADCTL: top to bottom, left to right, RGB
        self.command(0x21, &[]); // INVON: IPS panels show true colours inverted
        self.command(0x13, &[]); // NORON
        self.command(0x29, &[]); // DISPON
        self.iox.set_gpio_pin_value(CTRL_PORT, BLK, IoxValue::High);
    }

    /// Send rows y0..y1 of `f`.
    fn draw_rows(&mut self, f: &Frame, y0: usize, y1: usize) {
        let w = WIDTH as usize;
        let rgb565: Vec<[u8; 2]> = PALETTE
            .iter()
            .map(|c| {
                let v = (c[0] as u16 >> 3) << 11 | (c[1] as u16 >> 2) << 5 | c[2] as u16 >> 3;
                v.to_be_bytes()
            })
            .collect();
        self.command(0x2A, &[0, 0, 0, (w - 1) as u8]); // CASET 0..239
        self.command(0x2B, &[0, y0 as u8, 0, (y1 - 1) as u8]); // RASET y0..y1-1
        self.command(0x2C, &[]); // RAMWR
        self.iox.set_gpio_pin_value(SPI_PORT, DC, IoxValue::High);
        let mut buf = Vec::with_capacity(CHUNK_BYTES);
        for y in y0..y1 {
            for &p in &f.0[y * w..(y + 1) * w] {
                buf.extend_from_slice(&rgb565[p as usize & 15]);
            }
            if buf.len() >= CHUNK_BYTES || y + 1 == y1 {
                self.send(&buf);
                buf.clear();
            }
        }
    }

    fn pressed(&self, pin: u8) -> bool {
        matches!(self.iox.get_gpio_pin_value(CTRL_PORT, pin), IoxValue::Low)
    }
}

/// The display and button engines on BIO cores.
struct BioPanel {
    fifos: crate::bioio::Fifos,
    _display: crate::bioio::Core,
    _buttons: crate::bioio::Core,
    iox: IoxHal,
    pending: Vec<crate::bioproto::Press>,
    syncs: u32,
}

impl BioPanel {
    fn new() -> Option<Self> {
        let bio = bao1x_hal::bio::Bio::new();
        let fifos = crate::bioio::Fifos::new(&bio).map_err(|e| log::warn!("panel: BIO FIFOs: {e}")).ok()?;
        let display = crate::bioio::start_display(BIO_SCK_HZ).map_err(|e| log::warn!("panel: BIO display: {e}")).ok()?;
        let buttons = crate::bioio::start_buttons().map_err(|e| log::warn!("panel: BIO buttons: {e}")).ok()?;
        let iox = IoxHal::new();
        for pin in [RES, BLK] {
            iox.setup_pin(CTRL_PORT, pin, Some(IoxDir::Output), Some(IoxFunction::Gpio), None, None, Some(IoxEnable::Enable), Some(IoxDriveStrength::Drive2mA));
        }
        Some(Self { fifos, _display: display, _buttons: buttons, iox, pending: Vec::new(), syncs: 0 })
    }

    /// Wait until everything queued so far is on the wire (button events that arrive
    /// meanwhile are kept).
    fn sync(&mut self) {
        self.syncs = (self.syncs + 1) & 0xffff;
        let tag = crate::bioproto::OP_SYNC << 28 | self.syncs;
        self.fifos.push2(tag);
        while let Some(w) = self.fifos.pop3(Duration::from_secs(1)) {
            if w == tag {
                return;
            }
            if let Some(p) = crate::bioproto::press_of(w) {
                self.pending.push(p);
            }
        }
        log::warn!("panel: BIO display engine didn't answer a sync");
    }

    fn command(&mut self, c: u8, args: &[u8]) {
        self.fifos.push2(crate::bioproto::cmd(c));
        for &a in args {
            self.fifos.push2(crate::bioproto::data(a));
        }
    }

    /// The same power-up as `Panel::init`, through the engine.
    fn init(&mut self) {
        let sleep = |ms| std::thread::sleep(Duration::from_millis(ms));
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::High);
        sleep(5);
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::Low);
        sleep(20);
        self.iox.set_gpio_pin_value(CTRL_PORT, RES, IoxValue::High);
        sleep(150);
        for w in crate::bioproto::palette_words() {
            self.fifos.push2(w);
        }
        for (c, args, wait) in [(0x01u8, &[][..], 150), (0x11, &[][..], 120), (0x3A, &[0x55u8][..], 0), (0x36, &[0x00][..], 0), (0x21, &[][..], 0), (0x13, &[][..], 0), (0x29, &[][..], 0)] {
            self.command(c, args);
            if wait > 0 {
                self.sync();
                sleep(wait);
            }
        }
        self.sync();
        self.iox.set_gpio_pin_value(CTRL_PORT, BLK, IoxValue::High);
    }

    fn draw_rows(&mut self, f: &Frame, y0: usize, y1: usize) {
        for w in crate::bioproto::rows_words(f, y0, y1) {
            self.fifos.push2(w);
        }
    }

    fn presses(&mut self) -> Vec<crate::bioproto::Press> {
        let mut out = std::mem::take(&mut self.pending);
        while let Some(w) = self.fifos.pop3(Duration::ZERO) {
            if let Some(p) = crate::bioproto::press_of(w) {
                out.push(p);
            }
        }
        out
    }
}

fn run_bio(mut panel: BioPanel) -> ! {
    panel.init();
    log::info!("panel: ST7789 on a BIO display engine (SPI {} MHz), buttons on a BIO button engine", BIO_SCK_HZ / 1_000_000);
    let mut shown: Option<(u32, Frame)> = None;
    loop {
        let (seq, frame) = ui::ui().frame();
        if shown.as_ref().map(|(s, _)| *s) != Some(seq) {
            let rows = match &shown {
                Some((_, old)) => frame.changed_rows(old),
                None => Some((0, HEIGHT as usize)),
            };
            if let Some((y0, y1)) = rows {
                panel.draw_rows(&frame, y0, y1);
            }
            shown = Some((seq, frame));
        }
        for p in panel.presses() {
            ui::ui().press(p.right);
        }
        std::thread::sleep(POLL);
    }
}

/// Start the panel thread: draws every new frame and reads the two buttons.
pub fn spawn() {
    std::thread::Builder::new()
        .name("panel".into())
        .spawn(|| {
            if let Some(panel) = BioPanel::new() {
                run_bio(panel);
            }
            log::warn!("panel: BIO engines unavailable: uDMA SPI and CPU-polled buttons");
            let Some(mut panel) = Panel::new() else {
                log::error!("panel: SPI2 or the HAL server unavailable: no screen");
                return;
            };
            panel.init();
            log::info!("panel: ST7789 240x240 on SPI2, buttons on PB{BTN_LEFT} / PB{BTN_RIGHT}");
            let mut shown: Option<(u32, Frame)> = None;
            // a press counts only after its button was seen released (held at boot: ignored)
            let mut held = [0u32; 2];
            let mut released = [false; 2];
            loop {
                let (seq, frame) = ui::ui().frame();
                if shown.as_ref().map(|(s, _)| *s) != Some(seq) {
                    let rows = match &shown {
                        Some((_, old)) => frame.changed_rows(old),
                        None => Some((0, HEIGHT as usize)),
                    };
                    if let Some((y0, y1)) = rows {
                        panel.draw_rows(&frame, y0, y1);
                    }
                    shown = Some((seq, frame));
                }
                for (k, pin) in [BTN_LEFT, BTN_RIGHT].into_iter().enumerate() {
                    if panel.pressed(pin) {
                        held[k] += 1;
                        if released[k] && held[k] == PRESS_READS {
                            released[k] = false;
                            ui::ui().press(k == 1);
                        }
                    } else {
                        held[k] = 0;
                        released[k] = true;
                    }
                }
                std::thread::sleep(POLL);
            }
        })
        .expect("panel thread");
}
