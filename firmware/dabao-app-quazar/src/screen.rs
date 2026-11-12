//! On-chip rendering of the device screen.
//!
//! The screen is a 128x64 1-bit framebuffer in the **SSD1306 GDDRAM layout**: 8 pages of 128
//! bytes, byte `page * 128 + x` holding pixels (x, page*8 .. page*8+7), LSB at the top.
//! Everything shown to the user is drawn here, on the Baochip, with `embedded-graphics`:
//!
//! * now (`vdisplay`): the 1,024 framebuffer bytes go over USB and the laptop window only
//!   turns bits into pixels;
//! * later (real OLED): the same bytes go to the SSD1306 over I2C/SPI unchanged.

use embedded_graphics::{
    mono_font::{
        ascii::{FONT_10X20, FONT_5X8},
        MonoTextStyle,
    },
    pixelcolor::BinaryColor,
    prelude::*,
    primitives::{PrimitiveStyle, Rectangle},
    text::{Alignment, Baseline, Text, TextStyleBuilder},
};

pub const WIDTH: u32 = 128;
pub const HEIGHT: u32 = 64;
pub const FRAME_LEN: usize = (WIDTH * HEIGHT / 8) as usize;

/// 128x64 monochrome framebuffer, SSD1306 page layout.
#[derive(Clone)]
pub struct Frame(pub [u8; FRAME_LEN]);

impl Frame {
    pub fn new() -> Self {
        Frame([0; FRAME_LEN])
    }
}

impl OriginDimensions for Frame {
    fn size(&self) -> Size {
        Size::new(WIDTH, HEIGHT)
    }
}

impl DrawTarget for Frame {
    type Color = BinaryColor;
    type Error = core::convert::Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<BinaryColor>>>(&mut self, pixels: I) -> Result<(), Self::Error> {
        for Pixel(p, c) in pixels {
            if p.x < 0 || p.y < 0 || p.x >= WIDTH as i32 || p.y >= HEIGHT as i32 {
                continue;
            }
            let (x, y) = (p.x as usize, p.y as usize);
            let i = (y / 8) * WIDTH as usize + x;
            let bit = 1u8 << (y % 8);
            if c.is_on() {
                self.0[i] |= bit;
            } else {
                self.0[i] &= !bit;
            }
        }
        Ok(())
    }
}

/// What the screen shows (see `ui.rs`). `lines[0]` is the title.
pub struct View<'a> {
    pub kind: u8,
    pub lines: &'a [String],
    /// Seconds left on an approval screen.
    pub left: u8,
    pub timeout: u8,
}

const ROW: i32 = 8;

fn text(f: &mut Frame, s: &str, x: i32, row: i32, on: bool) {
    let style = MonoTextStyle::new(&FONT_5X8, if on { BinaryColor::On } else { BinaryColor::Off });
    Text::with_baseline(s, Point::new(x, row * ROW), style, Baseline::Top).draw(f).ok();
}

fn title_bar(f: &mut Frame, title: &str) {
    Rectangle::new(Point::new(0, 0), Size::new(WIDTH, 9))
        .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
        .draw(f)
        .ok();
    text(f, title, 2, 0, false);
}

/// Draw `view` into a fresh frame.
pub fn render(view: &View) -> Frame {
    let mut f = Frame::new();
    let lines = view.lines;
    let title = lines.first().map(String::as_str).unwrap_or("");
    match view.kind {
        // approval: title bar, details, countdown bar, button hints
        1 => {
            title_bar(&mut f, title);
            for (i, l) in lines.iter().skip(1).take(5).enumerate() {
                text(&mut f, l, 2, i as i32 + 1, true);
            }
            let full = WIDTH as i32 - 4;
            let w = if view.timeout > 0 { full * view.left as i32 / view.timeout as i32 } else { 0 };
            Rectangle::new(Point::new(2, 6 * ROW + 2), Size::new(full as u32, 4))
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(&mut f)
                .ok();
            Rectangle::new(Point::new(2, 6 * ROW + 2), Size::new(w.max(0) as u32, 4))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                .draw(&mut f)
                .ok();
            text(&mut f, "<REJECT", 1, 7, true);
            let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
            let right = TextStyleBuilder::new().alignment(Alignment::Right).baseline(Baseline::Top).build();
            Text::with_text_style("APPROVE>", Point::new(WIDTH as i32 - 1, 7 * ROW), style, right)
                .draw(&mut f)
                .ok();
        }
        // result: big word, details below
        2 => {
            let big = MonoTextStyle::new(&FONT_10X20, BinaryColor::On);
            let centre = TextStyleBuilder::new().alignment(Alignment::Center).baseline(Baseline::Top).build();
            Text::with_text_style(title, Point::new(WIDTH as i32 / 2, 6), big, centre).draw(&mut f).ok();
            for (i, l) in lines.iter().skip(1).take(4).enumerate() {
                text(&mut f, l, 2, i as i32 + 4, true);
            }
        }
        // idle
        _ => {
            title_bar(&mut f, title);
            for (i, l) in lines.iter().skip(1).take(7).enumerate() {
                text(&mut f, l, 2, i as i32 + 1, true);
            }
        }
    }
    f
}
