//! The command words the BIO display engine (`firmware/bio/display/main.c`) takes, and a
//! model of the bytes it puts on the SPI wire. Platform independent, so the encoding is unit
//! tested on the host; the board self-test (`bioio.rs`) checks the real core against the
//! same model, byte for byte.

use crate::screen::{Frame, PALETTE, WIDTH};

pub const OP_CMD: u32 = 0x1;
pub const OP_DATA: u32 = 0x2;
pub const OP_RUN: u32 = 0x3;
pub const OP_PAL: u32 = 0x4;
#[cfg_attr(not(feature = "panel"), allow(dead_code))]
pub const OP_SYNC: u32 = 0x6;

/// A button event from the BIO button engine (`firmware/bio/buttons/main.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Press {
    /// false: left (Reject / 0), true: right (Approve / 1)
    pub right: bool,
    pub held_ms: u32,
}

/// Decode a word from FIFO3: a button event (bit 31 set) or something else.
pub fn press_of(w: u32) -> Option<Press> {
    (w & 0x8000_0000 != 0).then(|| Press { right: (w >> 24) & 1 == 1, held_ms: w & 0x00ff_ffff })
}

pub fn rgb565(c: [u8; 3]) -> u16 {
    (c[0] as u16 >> 3) << 11 | (c[1] as u16 >> 2) << 5 | c[2] as u16 >> 3
}

pub fn cmd(c: u8) -> u32 {
    OP_CMD << 28 | c as u32
}

pub fn data(d: u8) -> u32 {
    OP_DATA << 28 | d as u32
}

/// Load the device palette into the engine.
pub fn palette_words() -> Vec<u32> {
    PALETTE.iter().enumerate().map(|(i, c)| OP_PAL << 28 | (i as u32) << 16 | rgb565(*c) as u32).collect()
}

/// Rows `y0..y1` of `frame`: set the window, start the memory write, then the pixels as
/// colour runs (4-bit index + count), which the engine expands to RGB565.
pub fn rows_words(frame: &Frame, y0: usize, y1: usize) -> Vec<u32> {
    let w = WIDTH as usize;
    let mut out = vec![cmd(0x2A), data(0), data(0), data(0), data((w - 1) as u8)];
    out.extend([cmd(0x2B), data(0), data(y0 as u8), data(0), data((y1 - 1) as u8), cmd(0x2C)]);
    let px = &frame.0[y0 * w..y1 * w];
    let mut i = 0;
    while i < px.len() {
        let c = px[i];
        let mut n = 1;
        while i + n < px.len() && px[i + n] == c && n < 0xffff {
            n += 1;
        }
        out.push(OP_RUN << 28 | (c as u32 & 15) << 16 | n as u32);
        i += n;
    }
    out
}

/// What the engine sends for `words`: (DC, byte) per byte on the wire.
pub fn wire_bytes(words: &[u32]) -> Vec<(bool, u8)> {
    let mut pal = [0u16; 16];
    let mut out = Vec::new();
    for &w in words {
        match w >> 28 {
            OP_CMD => out.push((false, w as u8)),
            OP_DATA => out.push((true, w as u8)),
            OP_RUN => {
                let c = pal[(w >> 16) as usize & 15];
                for _ in 0..(w & 0xffff) {
                    out.push((true, (c >> 8) as u8));
                    out.push((true, c as u8));
                }
            }
            OP_PAL => pal[(w >> 16) as usize & 15] = w as u16,
            _ => {}
        }
    }
    out
}

/// The same rows as the uDMA driver (`panel.rs`) sends them: window commands, then every
/// pixel as RGB565 high byte first. The engine must put exactly this on the wire.
pub fn direct_bytes(frame: &Frame, y0: usize, y1: usize) -> Vec<(bool, u8)> {
    let w = WIDTH as usize;
    let mut out = vec![(false, 0x2A), (true, 0), (true, 0), (true, 0), (true, (w - 1) as u8)];
    out.extend([(false, 0x2B), (true, 0), (true, y0 as u8), (true, 0), (true, (y1 - 1) as u8), (false, 0x2C)]);
    for &p in &frame.0[y0 * w..y1 * w] {
        let c = rgb565(PALETTE[p as usize & 15]);
        out.push((true, (c >> 8) as u8));
        out.push((true, c as u8));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::{render, Screen};

    #[test]
    fn runs_expand_to_the_direct_pixels() {
        let f = render(&Screen::Boot, 0, 60);
        let mut words = palette_words();
        words.extend(rows_words(&f, 0, 240));
        assert_eq!(wire_bytes(&words), direct_bytes(&f, 0, 240));
        // a few rows mid-frame
        words = palette_words();
        words.extend(rows_words(&f, 100, 103));
        assert_eq!(wire_bytes(&words), direct_bytes(&f, 100, 103));
    }

    #[test]
    fn runs_are_compact() {
        let f = render(&Screen::Boot, 0, 60);
        let words = rows_words(&f, 0, 240);
        // a 115,200-byte frame in a few hundred words: 4-bit colour + run length
        assert!(words.len() < 1000, "{} words", words.len());
    }

    #[test]
    fn button_events() {
        assert_eq!(press_of(0x8100_0032), Some(Press { right: true, held_ms: 50 }));
        assert_eq!(press_of(0x8000_0320), Some(Press { right: false, held_ms: 800 }));
        assert_eq!(press_of(0x6000_0001), None, "a display sync word is not a press");
    }
}
