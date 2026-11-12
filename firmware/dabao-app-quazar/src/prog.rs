//! The Dabao's PROG button as a second Approve button.
//!
//! PROG is on PC13 (the boot switch, shared with the USB SE0 control; see
//! `bao1x-hal/src/board/dabao.rs`). After boot `usb-bao1x` leaves PC13 an input with its
//! pull-up, so the pin reads high, and low while PROG is held. This thread polls it through the
//! bao1x HAL server and, on a clean press during an approval screen, approves that screen
//! exactly like the on-screen Approve button (`Ui::approve_current`). Everything else stays as
//! it was: the display buttons work as before, and PROG does nothing outside an approval.
//!
//! On the Dabao, pressing PROG can also disturb the USB link for a moment (the schematic notes
//! the button disconnects USB); the bridge reconnects on its own.

use crate::ui;
use bao1x_api::{IoxHal, IoxPort, IoxValue};
use std::time::Duration;

const PORT: IoxPort = IoxPort::PC;
const PIN: u8 = 13;
const POLL: Duration = Duration::from_millis(20);
/// Consecutive low reads that count as a press (debounce: 3 x 20 ms).
const PRESS_READS: u32 = 3;

pub fn spawn() {
    std::thread::Builder::new()
        .name("prog-button".into())
        .spawn(|| {
            let iox = IoxHal::new();
            // a press counts only after the button was seen released (held at boot: ignored)
            let mut released = false;
            let mut low = 0u32;
            loop {
                let pressed = matches!(iox.get_gpio_pin_value(PORT, PIN), IoxValue::Low);
                if pressed {
                    low += 1;
                    if released && low == PRESS_READS {
                        released = false;
                        if ui::ui().approve_current() {
                            log::info!("approved with the PROG button");
                        }
                    }
                } else {
                    low = 0;
                    released = true;
                }
                std::thread::sleep(POLL);
            }
        })
        .expect("prog button thread");
}
