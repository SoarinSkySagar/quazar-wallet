//! Breadboard continuity tester for the Dabao (temporary; not part of Quazar).
//!
//! Every header GPIO is an input with its pull-up on, so an open pin reads high. Once a second:
//!   1. every pin reading low is connected to GND;
//!   2. each other pin in turn is driven low (2 mA), and every pin that follows it low is
//!      connected to it.
//! The connections are printed on the USB serial console whenever they change
//! (`screen /dev/ttyACM0` on the laptop), with a heartbeat every 10 s.
//!
//! Only wire GPIOs to each other or to GND. A GPIO wired to 3V3 is shorted for a moment
//! when it is driven low: never connect 3V3, VSYS or VBUS to a pin under test.

use bao1x_api::{IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort, IoxValue};
use std::time::{Duration, Instant};

/// The header GPIOs, by their silkscreen labels. Left out: PB13 / PB14 (UART2) and PC13 (PROG).
const PINS: [(&str, IoxPort, u8); 17] = [
    ("PB1", IoxPort::PB, 1),
    ("PB2", IoxPort::PB, 2),
    ("PB3", IoxPort::PB, 3),
    ("PB4", IoxPort::PB, 4),
    ("PB5", IoxPort::PB, 5),
    ("PB11", IoxPort::PB, 11),
    ("PB12", IoxPort::PB, 12),
    ("PC0", IoxPort::PC, 0),
    ("PC1", IoxPort::PC, 1),
    ("PC2", IoxPort::PC, 2),
    ("PC3", IoxPort::PC, 3),
    ("PC7", IoxPort::PC, 7),
    ("PC8", IoxPort::PC, 8),
    ("PC9", IoxPort::PC, 9),
    ("PC10", IoxPort::PC, 10),
    ("PC11", IoxPort::PC, 11),
    ("PC12", IoxPort::PC, 12),
];

const SETTLE: Duration = Duration::from_millis(2);

fn input(iox: &IoxHal, port: IoxPort, pin: u8) {
    iox.setup_pin(
        port,
        pin,
        Some(IoxDir::Input),
        Some(IoxFunction::Gpio),
        Some(IoxEnable::Enable),
        Some(IoxEnable::Enable),
        None,
        None,
    );
}

fn drive_low(iox: &IoxHal, port: IoxPort, pin: u8) {
    // the output level first, so the pin never shows a high level as it becomes an output
    iox.set_gpio_pin_value(port, pin, IoxValue::Low);
    iox.setup_pin(
        port,
        pin,
        Some(IoxDir::Output),
        Some(IoxFunction::Gpio),
        None,
        Some(IoxEnable::Disable),
        None,
        Some(IoxDriveStrength::Drive2mA),
    );
}

fn low(iox: &IoxHal, port: IoxPort, pin: u8) -> bool {
    matches!(iox.get_gpio_pin_value(port, pin), IoxValue::Low)
}

/// One scan: (pins tied to GND, groups of pins tied to each other).
fn scan(iox: &IoxHal) -> (Vec<&'static str>, Vec<Vec<&'static str>>) {
    for &(_, port, pin) in &PINS {
        input(iox, port, pin);
    }
    std::thread::sleep(SETTLE);
    let grounded: Vec<bool> = PINS.iter().map(|&(_, port, pin)| low(iox, port, pin)).collect();

    // union-find over the pins that are not grounded
    let mut group: Vec<usize> = (0..PINS.len()).collect();
    fn root(g: &mut [usize], mut i: usize) -> usize {
        while g[i] != i {
            g[i] = g[g[i]];
            i = g[i];
        }
        i
    }
    for a in 0..PINS.len() {
        if grounded[a] {
            continue;
        }
        let (_, pa, na) = PINS[a];
        drive_low(iox, pa, na);
        std::thread::sleep(SETTLE);
        for b in 0..PINS.len() {
            if b == a || grounded[b] {
                continue;
            }
            let (_, pb, nb) = PINS[b];
            if low(iox, pb, nb) {
                let (ra, rb) = (root(&mut group, a), root(&mut group, b));
                group[ra] = rb;
            }
        }
        input(iox, pa, na);
        std::thread::sleep(SETTLE);
    }

    let gnd: Vec<&str> = PINS.iter().zip(&grounded).filter(|(_, &g)| g).map(|(p, _)| p.0).collect();
    let mut groups: Vec<Vec<&str>> = Vec::new();
    let mut seen = vec![false; PINS.len()];
    for i in 0..PINS.len() {
        if grounded[i] || seen[i] {
            continue;
        }
        let r = root(&mut group, i);
        let members: Vec<usize> = (0..PINS.len()).filter(|&j| !grounded[j] && root(&mut group, j) == r).collect();
        for &j in &members {
            seen[j] = true;
        }
        if members.len() > 1 {
            groups.push(members.iter().map(|&j| PINS[j].0).collect());
        }
    }
    (gnd, groups)
}

fn report(gnd: &[&str], groups: &[Vec<&str>]) -> String {
    let mut lines = Vec::new();
    if !gnd.is_empty() {
        lines.push(format!("  connected to GND: {}", gnd.join(", ")));
    }
    for g in groups {
        lines.push(format!("  connected together: {}", g.join(" <-> ")));
    }
    if lines.is_empty() {
        lines.push("  nothing connected".into());
    }
    lines.join("\n")
}

/// Ask the log server to mirror the console to the USB serial port (log server opcode 4,
/// TryHookUsbMirror; the USB console service sends the same request for a console app). Retries
/// until the USB driver is up. Returns whether the mirror is on.
fn hook_usb_console() -> bool {
    let Ok(sid) = xous::SID::from_bytes(b"xous-log-server ").ok_or(()) else { return false };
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
    // time to open the USB serial console before the first report
    std::thread::sleep(Duration::from_secs(5));
    if !mirrored {
        log::warn!("pintest: the USB console mirror could not be hooked");
    }
    let names: Vec<&str> = PINS.iter().map(|p| p.0).collect();
    println!("Dabao pin tester: checking {}", names.join(" "));
    println!("Wire pins to each other or to GND only (never to 3V3, VSYS or VBUS).");

    let iox = IoxHal::new();
    let mut last = String::new();
    let mut said = Instant::now();
    let mut scans = 0u32;
    loop {
        let (gnd, groups) = scan(&iox);
        scans += 1;
        let now = report(&gnd, &groups);
        if now != last {
            println!("[scan {scans}] changed:\n{now}");
            last = now;
            said = Instant::now();
        } else if said.elapsed() >= Duration::from_secs(10) {
            println!("[scan {scans}] no change:\n{last}");
            said = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
}
