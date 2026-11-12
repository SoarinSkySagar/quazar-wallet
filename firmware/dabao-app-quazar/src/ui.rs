//! Device screen and approval.
//!
//! The device decides every screen and **renders it itself** into a 128x64 framebuffer
//! (`screen.rs`, SSD1306 layout, `embedded-graphics`). Signing asks for a decision with
//! [`Ui::ask`]: the request blocks until the user approves, rejects, or the timeout passes
//! (= reject).
//!
//! Backends:
//! * `vdisplay` (cargo feature, default on for now): the **virtual display**. The rendered
//!   framebuffer is read over USB by `tools/quazar_display.py`, which only turns its bits into
//!   pixels in a window and sends the Approve / Reject presses back (`DISPLAY_POLL` /
//!   `DISPLAY_INPUT`). Development stand-in: the laptop could fake the window or the presses.
//! * none: without a display the device refuses every signing request (never auto-approves).
//!   A real OLED backend sends the same framebuffer to the panel and reads physical buttons.

use crate::screen::{self, Frame, View};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const COLS: usize = 25;
pub const ROWS: usize = 8;
/// How long an approval screen waits before rejecting.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a result screen (SIGNED, REJECTED, ...) stays before the idle screen returns.
pub const RESULT_TIME: Duration = Duration::from_secs(4);

pub const KIND_IDLE: u8 = 0;
pub const KIND_APPROVAL: u8 = 1;
pub const KIND_RESULT: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
    Timeout,
    /// No approval backend in this build.
    Unavailable,
}

struct State {
    /// Bumped on every visual change (new screen, countdown tick).
    seq: u32,
    /// Identifies the current screen; a button press must name it.
    id: u32,
    kind: u8,
    lines: Vec<String>,
    idle: Vec<String>,
    deadline: Option<Instant>,
    /// Seconds left last time the approval screen was rendered.
    shown_left: u8,
    decision: Option<(u32, bool)>,
    result_until: Option<Instant>,
}

impl State {
    fn show(&mut self, kind: u8, lines: Vec<String>) {
        self.seq = self.seq.wrapping_add(1);
        self.id = self.id.wrapping_add(1);
        self.kind = kind;
        self.lines = fit(&lines);
        self.result_until = (kind == KIND_RESULT).then(|| Instant::now() + RESULT_TIME);
        if kind != KIND_APPROVAL {
            self.deadline = None;
        }
    }

    fn left(&self) -> u8 {
        self.deadline.map(|d| d.saturating_duration_since(Instant::now()).as_secs().min(255) as u8).unwrap_or(0)
    }

    /// Time-based changes: result screens expire, the countdown ticks.
    fn tick(&mut self) {
        if self.kind == KIND_RESULT && self.result_until.is_some_and(|t| Instant::now() >= t) {
            let idle = self.idle.clone();
            self.show(KIND_IDLE, idle);
        }
        if self.kind == KIND_APPROVAL {
            let left = self.left();
            if left != self.shown_left {
                self.shown_left = left;
                self.seq = self.seq.wrapping_add(1);
            }
        }
    }

    fn render(&self) -> Frame {
        screen::render(&View {
            kind: self.kind,
            lines: &self.lines,
            left: self.shown_left,
            timeout: APPROVAL_TIMEOUT.as_secs() as u8,
        })
    }
}

pub struct Ui {
    state: Mutex<State>,
    cv: Condvar,
}

static UI: OnceLock<Ui> = OnceLock::new();

pub fn ui() -> &'static Ui {
    UI.get_or_init(|| Ui {
        state: Mutex::new(State {
            seq: 1,
            id: 1,
            kind: KIND_IDLE,
            lines: vec!["QUAZAR".into(), "starting...".into()],
            idle: vec![],
            deadline: None,
            shown_left: 0,
            decision: None,
            result_until: None,
        }),
        cv: Condvar::new(),
    })
}

/// Fit text to the screen: at most ROWS lines of COLS characters.
pub fn fit(lines: &[String]) -> Vec<String> {
    lines.iter().take(ROWS).map(|l| l.chars().take(COLS).collect()).collect()
}

/// A DISPLAY_POLL / DISPLAY_INPUT answer.
pub struct Snapshot {
    pub seq: u32,
    pub id: u32,
    pub kind: u8,
    pub left: u8,
    /// `None` when the caller already has frame `seq`.
    pub frame: Option<Frame>,
}

impl Ui {
    pub const fn enabled() -> bool {
        cfg!(feature = "vdisplay")
    }

    /// Set the screen shown when nothing needs a decision.
    pub fn set_idle(&self, lines: Vec<String>) {
        let mut s = self.state.lock().unwrap();
        s.idle = fit(&lines);
        if s.kind == KIND_IDLE {
            let idle = s.idle.clone();
            s.show(KIND_IDLE, idle);
        }
    }

    /// Show a short result screen (`lines[0]` drawn large); idle returns after RESULT_TIME.
    pub fn show_result(&self, lines: Vec<String>) {
        self.state.lock().unwrap().show(KIND_RESULT, lines);
    }

    /// Show an approval screen and block until the user decides or `timeout` passes.
    pub fn ask(&self, lines: Vec<String>, timeout: Duration) -> Decision {
        if !Self::enabled() {
            return Decision::Unavailable;
        }
        let mut s = self.state.lock().unwrap();
        s.deadline = Some(Instant::now() + timeout);
        s.shown_left = s.left();
        s.decision = None;
        s.show(KIND_APPROVAL, lines);
        let id = s.id;
        let deadline = s.deadline.unwrap();
        loop {
            if let Some((did, approve)) = s.decision.take() {
                if did == id {
                    // `input` has already switched the screen
                    return if approve { Decision::Approve } else { Decision::Reject };
                }
            }
            let now = Instant::now();
            if now >= deadline {
                s.show(KIND_RESULT, vec!["TIMED OUT".into(), "no decision in 60 s".into(), "nothing signed".into()]);
                return Decision::Timeout;
            }
            s = self.cv.wait_timeout(s, deadline - now).unwrap().0;
        }
    }

    /// DISPLAY_POLL: the current screen; the frame only if it changed since `since`.
    pub fn poll(&self, since: Option<u32>) -> Snapshot {
        let mut s = self.state.lock().unwrap();
        s.tick();
        let frame = (since != Some(s.seq)).then(|| s.render());
        Snapshot { seq: s.seq, id: s.id, kind: s.kind, left: s.shown_left, frame }
    }

    /// DISPLAY_INPUT: a button press for screen `id`. Switches the screen at once (so the
    /// display reacts immediately) and returns the new frame; `None` if that screen is gone.
    pub fn input(&self, id: u32, approve: bool) -> Option<Snapshot> {
        let mut s = self.state.lock().unwrap();
        if s.kind != KIND_APPROVAL || s.id != id {
            return None;
        }
        let code = s.lines.get(1).cloned().unwrap_or_default();
        s.decision = Some((id, approve));
        if approve {
            s.show(KIND_RESULT, vec!["APPROVED".into(), code, "signing on the chip...".into()]);
            s.result_until = None; // stays until the signer shows its result
        } else {
            s.show(KIND_RESULT, vec!["REJECTED".into(), code, "nothing signed".into()]);
        }
        self.cv.notify_all();
        Some(Snapshot { seq: s.seq, id: s.id, kind: s.kind, left: 0, frame: Some(s.render()) })
    }
}
