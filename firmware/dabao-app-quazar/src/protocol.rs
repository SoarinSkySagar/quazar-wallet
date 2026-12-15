//! Wire protocol between the host and the Quazar app.
//!
//! Frame (both directions): `length (u32 BE) || body`, `body = MSG_TYPE (0x51 'Q') || ...`.
//! The length counts the body. Over USB HID the frame is cut into 64-byte reports (the last
//! one zero-padded); over the emulator's TCP socket it is sent as is.
//!
//! Request body:  `0x51 || command (u8) || payload`
//! Response body: `0x51 || status (u8) || payload`   (status 0 = ok, else an error code and a
//!                                                     UTF-8 message as payload)
//!
//! | cmd  | name           | request payload                   | response payload |
//! |------|----------------|-----------------------------------|------------------|
//! | 0x01 | GET_VERSION    | -                                 | UTF-8 version, e.g. `quazar 0.1.0 (test seed)` |
//! | 0x02 | GET_PUBLIC_KEY | account u32, generation u32       | pkSeed (32) or pkRoot (32), as the account contract's bytes32 words |
//! | 0x03 | SIGN_TEST      | account u32, generation u32, hash (32) [, engine u8] | verify_hashes u32, sign_ms u32, digest (32), signature (5,646) over the digest = keccak256(0x19 "quazar test hash" 0x00 \|\| hash): never valid on chain |
//! | 0x06 | SIGN_TX        | account u32, generation u32, engine u8 (bit 7: token hints follow: length u16, count u8, then per token address (20), decimals u8, symbol length u8, symbol), unsigned frame tx (sig-hash preimage) | verify_hashes u32, sign_ms u32, sig_hash (32), signature (5,646) |
//! | 0x07 | SIGN_MESSAGE   | account u32, generation u32, engine u8, chain u64, account addr (20), kind u8 (0 personal, 1 EIP-712), data | sign_ms u32, digest (32), signature (5,646) |
//! | 0x08 | SIGN_SPONSOR   | account u32, generation u32, engine u8, sponsored tx length u32, sponsored frame tx (sig-hash preimage), approval frame tx (sig-hash preimage) | verify_hashes u32, sign_ms u32, approval sig_hash (32), signature (5,646) of the approval tx |
//! | 0x05 | GET_INFO       | -                                 | UTF-8: seed origin, scheme, engines, chip security state |
//! | 0x13 | SET_HOME       | account u32, balance u128 (wei), address (20), factory (20), verifier (20), account init code | - (the home screen shows the balance and the address; the device recomputes the address from its own key when it knows it, and refuses to show one that differs) |
//! | 0x16 | SHOW_KEY       | account u32, generation u32       | - (PIN first, then the key's 32 secret bytes as hex on the device's screen only) |
//! | 0x15 | NEW_WALLET     | -                                 | - (a device with no wallet makes one and shows its 24 words on its own screen; NO_WALLET (15) from every other command until then) |
//! | 0x18 | TRIPWIRE       | action u8: 0 status, 1 arm, 2 disarm (the PIN, on the device) | armed u8, tripped u8, wire reads right u8 (1/0) |
//! | 0x17 | SET_CLEAR_ROOT | empty, or root (32) and the release key's signature (5,646) | the root in force (32 bytes, zeros: none); a root is taken only if the signature verifies under the release key built into the firmware (clear.rs) |
//! | 0x14 | SET_ASSET      | account u32, decimals u8, amount u128 (smallest unit), symbol (UTF-8, 0..=11 bytes) | - (the home screen shows this token's balance in place of the ETH one; an empty symbol goes back to ETH) |
//! | 0x09 | GET_SECURITY   | -                                 | version u8 (3), chip u8, developer u8, paranoid u8, require_pq u8, possible_attacks u32, seed storage u8 (0 plain, 1 wrapped with the chip key, 2 host file), pin_set u8, pin_tries_left u8, passphrase u8, wallet u8 (0: brand new or erased), firmware id (UTF-8 `git describe`) |
//! | 0x0A | SHOW_PHRASE    | -                                 | "shown": the PIN again, then the 24 words on the device screen (never sent to the host) |
//! | 0x0B | RESTORE        | -                                 | "restored": 24 words entered on the device replace the seed |
//! | 0x0C | WIPE           | -                                 | "wiped": seed and PIN erased (two confirmations), a new seed made (then SET_PIN) |
//! | 0x0D | PASSPHRASE     | -                                 | passphrase_active u8: a passphrase entered on the device selects that wallet until restart |
//! | 0x0E | SET_PIN        | -                                 | "PIN set": choose the signing PIN on the device (twice), or change it (the current PIN first) |
//! | 0x0F | RESET_PIN      | -                                 | "PIN set": forgot it: this wallet's 24 words on the device, then a new PIN |
//!
//! **Signing PIN.** Every signature (SIGN_*) asks for the 8-bit PIN on the device after
//! Approve; NO_PIN (13) before one is set, PIN_LOCKED (14) after 5 wrong in a row.
//! | 0x10 | KECCAK_PROBE   | opt3 u32, 50 x u32 (LE) segment words | 64 x u32 (LE) HOUT words after one engine run |
//! | 0x11 | KECCAK_BENCH   | engine u8 (0 software, 1 hardware), count u32 | micros u32, matches_software u8 |
//! | 0x12 | BIO_SELFTEST   | -                                 | UTF-8 report: the BIO display and button engines checked by two test cores (board only, not in a panel build) |
//!
//! | 0x30 | DISPLAY_POLL   | [since_seq u32]                   | snapshot (below); the frame only if it changed since `since_seq` |
//! | 0x31 | DISPLAY_INPUT  | screen id u32, decision u8 (1 approve, 0 reject) | snapshot with the new frame (error if that screen is gone) |
//!
//! Snapshot: `seq u32, screen id u32, kind u8 (0 idle, 1 approval, 2 result, 3 PIN entry,
//! 4 other input: left = 0, right = 1), seconds left u8,
//! vdisplay u8, has_frame u8, [frame: 1,024 bytes]`. The frame is the device-rendered 128x64
//! 1-bit screen in SSD1306 page layout (byte page*128+x = pixels x, page*8..+7, LSB on top).
//! | 0x20 | RESULT         | -                                 | the pending job's response, or PENDING again |
//!
//! SIGN_TEST takes an optional trailing `engine u8`: 0 software Keccak on the CPU, 1 the
//! combohash engine, 2 the engine and the CPU in parallel (paired hashes).
//!
//! Long jobs: requests run on a worker thread. If the answer isn't ready within ~200 ms the
//! device replies status PENDING (7) with `job u8, keccak_permutations u32, elapsed_ms u32`;
//! the host then polls RESULT until it gets the real response. A new command while a job
//! runs is refused with BUSY (8) and the same progress payload. Jobs: 1 public key,
//! 2 sign, 3 status, 4 keccak probe, 5 keccak bench, 6 boot key derivation, 8 waiting for
//! approval on the device, 11 a flow on the device (PIN, words, restore, wipe, passphrase). Signing first shows an approval screen (`ui.rs`): REJECTED (9) on
//! reject or a 60 s timeout, NO_APPROVAL_UI (10) in a build without a display.
//!
//! All integers big-endian. SIGN_TEST is a development command: it signs a host-chosen
//! 32-byte value as a frame-tx sig hash with no approval (approval comes with M3).

pub const MSG_TYPE: u8 = 0x51;
/// Largest accepted body.
pub const MAX_LEN: usize = 16 * 1024;

pub const CMD_GET_VERSION: u8 = 0x01;
/// development: reset the chip (back in the bootloader when boot wait is on)
pub const CMD_REBOOT: u8 = 0x44;
/// development: the signing pool's counters
pub const CMD_STATS: u8 = 0x45;
pub const CMD_GET_PUBLIC_KEY: u8 = 0x02;
pub const CMD_SIGN_TEST: u8 = 0x03;
pub const CMD_GET_INFO: u8 = 0x05;
pub const CMD_SIGN_TX: u8 = 0x06;
pub const CMD_SIGN_MESSAGE: u8 = 0x07;
pub const CMD_SIGN_SPONSOR: u8 = 0x08;
pub const CMD_GET_SECURITY: u8 = 0x09;
pub const CMD_SHOW_PHRASE: u8 = 0x0A;
pub const CMD_RESTORE: u8 = 0x0B;
pub const CMD_WIPE: u8 = 0x0C;
pub const CMD_PASSPHRASE: u8 = 0x0D;
pub const CMD_SET_PIN: u8 = 0x0E;
/// NEW_WALLET: a brand new or erased device makes a wallet and shows its 24 words on its own screen.
pub const CMD_NEW_WALLET: u8 = 0x15;
/// SHOW_KEY: account u32, generation u32: the PIN, then that key's private seed on the device's screen.
pub const CMD_SHOW_KEY: u8 = 0x16;
pub const CMD_RESET_PIN: u8 = 0x0F;
pub const CMD_KECCAK_PROBE: u8 = 0x10;
pub const CMD_KECCAK_BENCH: u8 = 0x11;
pub const CMD_BIO_SELFTEST: u8 = 0x12;
pub const CMD_SET_HOME: u8 = 0x13;
pub const CMD_SET_ASSET: u8 = 0x14;
pub const CMD_SET_CLEAR_ROOT: u8 = 0x17;
pub const CMD_TRIPWIRE: u8 = 0x18;
pub const CMD_RESULT: u8 = 0x20;
pub const CMD_DISPLAY_POLL: u8 = 0x30;
pub const CMD_DISPLAY_INPUT: u8 = 0x31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    BadRequest = 1,
    UnknownCommand = 2,
    // 3 was BudgetExhausted (signature counters, earlier firmware)
    SigningFailed = 4,
    StoreFailed = 5,
    NoHardware = 6,
    Pending = 7,
    Busy = 8,
    Rejected = 9,
    NoApprovalUi = 10,
    /// No signing PIN set yet.
    NoPin = 13,
    /// 5 wrong PINs in a row: signing is locked until the PIN is reset with the words.
    PinLocked = 14,
    /// The device has no wallet yet: create or restore one first.
    NoWallet = 15,
    /// The tripwire tripped: the device is locked until the PIN is reset with the recovery words.
    Tripped = 16,
}

pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(4 + body.len());
    f.extend_from_slice(&(body.len() as u32).to_be_bytes());
    f.extend_from_slice(body);
    f
}

pub fn response(status: Status, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 + payload.len());
    b.push(MSG_TYPE);
    b.push(status as u8);
    b.extend_from_slice(payload);
    frame(&b)
}

pub fn error(status: Status, msg: &str) -> Vec<u8> {
    response(status, msg.as_bytes())
}

/// Body length from a 4-byte prefix; `None` if 0 or above [`MAX_LEN`].
pub fn body_len(prefix: [u8; 4]) -> Option<usize> {
    match u32::from_be_bytes(prefix) as usize {
        0 => None,
        n if n > MAX_LEN => None,
        n => Some(n),
    }
}

/// Cut a frame into 64-byte HID reports (last one zero-padded).
#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
pub fn to_reports(frame: &[u8]) -> Vec<[u8; 64]> {
    frame
        .chunks(64)
        .map(|c| {
            let mut r = [0u8; 64];
            r[..c.len()].copy_from_slice(c);
            r
        })
        .collect()
}

/// Reassembles a frame from 64-byte HID reports.
#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
#[derive(Default)]
pub struct Reassembler {
    buf: Vec<u8>,
    need: Option<usize>,
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
pub enum Assembled {
    Pending,
    Body(Vec<u8>),
    /// Bad length prefix: the transfer can't be delimited; start over with the next report.
    Invalid,
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
impl Reassembler {
    pub fn push(&mut self, report: &[u8; 64]) -> Assembled {
        self.buf.extend_from_slice(report);
        if self.need.is_none() {
            match body_len([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) {
                Some(n) => self.need = Some(n),
                None => {
                    self.buf.clear();
                    return Assembled::Invalid;
                }
            }
        }
        let n = self.need.unwrap();
        if self.buf.len() < 4 + n {
            return Assembled::Pending;
        }
        let body = self.buf[4..4 + n].to_vec();
        self.buf.clear();
        self.need = None;
        Assembled::Body(body)
    }
}

/// `account u32 || generation u32` at the start of a payload.
pub fn key_path(p: &[u8]) -> Option<(u32, u32)> {
    if p.len() < 8 {
        return None;
    }
    Some((u32::from_be_bytes(p[0..4].try_into().ok()?), u32::from_be_bytes(p[4..8].try_into().ok()?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_round_trip() {
        let body: Vec<u8> = (0..6600u32).map(|i| i as u8).collect();
        let f = frame(&body);
        let mut r = Reassembler::default();
        let reports = to_reports(&f);
        assert_eq!(reports.len(), (f.len() + 63) / 64);
        let mut out = None;
        for (i, rep) in reports.iter().enumerate() {
            match r.push(rep) {
                Assembled::Pending => assert!(i + 1 < reports.len()),
                Assembled::Body(b) => out = Some(b),
                Assembled::Invalid => panic!("invalid"),
            }
        }
        assert_eq!(out.unwrap(), body);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(body_len([0, 0, 0, 0]), None);
        assert_eq!(body_len((MAX_LEN as u32 + 1).to_be_bytes()), None);
        assert_eq!(body_len(2u32.to_be_bytes()), Some(2));
    }

    #[test]
    fn key_path_parsing() {
        assert_eq!(key_path(&[0, 0, 0, 1, 0, 0, 0, 2]), Some((1, 2)));
        assert_eq!(key_path(&[0, 0, 0]), None);
    }
}
