//! What a contract call does, in the words the device screen shows.
//!
//! The device signs a call only after showing what it does. Calls it can decode are shown in
//! full (ERC-20 transfer / approve with recipient and amount, the Quazar multisig actions);
//! anything else is shown with its target and function selector and an explicit BLIND
//! warning, since the arguments can't be shown.

use crate::frametx::{self, Frame};
use crate::screen::Row;

const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)
const MS_PROPOSE: [u8; 4] = [0x93, 0xba, 0x3f, 0x15]; // propose(address,uint256,bytes)
const MS_APPROVE: [u8; 4] = [0xb7, 0x59, 0xf9, 0x54]; // approve(uint256)
const MS_EXECUTE: [u8; 4] = [0xfe, 0x0d, 0x94, 0xc1]; // execute(uint256)
const MS_REVOKE: [u8; 4] = [0x20, 0xc5, 0x42, 0x9b]; // revoke(uint256)

/// How the screen presents one call with data.
pub struct View {
    pub tag: &'static str,
    pub heading: &'static str,
    /// Show the ETH value as the big number (false: the call's own rows carry the amount).
    pub big_value: bool,
    pub rows: Vec<Row>,
}

/// The ABI address argument in word `i` (bytes 4 + 32*i ..), if it is a clean address.
fn arg_addr(head: &[u8], i: usize) -> Option<[u8; 20]> {
    let w = head.get(4 + 32 * i..4 + 32 * (i + 1))?;
    w[..12].iter().all(|&b| b == 0).then(|| w[12..].try_into().unwrap())
}

fn arg_word(head: &[u8], i: usize) -> Option<[u8; 32]> {
    head.get(4 + 32 * i..4 + 32 * (i + 1)).map(|w| w.try_into().unwrap())
}

/// A uint256 in decimal.
pub fn decimal(w: &[u8; 32]) -> String {
    let mut digits = Vec::new();
    let mut n = *w;
    while n.iter().any(|&b| b != 0) {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

/// A token amount for a 15-character screen field: digits, or "huge" / "UNLIMITED".
fn amount(w: &[u8; 32]) -> String {
    if w.iter().all(|&b| b == 0xff) {
        return "UNLIMITED".into();
    }
    let d = decimal(w);
    if d.len() > 22 {
        format!("~10^{}", d.len() - 1)
    } else {
        d
    }
}

/// Describe a single call that carries data (a plain ETH send has no data).
pub fn describe(f: &Frame) -> View {
    let target = f.target.unwrap_or([0; 20]);
    // the amber BLIND heading says the arguments can't be shown
    let blind = |heading: &'static str| View {
        tag: "CALL",
        heading,
        big_value: true,
        rows: vec![
            Row::Addr("To", target),
            match f.selector {
                Some(sel) => Row::Kv("Function", format!("0x{}", sel.iter().map(|b| format!("{b:02x}")).collect::<String>())),
                None => Row::Kv("Data", format!("{} bytes", f.data_len)),
            },
        ],
    };
    let Some(sel) = f.selector else { return blind("BLIND: data, not a call") };
    let h = &f.head;
    match sel {
        TRANSFER if f.data_len == 68 && f.value == 0 => match (arg_addr(h, 0), arg_word(h, 1)) {
            (Some(to), Some(n)) => View {
                tag: "TOKEN",
                heading: "Send tokens",
                big_value: false,
                rows: vec![
                    Row::Addr("To", to),
                    Row::Kv("Amount", amount(&n)),
                    Row::Kv("Token", frametx::short_addr(&target)),
                    Row::Warn("Amount in token base units".into()),
                ],
            },
            _ => blind("BLIND: odd token transfer"),
        },
        APPROVE if f.data_len == 68 && f.value == 0 => match (arg_addr(h, 0), arg_word(h, 1)) {
            (Some(spender), Some(n)) => {
                let unlimited = n.iter().all(|&b| b == 0xff);
                View {
                    tag: "APPROVE",
                    heading: "Allow spending tokens",
                    big_value: false,
                    rows: vec![
                        Row::Addr("Spender", spender),
                        Row::Kv("Allowance", amount(&n)),
                        Row::Kv("Token", frametx::short_addr(&target)),
                        Row::Warn(if unlimited { "Spender can take ALL of it".into() } else { "Spender can take this much".into() }),
                    ],
                }
            }
            _ => blind("BLIND: odd token approval"),
        },
        MS_PROPOSE if f.value == 0 && f.data_len >= 4 + 32 * 4 => match (arg_addr(h, 0), arg_word(h, 1)) {
            (Some(to), Some(v)) => {
                let wei = (v[..16].iter().all(|&b| b == 0)).then(|| u128::from_be_bytes(v[16..].try_into().unwrap()));
                let mut rows = vec![
                    Row::Addr("Pays to", to),
                    Row::Kv("Amount", wei.map(|w| format!("{} ETH", frametx::eth(w))).unwrap_or_else(|| "huge".into())),
                    Row::Kv("Multisig", frametx::short_addr(&target)),
                ];
                // the encoding of propose(to, value, "") is exactly 4 + 4 words
                if f.data_len > 4 + 32 * 4 {
                    rows.push(Row::Warn("BLIND: proposal includes a call".into()));
                }
                View { tag: "MULTISIG", heading: "Propose a multisig payment", big_value: false, rows }
            }
            _ => blind("BLIND: odd multisig proposal"),
        },
        MS_APPROVE | MS_EXECUTE | MS_REVOKE if f.data_len == 36 && f.value == 0 => {
            let id = arg_word(h, 0).map(|w| decimal(&w)).unwrap_or_default();
            let heading = match sel {
                MS_APPROVE => "Approve a multisig proposal",
                MS_EXECUTE => "Execute a multisig proposal",
                _ => "Revoke a multisig approval",
            };
            View {
                tag: "MULTISIG",
                heading,
                big_value: false,
                rows: vec![Row::Kv("Proposal", format!("#{id}")), Row::Kv("Multisig", frametx::short_addr(&target))],
            }
        }
        _ => blind("BLIND: arguments not shown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(sel: [u8; 4], words: &[[u8; 32]], extra: usize) -> Frame {
        let mut data = sel.to_vec();
        for w in words {
            data.extend_from_slice(w);
        }
        data.extend(std::iter::repeat(0).take(extra));
        Frame {
            mode: 2,
            flags: 0,
            target: Some([0xaa; 20]),
            value: 0,
            data_len: data.len(),
            selector: Some(sel),
            head: data[..data.len().min(68)].to_vec(),
        }
    }
    fn addr_word(a: u8) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].fill(a);
        w
    }
    fn num(n: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&n.to_be_bytes());
        w
    }

    #[test]
    fn decimal_works() {
        assert_eq!(decimal(&num(0)), "0");
        assert_eq!(decimal(&num(1_000_000)), "1000000");
        assert_eq!(decimal(&[0xff; 32]).len(), 78);
    }

    #[test]
    fn token_transfer_shows_recipient_and_amount() {
        let v = describe(&call(TRANSFER, &[addr_word(7), num(1500)], 0));
        assert_eq!(v.tag, "TOKEN");
        assert!(matches!(v.rows[0], Row::Addr("To", a) if a == [7; 20]));
        assert!(matches!(&v.rows[1], Row::Kv("Amount", s) if s == "1500"));
    }

    #[test]
    fn unlimited_approval_is_called_out() {
        let v = describe(&call(APPROVE, &[addr_word(9), [0xff; 32]], 0));
        assert!(matches!(&v.rows[1], Row::Kv("Allowance", s) if s == "UNLIMITED"));
        assert!(matches!(&v.rows[3], Row::Warn(s) if s.contains("ALL")));
    }

    #[test]
    fn unknown_calls_are_marked_blind() {
        let v = describe(&call([1, 2, 3, 4], &[num(1)], 0));
        assert!(v.heading.starts_with("BLIND"));
        // transfer with extra trailing data is not shown as a clean transfer
        let v = describe(&call(TRANSFER, &[addr_word(7), num(1)], 1));
        assert!(v.heading.starts_with("BLIND"));
    }

    #[test]
    fn multisig_actions() {
        let p = describe(&call(MS_PROPOSE, &[addr_word(5), num(10u64.pow(17)), num(96), num(0)], 0));
        assert_eq!(p.heading, "Propose a multisig payment");
        assert!(matches!(&p.rows[1], Row::Kv("Amount", s) if s == "0.1000 ETH"));
        assert_eq!(p.rows.len(), 3, "no call data: no blind warning");
        let with_call = describe(&call(MS_PROPOSE, &[addr_word(5), num(0), num(96), num(4)], 32));
        assert!(matches!(&with_call.rows[3], Row::Warn(s) if s.contains("BLIND")));
        let e = describe(&call(MS_EXECUTE, &[num(3)], 0));
        assert!(matches!(&e.rows[0], Row::Kv("Proposal", s) if s == "#3"));
    }
}
