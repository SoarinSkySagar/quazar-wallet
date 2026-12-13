//! What a contract call does, in the words the device screen shows.
//!
//! The device signs a call only after showing what it does. Calls it can decode are shown in
//! full: ERC-20 transfer / approve / transferFrom, ERC-721 and ERC-1155 transfers,
//! setApprovalForAll, WETH deposit / withdraw, the Quazar multisig actions. Anything else is
//! shown with its target and function selector and an explicit BLIND warning, since the
//! arguments can't be shown.
//!
//! **Token hints.** The device doesn't know token names or decimals; the app may send them
//! (SIGN_TX hints: token address, decimals, symbol). With a hint, an amount shows as
//! "1.5 USDC*" and the screen says the name and decimals come from the app. The token's
//! address is always shown, so the hint can't hide which contract is called.

use crate::frametx::{self, Frame};
use crate::screen::{Row, Tone};

const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)
const MS_PROPOSE: [u8; 4] = [0x93, 0xba, 0x3f, 0x15]; // propose(address,uint256,bytes)
const MS_APPROVE: [u8; 4] = [0xb7, 0x59, 0xf9, 0x54]; // approve(uint256)
const MS_EXECUTE: [u8; 4] = [0xfe, 0x0d, 0x94, 0xc1]; // execute(uint256)
const MS_REVOKE: [u8; 4] = [0x20, 0xc5, 0x42, 0x9b]; // revoke(uint256)
const TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd]; // transferFrom(address,address,uint256) (ERC-20 and ERC-721)
const NFT_SAFE_TRANSFER: [u8; 4] = [0x42, 0x84, 0x2e, 0x0e]; // safeTransferFrom(address,address,uint256)
const NFT_SAFE_TRANSFER_DATA: [u8; 4] = [0xb8, 0x8d, 0x4f, 0xde]; // safeTransferFrom(address,address,uint256,bytes)
const SET_APPROVAL_FOR_ALL: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65]; // setApprovalForAll(address,bool)
const MULTI_SAFE_TRANSFER: [u8; 4] = [0xf2, 0x42, 0x43, 0x2a]; // safeTransferFrom(address,address,uint256,uint256,bytes) (ERC-1155)
const WETH_DEPOSIT: [u8; 4] = [0xd0, 0xe3, 0x0d, 0xb0]; // deposit()
const WETH_WITHDRAW: [u8; 4] = [0x2e, 0x1a, 0x7d, 0x4d]; // withdraw(uint256)

/// What the app says a token is (unchecked: shown as coming from the app).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenHint {
    pub token: [u8; 20],
    pub decimals: u8,
    pub symbol: String,
}

/// SIGN_TX hints: count u8, then per token: address (20), decimals u8, symbol length u8,
/// symbol (ASCII, at most 11 characters).
pub fn parse_hints(b: &[u8]) -> Option<Vec<TokenHint>> {
    let (&n, mut rest) = b.split_first()?;
    let mut out = Vec::new();
    for _ in 0..n {
        let token: [u8; 20] = rest.get(..20)?.try_into().ok()?;
        let (decimals, len) = (*rest.get(20)?, *rest.get(21)? as usize);
        let sym = rest.get(22..22 + len)?;
        if len > 11 || decimals > 36 || !sym.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c)) {
            return None;
        }
        out.push(TokenHint { token, decimals, symbol: String::from_utf8(sym.to_vec()).ok()? });
        rest = &rest[22 + len..];
    }
    rest.is_empty().then_some(out)
}

/// `w` with `decimals` decimals ("1.5"), trailing zeros dropped; "~10^n" if too long.
pub fn scaled(w: &[u8; 32], decimals: u8) -> String {
    if w.iter().all(|&b| b == 0xff) {
        return "UNLIMITED".into();
    }
    let d = decimal(w);
    let dec = decimals as usize;
    let (int, frac) = if d.len() > dec { (d[..d.len() - dec].to_string(), d[d.len() - dec..].to_string()) } else { ("0".into(), format!("{d:0>dec$}")) };
    let frac = frac.trim_end_matches('0');
    let s = if frac.is_empty() { int } else { format!("{int}.{}", &frac[..frac.len().min(8)]) };
    if s.len() > 18 { format!("~10^{}", d.len() - 1 - dec.min(d.len() - 1)) } else { s }
}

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

/// One call as lines of text for a batch review page (every detail the device knows, the address
/// in full): `(heading, lines)`.
pub fn page(f: &Frame, hints: &[TokenHint]) -> (String, Vec<(Option<Tone>, String)>) {
    let hex = |a: &[u8]| -> String { a.iter().map(|x| format!("{x:02x}")).collect() };
    let eth_line = |v: u128| format!("{}.{:04} ETH", v / 1_000_000_000_000_000_000, (v % 1_000_000_000_000_000_000) / 100_000_000_000_000);
    match (f.target, f.data_len) {
        (Some(t), 0) => ("Send".into(), vec![(None, format!("Send {}", eth_line(f.value))), (None, format!("To 0x{}", hex(&t)))]),
        (None, n) => ("BLIND: deploy".into(), vec![(Some(Tone::Warn), format!("Deploys a contract ({n} bytes of code)"))]),
        (Some(_), _) => {
            let v = describe(f, hints);
            let mut lines: Vec<(Option<Tone>, String)> = Vec::new();
            if f.value > 0 {
                lines.push((None, format!("Also sends {}", eth_line(f.value))));
            }
            for r in v.rows {
                match r {
                    Row::Addr(l, a) => lines.push((None, format!("{l} 0x{}", hex(&a)))),
                    Row::Kv(k, val) => lines.push((None, format!("{k}: {val}"))),
                    Row::Text(t) => lines.push((None, t)),
                    Row::Hex(l, b) => lines.push((None, format!("{l} {}", hex(&b)))),
                    Row::Warn(t) => lines.push((Some(Tone::Warn), t)),
                }
            }
            (v.heading.to_string(), lines)
        }
    }
}

/// Describe a single call that carries data (a plain ETH send has no data).
pub fn describe(f: &Frame, hints: &[TokenHint]) -> View {
    let target = f.target.unwrap_or([0; 20]);
    let hint = hints.iter().find(|h| h.token == target);
    // an amount of this token: scaled with the app's hint, else in base units
    let token_amount = |n: &[u8; 32]| match hint {
        Some(h) => format!("{} {}*", scaled(n, h.decimals), h.symbol),
        None => amount(n),
    };
    let unit_note = || -> Row {
        match hint {
            Some(_) => Row::Warn("*name/decimals from the app".into()),
            None => Row::Warn("Amount in token base units".into()),
        }
    };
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
                    Row::Kv("Amount", token_amount(&n)),
                    Row::Kv("Token", frametx::short_addr(&target)),
                    unit_note(),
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
                        Row::Kv("Allowance", token_amount(&n)),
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
        // ERC-20 transferFrom and ERC-721 transferFrom share a selector: with a token hint
        // (decimals) it's an amount, without it the number may be an NFT id
        TRANSFER_FROM if f.data_len == 100 && f.value == 0 => match (arg_addr(h, 0), arg_addr(h, 1), arg_word(h, 2)) {
            (Some(from), Some(to), Some(n)) => View {
                tag: "TRANSFER",
                heading: if hint.is_some() { "Move tokens from an account" } else { "Move tokens or an NFT" },
                big_value: false,
                rows: vec![
                    Row::Addr("From", from),
                    Row::Addr("To", to),
                    Row::Kv(if hint.is_some() { "Amount" } else { "Amount / NFT id" }, token_amount(&n)),
                    Row::Kv("Contract", frametx::short_addr(&target)),
                ],
            },
            _ => blind("BLIND: odd transferFrom"),
        },
        NFT_SAFE_TRANSFER | NFT_SAFE_TRANSFER_DATA if f.value == 0 && f.data_len >= 100 => {
            match (arg_addr(h, 0), arg_addr(h, 1), arg_word(h, 2)) {
                (Some(from), Some(to), Some(id)) => {
                    let mut rows = vec![
                        Row::Addr("To", to),
                        Row::Kv("NFT id", short_number(&id)),
                        Row::Kv("Collection", frametx::short_addr(&target)),
                        Row::Kv("From", frametx::short_addr(&from)),
                    ];
                    // safeTransferFrom(.., bytes) with an empty `bytes` is 4 + 5 words
                    if sel == NFT_SAFE_TRANSFER_DATA && f.data_len > 4 + 32 * 5 {
                        rows.push(Row::Warn("BLIND: extra data not shown".into()));
                    }
                    View { tag: "NFT", heading: "Send an NFT", big_value: false, rows }
                }
                _ => blind("BLIND: odd NFT transfer"),
            }
        }
        SET_APPROVAL_FOR_ALL if f.data_len == 68 && f.value == 0 => match (arg_addr(h, 0), arg_word(h, 1)) {
            (Some(op), Some(on)) if on[..31].iter().all(|&b| b == 0) && on[31] <= 1 => {
                if on[31] == 1 {
                    View {
                        tag: "APPROVE",
                        heading: "Allow ALL your NFTs here",
                        big_value: false,
                        rows: vec![
                            Row::Addr("Operator", op),
                            Row::Kv("Collection", frametx::short_addr(&target)),
                            Row::Warn("It can take EVERY NFT of it".into()),
                        ],
                    }
                } else {
                    View {
                        tag: "APPROVE",
                        heading: "Stop an NFT operator",
                        big_value: false,
                        rows: vec![Row::Addr("Operator", op), Row::Kv("Collection", frametx::short_addr(&target))],
                    }
                }
            }
            _ => blind("BLIND: odd setApprovalForAll"),
        },
        MULTI_SAFE_TRANSFER if f.value == 0 && f.data_len >= 4 + 32 * 6 => {
            match (arg_addr(h, 0), arg_addr(h, 1), arg_word(h, 2), arg_word(h, 3)) {
                (Some(_from), Some(to), Some(id), Some(n)) => {
                    let mut rows = vec![
                        Row::Addr("To", to),
                        Row::Kv("Token id", short_number(&id)),
                        Row::Kv("Amount", amount(&n)),
                        Row::Kv("Contract", frametx::short_addr(&target)),
                    ];
                    // 4 + 6 words is the encoding with empty `bytes`
                    if f.data_len > 4 + 32 * 6 {
                        rows.push(Row::Warn("BLIND: extra data not shown".into()));
                    }
                    View { tag: "TOKEN", heading: "Send multi-tokens (ERC-1155)", big_value: false, rows }
                }
                _ => blind("BLIND: odd ERC-1155 transfer"),
            }
        }
        WETH_DEPOSIT if f.data_len == 4 => View {
            tag: "WRAP",
            heading: "Wrap ETH (deposit)",
            big_value: true,
            rows: vec![Row::Kv("Into", frametx::short_addr(&target)), Row::Warn("Only to a WETH you trust".into())],
        },
        WETH_WITHDRAW if f.data_len == 36 && f.value == 0 => match arg_word(h, 0) {
            Some(n) => View {
                tag: "UNWRAP",
                heading: "Unwrap ETH (withdraw)",
                big_value: false,
                rows: vec![Row::Kv("Amount", format!("{} {}", scaled(&n, 18), hint.map(|h| h.symbol.as_str()).unwrap_or("WETH"))), Row::Kv("From", frametx::short_addr(&target))],
            },
            None => blind("BLIND: odd withdraw"),
        },
        _ => blind("BLIND: arguments not shown"),
    }
}

/// A number for one screen line: decimal if short, else hex start..end.
fn short_number(w: &[u8; 32]) -> String {
    let d = decimal(w);
    if d.len() <= 15 {
        return d;
    }
    let h: String = w.iter().skip_while(|&&b| b == 0).map(|b| format!("{b:02x}")).collect();
    format!("0x{}..{}", &h[..6], &h[h.len() - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn describe_(f: &Frame) -> View {
        describe(f, &[])
    }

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
            head: data[..data.len().min(frametx::HEAD_LEN)].to_vec(),
            data: data.clone(),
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
        let v = describe_(&call(TRANSFER, &[addr_word(7), num(1500)], 0));
        assert_eq!(v.tag, "TOKEN");
        assert!(matches!(v.rows[0], Row::Addr("To", a) if a == [7; 20]));
        assert!(matches!(&v.rows[1], Row::Kv("Amount", s) if s == "1500"));
    }

    #[test]
    fn unlimited_approval_is_called_out() {
        let v = describe_(&call(APPROVE, &[addr_word(9), [0xff; 32]], 0));
        assert!(matches!(&v.rows[1], Row::Kv("Allowance", s) if s == "UNLIMITED"));
        assert!(matches!(&v.rows[3], Row::Warn(s) if s.contains("ALL")));
    }

    #[test]
    fn unknown_calls_are_marked_blind() {
        let v = describe_(&call([1, 2, 3, 4], &[num(1)], 0));
        assert!(v.heading.starts_with("BLIND"));
        // transfer with extra trailing data is not shown as a clean transfer
        let v = describe_(&call(TRANSFER, &[addr_word(7), num(1)], 1));
        assert!(v.heading.starts_with("BLIND"));
    }

    #[test]
    fn token_hints_scale_the_amount_and_say_so() {
        let f = call(TRANSFER, &[addr_word(7), num(1_500_000)], 0);
        let usdc = TokenHint { token: [0xaa; 20], decimals: 6, symbol: "USDC".into() };
        let v = describe(&f, &[usdc.clone()]);
        assert!(matches!(&v.rows[1], Row::Kv("Amount", s) if s == "1.5 USDC*"));
        assert!(matches!(&v.rows[3], Row::Warn(s) if s.contains("from the app")));
        // a hint for another token changes nothing
        let other = TokenHint { token: [0xbb; 20], ..usdc };
        assert!(matches!(&describe(&f, &[other]).rows[1], Row::Kv("Amount", s) if s == "1500000"));
    }

    #[test]
    fn hints_parse_strictly() {
        let mut b = vec![1];
        b.extend([0xaa; 20]);
        b.extend([6, 4]);
        b.extend(b"USDC");
        assert_eq!(parse_hints(&b).unwrap()[0].symbol, "USDC");
        let mut bad = b.clone();
        bad[23] = b' '; // a space in the symbol
        assert!(parse_hints(&bad).is_none());
        b.push(0); // trailing junk
        assert!(parse_hints(&b).is_none());
    }

    #[test]
    fn scaled_amounts() {
        assert_eq!(scaled(&num(1_500_000), 6), "1.5");
        assert_eq!(scaled(&num(1), 6), "0.000001");
        assert_eq!(scaled(&num(10u64.pow(18)), 18), "1");
        assert_eq!(scaled(&num(0), 18), "0");
    }

    #[test]
    fn nft_and_operator_calls() {
        let v = describe_(&call(NFT_SAFE_TRANSFER, &[addr_word(1), addr_word(2), num(42)], 0));
        assert_eq!(v.heading, "Send an NFT");
        assert!(matches!(&v.rows[1], Row::Kv("NFT id", s) if s == "42"));
        let all = describe_(&call(SET_APPROVAL_FOR_ALL, &[addr_word(3), num(1)], 0));
        assert!(all.heading.contains("ALL"));
        let off = describe_(&call(SET_APPROVAL_FOR_ALL, &[addr_word(3), num(0)], 0));
        assert_eq!(off.heading, "Stop an NFT operator");
        let tf = describe_(&call(TRANSFER_FROM, &[addr_word(1), addr_word(2), num(5)], 0));
        assert!(matches!(&tf.rows[2], Row::Kv("Amount / NFT id", s) if s == "5"));
        let m = describe_(&call(MULTI_SAFE_TRANSFER, &[addr_word(1), addr_word(2), num(9), num(3), num(160), num(0)], 0));
        assert_eq!(m.rows.len(), 4, "empty data: no blind warning");
    }

    #[test]
    fn multisig_actions() {
        let p = describe_(&call(MS_PROPOSE, &[addr_word(5), num(10u64.pow(17)), num(96), num(0)], 0));
        assert_eq!(p.heading, "Propose a multisig payment");
        assert!(matches!(&p.rows[1], Row::Kv("Amount", s) if s == "0.1000 ETH"));
        assert_eq!(p.rows.len(), 3, "no call data: no blind warning");
        let with_call = describe_(&call(MS_PROPOSE, &[addr_word(5), num(0), num(96), num(4)], 32));
        assert!(matches!(&with_call.rows[3], Row::Warn(s) if s.contains("BLIND")));
        let e = describe_(&call(MS_EXECUTE, &[num(3)], 0));
        assert!(matches!(&e.rows[0], Row::Kv("Proposal", s) if s == "#3"));
    }
}
