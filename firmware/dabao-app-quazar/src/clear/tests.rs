//! Tests of the clear-signing reader: a tiny release builder (what tools/clear-release.mjs does)
//! and calldata made with `cast`.

use super::*;

// ---- leaf builder ----

fn text(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

fn path(base: u8, steps: &[(u8, i16, i16)]) -> Vec<u8> {
    let mut p = vec![base, steps.len() as u8];
    for (kind, a, b) in steps {
        p.push(*kind);
        match kind {
            0 => p.push(*a as u8),
            2 => p.extend_from_slice(&a.to_be_bytes()),
            3 => {
                p.extend_from_slice(&a.to_be_bytes());
                p.extend_from_slice(&b.to_be_bytes());
            }
            _ => {}
        }
    }
    p
}

const FIELD: u8 = 0;
const GROUP: u8 = 1;

fn field(label: &str, visible: &[u8], path: Vec<u8>, format: Vec<u8>) -> Vec<u8> {
    let mut f = Vec::new();
    text(&mut f, label);
    if visible.is_empty() {
        f.extend_from_slice(&[0, 0]);
    } else {
        f.extend_from_slice(visible);
    }
    f.push(FIELD);
    f.extend(path);
    f.extend(format);
    f
}

fn group(label: &str, path: Vec<u8>, inner: Vec<Vec<u8>>) -> Vec<u8> {
    let mut f = Vec::new();
    text(&mut f, label);
    f.extend_from_slice(&[0, 0, GROUP]);
    f.extend(path);
    f.push(inner.len() as u8);
    for i in inner {
        f.extend(i);
    }
    f
}

fn desc(chain: u32, contract: [u8; 20], selector: [u8; 4], intent: &str, args: &[Vec<u8>], fields: Vec<Vec<u8>>) -> Vec<u8> {
    let mut l = vec![KIND_DESC];
    l.extend_from_slice(&chain.to_be_bytes());
    l.extend_from_slice(&contract);
    l.extend_from_slice(&selector);
    text(&mut l, intent);
    l.push(args.len() as u8);
    for a in args {
        l.extend(a);
    }
    l.push(fields.len() as u8);
    for f in fields {
        l.extend(f);
    }
    l
}

fn token_leaf(chain: u32, address: [u8; 20], decimals: u8, symbol: &str) -> Vec<u8> {
    let mut l = vec![KIND_TOKEN];
    l.extend_from_slice(&chain.to_be_bytes());
    l.extend_from_slice(&address);
    l.push(decimals);
    text(&mut l, symbol);
    l
}

// types
fn uint() -> Vec<u8> { vec![0, 32] }
fn int() -> Vec<u8> { vec![1, 32] }
fn uint8() -> Vec<u8> { vec![0, 1] }
fn address() -> Vec<u8> { vec![2] }
fn bytes() -> Vec<u8> { vec![5] }
fn array(t: Vec<u8>) -> Vec<u8> { [vec![7], t].concat() }
fn tuple(ts: &[Vec<u8>]) -> Vec<u8> { [vec![9, ts.len() as u8], ts.concat()].concat() }

// formats
fn raw() -> Vec<u8> { vec![0] }
fn addr_fmt() -> Vec<u8> { vec![1] }
fn token_amount(token: Vec<u8>, threshold: Option<([u8; 32], &str)>) -> Vec<u8> {
    let mut f = vec![3];
    f.extend(token);
    f.push(0); // no native sentinels
    match threshold {
        None => f.push(0),
        Some((w, m)) => {
            f.push(1);
            f.extend_from_slice(&w);
            text(&mut f, m);
        }
    }
    f
}

/// (root, proof of each leaf) with the sorted-pair tree, an odd one out going up.
fn tree(leaves: &[Vec<u8>]) -> ([u8; 32], Vec<Vec<[u8; 32]>>) {
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| leaf_hash(l)).collect();
    let mut proofs = vec![Vec::new(); leaves.len()];
    let mut idx: Vec<usize> = (0..leaves.len()).collect();
    while level.len() > 1 {
        for (leaf, pos) in idx.iter_mut().enumerate() {
            if *pos ^ 1 < level.len() {
                proofs[leaf].push(level[*pos ^ 1]);
            }
            *pos /= 2;
        }
        level = level.chunks(2).map(|c| if c.len() == 2 { node(&c[0], &c[1]) } else { c[0] }).collect();
    }
    (level[0], proofs)
}

fn bundle_bytes(entries: &[(&Vec<u8>, &Vec<[u8; 32]>)]) -> Vec<u8> {
    let mut b = vec![entries.len() as u8];
    for (leaf, proof) in entries {
        b.push(proof.len() as u8);
        for p in proof.iter() {
            b.extend_from_slice(p);
        }
        b.extend_from_slice(&(leaf.len() as u16).to_be_bytes());
        b.extend_from_slice(leaf);
    }
    b
}

pub(super) fn load(leaves: &[Vec<u8>]) -> Bundle {
    let (root, proofs) = tree(leaves);
    let entries: Vec<_> = leaves.iter().zip(&proofs).collect();
    Bundle::parse(&bundle_bytes(&entries), &root).expect("the bundle proves")
}

const CHAIN: u32 = 3_151_908;
pub(super) const SENDER: [u8; 20] = [0x5e; 20];
const ROUTER: [u8; 20] = [0xb0; 20];
const TOKEN_A: [u8; 20] = [0x70; 20];
const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ROUTE: [u8; 4] = [0x4b, 0xc3, 0x90, 0xd8];

pub(super) fn frame(target: [u8; 20], data: Vec<u8>, value: u128) -> Frame {
    Frame {
        mode: 2,
        flags: 0,
        target: Some(target),
        value,
        data_len: data.len(),
        selector: Some(data[..4].try_into().unwrap()),
        head: data[..data.len().min(crate::frametx::HEAD_LEN)].to_vec(),
        data,
    }
}

pub(super) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// route((address token, uint256 amount)[] legs, address to, uint256 deadline, int256 slippage, uint8 mode, bytes data):
/// two legs (5 of token 0x70.., 1 raw unit of 0x71..), to 0xaa.., deadline 2026-01-01, slippage -5, mode 1,
/// and an inner transfer(0xab.., 20000000).
const ROUTE_CALL: &str = "4bc390d800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000000000000000000000000000000000000000000000000000006955b900fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000001600000000000000000000000000000000000000000000000000000000000000002000000000000000000000000707070707070707070707070707070707070707000000000000000000000000000000000000000000000000000000000004c4b40000000000000000000000000717171717171717171717171717171717171717100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000044a9059cbb000000000000000000000000abababababababababababababababababababab0000000000000000000000000000000000000000000000000000000001312d0000000000000000000000000000000000000000000000000000000000";

fn route_descriptor() -> Vec<u8> {
    let leg = tuple(&[address(), uint()]);
    desc(
        CHAIN,
        ROUTER,
        ROUTE,
        "Route a swap",
        &[array(leg), address(), uint(), int(), uint8(), bytes()],
        vec![
            group(
                "Leg",
                path(0, &[(0, 0, 0), (1, 0, 0)]),
                vec![
                    field("Token", &[], path(1, &[(0, 0, 0)]), vec![9]),
                    field("Amount", &[], path(1, &[(0, 1, 0)]), token_amount(path(1, &[(0, 0, 0)]), None)),
                ],
            ),
            field("Receiver", &[], path(0, &[(0, 1, 0)]), addr_fmt()),
            field("Deadline", &[], path(0, &[(0, 2, 0)]), vec![4, 0]),
            field("Slippage", &[], path(0, &[(0, 3, 0)]), raw()),
            field("Mode", &[], path(0, &[(0, 4, 0)]), [vec![7, 2], u256(0).to_vec(), { let mut t = Vec::new(); text(&mut t, "Exact in"); t }, u256(1).to_vec(), { let mut t = Vec::new(); text(&mut t, "Exact out"); t }].concat()),
            field("Then", &[], path(0, &[(0, 5, 0)]), vec![11, 0]),
        ],
    )
}

fn transfer_descriptor() -> Vec<u8> {
    desc(
        CHAIN,
        ANY,
        TRANSFER,
        "Send tokens",
        &[address(), uint()],
        vec![
            field("To", &[], path(0, &[(0, 0, 0)]), addr_fmt()),
            field("Amount", &[], path(0, &[(0, 1, 0)]), token_amount(path(3, &[]), Some(([0xff; 32], "Unlimited")))),
        ],
    )
}

fn release() -> Bundle {
    load(&[route_descriptor(), transfer_descriptor(), token_leaf(CHAIN, TOKEN_A, 6, "tUSD")])
}

fn line<'a>(r: &'a Rendered, starts: &str) -> &'a str {
    &r.lines.iter().find(|(_, l)| l.trim_start().starts_with(starts)).unwrap_or_else(|| panic!("no line {starts}: {:#?}", r.lines)).1
}

#[test]
fn nested_arrays_tuples_enums_dates_and_inner_calls() {
    let b = release();
    let r = render(&b, CHAIN as u64, SENDER, &frame(ROUTER, unhex(ROUTE_CALL), 0)).unwrap();
    assert_eq!(r.intent, "Route a swap");
    assert_eq!(line(&r, "Leg 1/2"), "Leg 1/2");
    assert_eq!(r.lines.iter().filter(|(_, l)| l.contains("Token: tUSD")).count(), 1, "the first leg's token has a signed ticker");
    assert!(r.lines.iter().any(|(_, l)| l.trim() == "Amount: 5 tUSD"));
    // the second leg's token is not in the release: raw units with a warning
    let warn = r.lines.iter().find(|(t, _)| *t == Some(Tone::Warn)).unwrap();
    assert!(warn.1.contains("1 raw units of unknown token 0x7171"));
    assert_eq!(line(&r, "Receiver"), "Receiver: 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(line(&r, "Deadline"), "Deadline: 2026-01-01 00:00 UTC");
    assert_eq!(line(&r, "Slippage"), "Slippage: -5");
    assert_eq!(line(&r, "Mode"), "Mode: Exact out");
    // the inner transfer is read in the any-contract descriptor, indented
    assert_eq!(line(&r, "Then"), "Then: Send tokens");
    assert!(r.lines.iter().any(|(_, l)| l == "  To: 0xabababababababababababababababababababab"));
    // its token is the inner call's target, which is not given (no callee path): raw units, warned
    assert!(r.lines.iter().any(|(t, l)| *t == Some(Tone::Warn) && l.contains("Amount") && l.contains("20000000 raw units of an unknown token")));
}

#[test]
fn visibility_rules_and_native_sources() {
    // the amount 20000000 as a word
    let mut amount = [0u8; 32];
    amount[28..].copy_from_slice(&20_000_000u32.to_be_bytes());
    let rule = |kind: u8| [vec![kind, 1], amount.to_vec()].concat();
    let ctx_desc = desc(
        CHAIN,
        ANY,
        TRANSFER,
        "Send tokens",
        &[address(), uint()],
        vec![
            field("Hidden", &[1, 0], path(0, &[(0, 0, 0)]), addr_fmt()),
            field("From", &[], path(4, &[]), addr_fmt()),
            field("Native value", &[], path(2, &[]), vec![2]),
            field("Only on match", &rule(3), path(0, &[(0, 1, 0)]), raw()),
            field("Not on match", &rule(2), path(0, &[(0, 1, 0)]), raw()),
        ],
    );
    let b = load(&[ctx_desc]);
    let data = unhex("a9059cbb000000000000000000000000abababababababababababababababababababab0000000000000000000000000000000000000000000000000000000001312d00");
    let r = render(&b, CHAIN as u64, SENDER, &frame([9; 20], data, 1_500_000_000_000_000_000)).unwrap();
    assert!(!r.lines.iter().any(|(_, l)| l.starts_with("Hidden")), "visible: never");
    assert_eq!(line(&r, "From"), "From: 0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e");
    assert_eq!(line(&r, "Native value"), "Native value: 1.5 ETH");
    assert_eq!(line(&r, "Only on match"), "Only on match: 20000000");
    assert!(!r.lines.iter().any(|(_, l)| l.starts_with("Not on match")), "hidden when equal");
}

#[test]
fn unlimited_threshold_is_called_out() {
    let b = release();
    let mut data = unhex("a9059cbb000000000000000000000000abababababababababababababababababababab");
    data.extend_from_slice(&[0xff; 32]);
    let r = render(&b, CHAIN as u64, SENDER, &frame(TOKEN_A, data, 0)).unwrap();
    let l = r.lines.iter().find(|(_, l)| l.starts_with("Amount")).unwrap();
    assert_eq!(l, &(Some(Tone::Warn), "Amount: Unlimited".to_string()));
}

#[test]
fn a_changed_or_unproven_entry_refuses_the_whole_bundle() {
    let leaves = vec![route_descriptor(), transfer_descriptor(), token_leaf(CHAIN, TOKEN_A, 6, "tUSD")];
    let (root, proofs) = tree(&leaves);
    let good = bundle_bytes(&[(&leaves[1], &proofs[1])]);
    assert!(Bundle::parse(&good, &root).is_some());
    let mut bad = good.clone();
    let at = bad.len() - 9;
    bad[at] ^= 1;
    assert!(Bundle::parse(&bad, &root).is_none());
    assert!(Bundle::parse(&good, &[7; 32]).is_none(), "another root");
    assert!(Bundle::parse(&[good, vec![0]].concat(), &root).is_none(), "trailing bytes");
}

#[test]
fn calls_that_do_not_fit_are_not_read() {
    let b = release();
    let good = unhex(ROUTE_CALL);
    // another chain, another contract's selector, data cut short, a corrupted offset, more data than was kept
    assert!(render(&b, 1, SENDER, &frame(ROUTER, good.clone(), 0)).is_none());
    assert!(render(&b, CHAIN as u64, SENDER, &frame(ROUTER, good[..good.len() - 40].to_vec(), 0)).is_none());
    let mut bad = good.clone();
    bad[4 + 31] = 0xff; // the legs array's offset points far away
    assert!(render(&b, CHAIN as u64, SENDER, &frame(ROUTER, bad, 0)).is_none());
    let mut f = frame(ROUTER, good, 0);
    f.data_len += 10;
    assert!(render(&b, CHAIN as u64, SENDER, &f).is_none());
    assert!(render(&b, CHAIN as u64, SENDER, &frame(ROUTER, vec![0xde, 0xad, 0xbe, 0xef], 0)).is_none());
}

#[test]
fn formats() {
    assert_eq!(date(0), "1970-01-01 00:00 UTC");
    assert_eq!(date(1_767_225_600), "2026-01-01 00:00 UTC");
    assert_eq!(duration(90_061), "1d 1h 1m 1s");
    assert_eq!(duration(0), "0s");
    assert_eq!(text_of(b"hi there"), "hi there");
    assert_eq!(text_of(&[0xff, 0x00]), "0xff00");
    assert_eq!(eth(1_500_000_000_000_000_000), "1.5 ETH");
    let mut w = [0xffu8; 32];
    assert_eq!(signed_decimal(&w, 32), "-1");
    w[..31].fill(0);
    w[31] = 7;
    assert_eq!(signed_decimal(&w, 32), "7");
    let mut small = [0u8; 32];
    small[31] = 0xfe; // int8 -2
    assert_eq!(signed_decimal(&small, 1), "-2");
    assert_eq!(chain_name(8453), "Base");
}

#[test]
fn the_release_signature_binds_the_root() {
    let seed = [1u8; 32];
    let mut ctx = quazar_lean_sphincs::Ctx::new(SoftKeccak);
    let key = quazar_lean_sphincs::SigningKey::new(&mut ctx, &seed);
    let root = [9u8; 32];
    let sig = key.sign(&mut ctx, &release_message(&root)).unwrap();
    let pk = key.public_key().to_bytes();
    assert!(verify_release(&pk, &root, &sig[..]));
    assert!(!verify_release(&pk, &[8; 32], &sig[..]));
    assert!(!verify_release(&[0; 36], &root, &sig[..]), "no release key built in: nothing verifies");
}

#[test]
fn named_descriptors_show_the_contract_and_the_function() {
    // a kind 4 leaf: a kind 3 descriptor, then the contract's name and the function's signature
    let board = [0xd0; 20];
    let post = [0x12, 0x34, 0x56, 0x78];
    let mut leaf = desc(CHAIN, board, post, "Post a note", &[vec![6]], vec![field("Note", &[0, 0], path(0, &[(0, 0, 0)]), raw())]);
    leaf[0] = KIND_DESC_NAMED;
    text(&mut leaf, "DemoBoard");
    text(&mut leaf, "post(string)");
    let (root, proofs) = tree(std::slice::from_ref(&leaf));
    let b = Bundle::parse(&bundle_bytes(&[(&leaf, &proofs[0])]), &root).expect("a named descriptor proves");
    // post("hi"): offset 32, length 2, "hi"
    let mut data = post.to_vec();
    let mut w = [0u8; 32];
    w[31] = 32;
    data.extend_from_slice(&w);
    w[31] = 2;
    data.extend_from_slice(&w);
    let mut s = [0u8; 32];
    s[..2].copy_from_slice(b"hi");
    data.extend_from_slice(&s);
    let r = render(&b, CHAIN as u64, SENDER, &frame(board, data, 0)).unwrap();
    assert_eq!(r.intent, "Post a note");
    assert_eq!(line(&r, "Contract"), "Contract: DemoBoard");
    assert_eq!(line(&r, "Function"), "Function: post(string)");
    assert!(r.lines.iter().any(|(_, l)| l == &format!("0x{}", "d0".repeat(20))));
    assert_eq!(line(&r, "Note"), "Note: hi");
    // a named leaf cut short (no signature text) is refused whole
    let mut short = leaf.clone();
    short.truncate(leaf.len() - 1 - "post(string)".len());
    let (root2, proofs2) = tree(std::slice::from_ref(&short));
    assert!(Bundle::parse(&bundle_bytes(&[(&short, &proofs2[0])]), &root2).is_none());
}
