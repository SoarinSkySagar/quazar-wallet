//! Clear signing: ERC-7730 descriptors, read and checked on the device.
//!
//! A descriptor says what a contract function does in words: an intent ("Swap tokens") and its
//! arguments with labels and formats (an address, a token amount, a date, an enum, text). The
//! laptop may pick the descriptors for a transaction, but it can't make one up: every descriptor
//! and token entry comes with a Merkle proof to a **release root**, and the root is signed with the
//! **release key** whose leanSPHINCS public key is built into this firmware (`clear_pk.bin`).
//! A descriptor the host leaves out only means the call is shown the old way (decoded by
//! `calls.rs`, or BLIND); a descriptor it changes fails its proof and the transaction is refused.
//!
//! The release is made by `tools/clear-release.mjs` from ERC-7730 JSON files (the registry's, with
//! `includes`, `$ref` and constants resolved there); the formats here are the ones it writes.
//! The device reads the call's ABI itself: a descriptor carries its function's argument types, so
//! paths into tuples and arrays (`orders.[].amount`) are walked on the device, with every offset
//! checked.
//!
//! ```text
//! bundle     = count u8, then per entry: proof length u8, proof (32 bytes each), leaf length u16, leaf
//! leaf       = descriptor | token
//! descriptor = 0x03, chain u32, contract (20; 0x77.. = any contract), selector (4),
//!              intent (text), argument count u8, types, field count u8, fields
//!            | 0x04, the same, then the contract's name (text, up to 32) and the function's signature
//!              (text, up to 64, e.g. `post(string)`), shown on the page
//! token      = 0x02, chain u32, address (20), decimals u8, symbol (text)
//! text       = length u8, printable ASCII
//! type       = tag u8 + params: 0 uint n | 1 int n (bytes) | 2 address | 3 bool | 4 bytesN n | 5 bytes |
//!              6 string | 7 array of type | 8 array of len u16, type | 9 tuple of count u8, types
//! field      = label (text), visible (rule u8: 0 always, 1 never, 2 hide when equal to one of, 3 show
//!              only when equal to one of; then count u8 and that many 32-byte words), kind u8:
//!              0 value: path, format | 1 group: path, field count u8, fields (relative paths)
//! path       = base u8 (0 the call's arguments, 1 the current group element, 2 @.value, 3 @.to,
//!              4 @.from, 5 a constant: type u8 (0 number, 2 address: then a 32-byte word; 6 text:
//!              then the text up to 200 characters)), step count u8, steps: 0 field k u8 | 1 every element | 2 element i i16 |
//!              3 slice from i16, to i16 (an empty end: 0x7fff)
//! format     = tag u8: 0 raw | 1 address | 2 amount | 3 token amount: token path, native count u8 +
//!              addresses, threshold flag u8 (+32 bytes + message text) | 4 date: encoding u8 |
//!              5 unit: decimals u8, base text, prefix u8 | 6 duration | 7 enum: count u8, then value
//!              (32-byte word) + label (text) | 8 nft name: collection path | 9 token ticker | 10 chain id |
//!              11 embedded call: callee path flag u8 (+ path)
//! leaf hash  = keccak256(0x00 | leaf); node = keccak256(0x01 | smaller | bigger); an odd one out goes up
//! release    = signature of message_of(keccak256("quazar/clear/v1" | root)) by the release key
//! ```
//!
//! The rendering keeps to what a 240x240 screen can say: every value is one line of text, the
//! called contract's address is always shown (a descriptor for "any contract" must not hide which
//! one is called), and an amount of a token that no signed entry names is shown in raw units with a
//! warning. A call that doesn't fit its descriptor in any way (short data, a bad offset, too many
//! lines) isn't read at all.

use crate::calls::{decimal, scaled};
use crate::frametx::Frame;
use crate::screen::Tone;
use quazar_c12::hash::keccak256;
use quazar_c12::SoftKeccak;

/// The contract address a descriptor for "any contract of this kind" is bound to.
pub const ANY: [u8; 20] = [0x77; 20];

const KIND_TOKEN: u8 = 2;
const KIND_DESC: u8 = 3;
/// A descriptor with the contract's name and the function's signature.
const KIND_DESC_NAMED: u8 = 4;

const MAX_FIELDS: usize = 40;
const MAX_TEXT: usize = 1024;
const MAX_TYPE_NODES: usize = 96;
const MAX_DEPTH: usize = 6;
const MAX_ELEMENTS: usize = 16;
const MAX_LINES: usize = 84;
const MAX_NESTED_CALLS: usize = 2;
const NONE_END: i16 = 0x7fff;

/// The message the release key signs for `root`.
pub fn release_message(root: &[u8; 32]) -> [u8; quazar_lean_sphincs::MSG_LEN] {
    let mut pre = b"quazar/clear/v1".to_vec();
    pre.extend_from_slice(root);
    quazar_lean_sphincs::message_of(&keccak256(&mut SoftKeccak, &pre))
}

/// Whether `sig` is the release key's signature of `root`.
pub fn verify_release(pk: &[u8], root: &[u8; 32], sig: &[u8]) -> bool {
    let Some(pk) = quazar_lean_sphincs::PublicKey::from_bytes(pk) else { return false };
    pk.root != [0; quazar_lean_sphincs::N]
        && quazar_lean_sphincs::verify(&mut quazar_lean_sphincs::Ctx::new(SoftKeccak), &pk, &release_message(root), sig)
}

fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut m = vec![0u8];
    m.extend_from_slice(leaf);
    keccak256(&mut SoftKeccak, &m)
}

fn node(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut m = vec![1u8];
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    m.extend_from_slice(lo);
    m.extend_from_slice(hi);
    keccak256(&mut SoftKeccak, &m)
}

/// Whether `proof` leads from `leaf` to `root`.
pub fn proves(leaf: &[u8], proof: &[[u8; 32]], root: &[u8; 32]) -> bool {
    proof.iter().fold(leaf_hash(leaf), |h, s| node(&h, s)) == *root
}

// ---------------------------------------------------------------------------------------- types

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ty {
    Uint(u8),
    Int(u8),
    Address,
    Bool,
    FixedBytes(u8),
    Bytes,
    Str,
    Array(Box<Ty>),
    FixedArray(usize, Box<Ty>),
    Tuple(Vec<Ty>),
}

static T_ADDRESS: Ty = Ty::Address;
static T_UINT: Ty = Ty::Uint(32);

impl Ty {
    fn is_dynamic(&self) -> bool {
        match self {
            Ty::Bytes | Ty::Str | Ty::Array(_) => true,
            Ty::FixedArray(_, t) => t.is_dynamic(),
            Ty::Tuple(ts) => ts.iter().any(Ty::is_dynamic),
            _ => false,
        }
    }
    /// Bytes this type takes in its parent's head.
    fn head_size(&self) -> usize {
        if self.is_dynamic() {
            return 32;
        }
        match self {
            Ty::FixedArray(n, t) => n * t.head_size(),
            Ty::Tuple(ts) => ts.iter().map(Ty::head_size).sum(),
            _ => 32,
        }
    }
}

// ---------------------------------------------------------------------------------- descriptor

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Field(u8),
    Each,
    Index(i16),
    Slice(i16, i16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Const {
    /// An address (type tag 2) or a number (0), as a word.
    Word(u8, [u8; 32]),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Path {
    base: u8,
    steps: Vec<Step>,
    /// With `B_CONST`: the constant.
    constant: Option<Const>,
}

const B_ARGS: u8 = 0;
const B_ELEMENT: u8 = 1;
const B_VALUE: u8 = 2;
const B_TO: u8 = 3;
const B_FROM: u8 = 4;
const B_CONST: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Format {
    Raw,
    Address,
    Amount,
    TokenAmount { token: Path, native: Vec<[u8; 20]>, threshold: Option<([u8; 32], String)> },
    Date { blocks: bool },
    Unit { decimals: u8, base: String, prefix: bool },
    Duration,
    Enum(Vec<([u8; 32], String)>),
    NftName(Path),
    TokenTicker,
    ChainId,
    Call(Option<Path>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Visible {
    Always,
    Never,
    HideIf(Vec<[u8; 32]>),
    ShowIf(Vec<[u8; 32]>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Body {
    Value(Path, Format),
    Group(Path, Vec<Field>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Field {
    label: String,
    visible: Visible,
    body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Descriptor {
    chain: u32,
    contract: [u8; 20],
    selector: [u8; 4],
    intent: String,
    args: Ty,
    fields: Vec<Field>,
    /// The contract's name and the function's signature (kind 4 leaves).
    names: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    chain: u32,
    address: [u8; 20],
    decimals: u8,
    symbol: String,
}

/// A cursor over a leaf's bytes.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn i16(&mut self) -> Option<i16> {
        Some(self.u16()? as i16)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn addr(&mut self) -> Option<[u8; 20]> {
        self.take(20)?.try_into().ok()
    }
    fn word(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    /// A length-prefixed string of printable ASCII, at most `max` bytes.
    fn text(&mut self, max: usize) -> Option<String> {
        let n = self.u8()? as usize;
        let s = self.take(n)?;
        (n <= max && s.iter().all(|c| (0x20..0x7f).contains(c))).then(|| String::from_utf8(s.to_vec()).ok())?
    }
}

fn parse_ty(c: &mut Cur, depth: usize, nodes: &mut usize) -> Option<Ty> {
    *nodes += 1;
    if depth > MAX_DEPTH || *nodes > MAX_TYPE_NODES {
        return None;
    }
    Some(match c.u8()? {
        0 => Ty::Uint(c.u8().filter(|n| (1..=32).contains(n))?),
        1 => Ty::Int(c.u8().filter(|n| (1..=32).contains(n))?),
        2 => Ty::Address,
        3 => Ty::Bool,
        4 => Ty::FixedBytes(c.u8().filter(|n| (1..=32).contains(n))?),
        5 => Ty::Bytes,
        6 => Ty::Str,
        7 => Ty::Array(Box::new(parse_ty(c, depth + 1, nodes)?)),
        8 => {
            let n = c.u16()? as usize;
            Ty::FixedArray(n, Box::new(parse_ty(c, depth + 1, nodes)?))
        }
        9 => {
            let n = c.u8()? as usize;
            Ty::Tuple((0..n).map(|_| parse_ty(c, depth + 1, nodes)).collect::<Option<_>>()?)
        }
        _ => return None,
    })
}

fn parse_path(c: &mut Cur) -> Option<Path> {
    let base = c.u8().filter(|b| *b <= B_CONST)?;
    if base == B_CONST {
        let constant = match c.u8()? {
            t @ (0 | 2) => Const::Word(t, c.word()?),
            6 => Const::Text(c.text(200)?),
            _ => return None,
        };
        return Some(Path { base, steps: Vec::new(), constant: Some(constant) });
    }
    let n = c.u8()? as usize;
    let mut steps = Vec::new();
    for _ in 0..n {
        steps.push(match c.u8()? {
            0 => Step::Field(c.u8()?),
            1 => Step::Each,
            2 => Step::Index(c.i16()?),
            3 => Step::Slice(c.i16()?, c.i16()?),
            _ => return None,
        });
    }
    Some(Path { base, steps, constant: None })
}

fn parse_format(c: &mut Cur) -> Option<Format> {
    Some(match c.u8()? {
        0 => Format::Raw,
        1 => Format::Address,
        2 => Format::Amount,
        3 => {
            let token = parse_path(c)?;
            let n = c.u8()? as usize;
            let native = (0..n).map(|_| c.addr()).collect::<Option<Vec<_>>>()?;
            let threshold = match c.u8()? {
                0 => None,
                _ => Some((c.word()?, c.text(24)?)),
            };
            Format::TokenAmount { token, native, threshold }
        }
        4 => Format::Date { blocks: c.u8()? == 1 },
        5 => Format::Unit { decimals: c.u8().filter(|d| *d <= 36)?, base: c.text(8)?, prefix: c.u8()? == 1 },
        6 => Format::Duration,
        7 => {
            let n = c.u8()? as usize;
            Format::Enum((0..n).map(|_| Some((c.word()?, c.text(24)?))).collect::<Option<_>>()?)
        }
        8 => Format::NftName(parse_path(c)?),
        9 => Format::TokenTicker,
        10 => Format::ChainId,
        11 => Format::Call(match c.u8()? {
            0 => None,
            _ => Some(parse_path(c)?),
        }),
        _ => return None,
    })
}

fn parse_fields(c: &mut Cur, depth: usize, budget: &mut usize) -> Option<Vec<Field>> {
    let n = c.u8()? as usize;
    if n > MAX_FIELDS || depth > 2 {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        *budget = budget.checked_sub(1)?;
        let label = c.text(32)?;
        let visible = {
            let rule = c.u8()?;
            let k = c.u8()? as usize;
            let words = (0..k).map(|_| c.word()).collect::<Option<Vec<_>>>()?;
            match rule {
                0 => Visible::Always,
                1 => Visible::Never,
                2 => Visible::HideIf(words),
                3 => Visible::ShowIf(words),
                _ => return None,
            }
        };
        let body = match c.u8()? {
            0 => Body::Value(parse_path(c)?, parse_format(c)?),
            1 => {
                let path = parse_path(c)?;
                Body::Group(path, parse_fields(c, depth + 1, budget)?)
            }
            _ => return None,
        };
        out.push(Field { label, visible, body });
    }
    Some(out)
}

fn parse_descriptor(c: &mut Cur, named: bool) -> Option<Descriptor> {
    let (chain, contract, selector) = (c.u32()?, c.addr()?, c.take(4)?.try_into().ok()?);
    let intent = c.text(40)?;
    let n = c.u8()? as usize;
    let mut nodes = 0;
    let args = Ty::Tuple((0..n).map(|_| parse_ty(c, 1, &mut nodes)).collect::<Option<_>>()?);
    let fields = parse_fields(c, 0, &mut 96)?;
    let names = if named { Some((c.text(32)?, c.text(64)?)) } else { None };
    c.0.is_empty().then_some(Descriptor { chain, contract, selector, intent, args, fields, names })
}

fn parse_token(c: &mut Cur) -> Option<Token> {
    let (chain, address, decimals) = (c.u32()?, c.addr()?, c.u8()?);
    let symbol = c.text(11)?;
    (decimals <= 36 && c.0.is_empty()).then_some(Token { chain, address, decimals, symbol })
}

/// The descriptors and tokens of one transaction, every one proven against the release root.
#[derive(Default, Debug)]
pub struct Bundle {
    descs: Vec<Descriptor>,
    tokens: Vec<Token>,
}

impl Bundle {
    /// Read `b`, checking every entry's proof against `root`. `None` if anything is malformed or
    /// doesn't prove: a bundle is taken whole or not at all.
    pub fn parse(b: &[u8], root: &[u8; 32]) -> Option<Bundle> {
        let (&n, mut rest) = b.split_first()?;
        let mut out = Bundle::default();
        for _ in 0..n {
            let plen = *rest.first()? as usize;
            let proof_bytes = rest.get(1..1 + plen * 32)?;
            let proof: Vec<[u8; 32]> = proof_bytes.chunks(32).map(|c| c.try_into().unwrap()).collect();
            let at = 1 + plen * 32;
            let llen = u16::from_be_bytes(rest.get(at..at + 2)?.try_into().ok()?) as usize;
            let leaf = rest.get(at + 2..at + 2 + llen)?;
            if !proves(leaf, &proof, root) {
                return None;
            }
            let mut c = Cur(leaf);
            match c.u8()? {
                KIND_DESC => out.descs.push(parse_descriptor(&mut c, false)?),
                KIND_DESC_NAMED => out.descs.push(parse_descriptor(&mut c, true)?),
                KIND_TOKEN => out.tokens.push(parse_token(&mut c)?),
                _ => return None,
            }
            rest = &rest[at + 2 + llen..];
        }
        rest.is_empty().then_some(out)
    }

    fn token(&self, chain: u32, a: &[u8; 20]) -> Option<&Token> {
        self.tokens.iter().find(|t| t.chain == chain && t.address == *a)
    }

    fn descriptor(&self, chain: u32, contract: Option<&[u8; 20]>, selector: [u8; 4]) -> Option<&Descriptor> {
        let find = |a: &[u8; 20]| self.descs.iter().find(|d| d.chain == chain && d.contract == *a && d.selector == selector);
        contract.and_then(find).or_else(|| find(&ANY))
    }
}

// ------------------------------------------------------------------------------ reading the ABI

/// A value in the call data: its type and where its encoding starts (for a dynamic type, the
/// length word or the start of the tuple; for a static one, the word or the inline start).
#[derive(Clone, Copy)]
struct Loc<'a> {
    ty: &'a Ty,
    at: usize,
}

/// What a path points at: a place in the call data, or one of the call's own words.
#[derive(Clone)]
enum Item<'a> {
    Data(Loc<'a>),
    Word([u8; 32], &'static Ty),
    /// Bytes cut out of a value by a slice (`data.[4:36]`).
    Blob(Vec<u8>),
    /// A constant text of the descriptor.
    Text(String),
}

fn word_at(data: &[u8], at: usize) -> Option<[u8; 32]> {
    data.get(at..at.checked_add(32)?)?.try_into().ok()
}

fn usize_at(data: &[u8], at: usize) -> Option<usize> {
    let w = word_at(data, at)?;
    w[..24].iter().all(|&b| b == 0).then(|| u64::from_be_bytes(w[24..].try_into().unwrap()) as usize).filter(|&n| n <= 1 << 24)
}

/// Element `k` of a tuple at `at`.
fn tuple_elem<'a>(data: &[u8], tys: &'a [Ty], at: usize, k: usize) -> Option<Loc<'a>> {
    let ty = tys.get(k)?;
    let head = at + tys[..k].iter().map(Ty::head_size).sum::<usize>();
    let at = if ty.is_dynamic() { at.checked_add(usize_at(data, head)?)? } else { head };
    Some(Loc { ty, at })
}

/// Element `i` of an array whose elements start at `base`.
fn array_elem<'a>(data: &[u8], elem: &'a Ty, base: usize, i: usize) -> Option<Loc<'a>> {
    let head = base.checked_add(i.checked_mul(elem.head_size())?)?;
    let at = if elem.is_dynamic() { base.checked_add(usize_at(data, head)?)? } else { head };
    Some(Loc { ty: elem, at })
}

/// The elements of an array as places (up to [`MAX_ELEMENTS`]; the count says how many there are).
fn elements<'a>(data: &[u8], l: Loc<'a>) -> Option<(Vec<Loc<'a>>, usize)> {
    let (elem, base, len) = match l.ty {
        Ty::Array(e) => (&**e, l.at + 32, usize_at(data, l.at)?),
        Ty::FixedArray(n, e) => (&**e, l.at, *n),
        _ => return None,
    };
    let out = (0..len.min(MAX_ELEMENTS)).map(|i| array_elem(data, elem, base, i)).collect::<Option<Vec<_>>>()?;
    Some((out, len))
}

/// The bytes a value holds, for slicing: a `bytes` value's content, or a word's.
fn blob_of(data: &[u8], it: &Item) -> Option<Vec<u8>> {
    match it {
        Item::Blob(b) => Some(b.clone()),
        Item::Text(_) => None,
        Item::Word(w, _) => Some(w.to_vec()),
        Item::Data(l) => match l.ty {
            Ty::Bytes => {
                let len = usize_at(data, l.at)?;
                (len <= MAX_TEXT).then(|| data.get(l.at + 32..l.at + 32 + len)).flatten().map(<[u8]>::to_vec)
            }
            Ty::FixedBytes(n) => Some(word_at(data, l.at)?[..*n as usize].to_vec()),
            Ty::Uint(n) | Ty::Int(n) => Some(word_at(data, l.at)?[32 - *n as usize..].to_vec()),
            Ty::Address => Some(word_at(data, l.at)?[12..].to_vec()),
            _ => None,
        },
    }
}

/// The items a path points at, starting from `root` (the call's arguments) or `element`.
fn walk<'a>(data: &[u8], path: &Path, root: Loc<'a>, element: Option<Loc<'a>>) -> Option<Vec<Item<'a>>> {
    let mut items = vec![Item::Data(match path.base {
        B_ARGS => root,
        B_ELEMENT => element?,
        _ => return None,
    })];
    for step in &path.steps {
        let mut next = Vec::new();
        for it in &items {
            // a slice of something that is not an array cuts bytes out of it
            if let (Step::Slice(a, b), true) = (step, !matches!(it, Item::Data(Loc { ty: Ty::Array(_) | Ty::FixedArray(..), .. }))) {
                let blob = blob_of(data, it)?;
                let len = blob.len();
                let norm = |v: i16| if v == NONE_END { len } else if v < 0 { len.saturating_sub(v.unsigned_abs() as usize) } else { (v as usize).min(len) };
                let (from, to) = (norm(*a), norm(*b));
                next.push(Item::Blob(blob.get(from..to.max(from))?.to_vec()));
                continue;
            }
            let Item::Data(l) = it else { return None };
            match step {
                Step::Field(k) => match l.ty {
                    Ty::Tuple(ts) => next.push(Item::Data(tuple_elem(data, ts, l.at, *k as usize)?)),
                    _ => return None,
                },
                Step::Each => next.extend(elements(data, *l)?.0.into_iter().map(Item::Data)),
                Step::Index(i) => {
                    let (_, len) = elements(data, *l)?;
                    let i = if *i < 0 { len.checked_sub(i.unsigned_abs() as usize)? } else { *i as usize };
                    let (elem, base) = match l.ty {
                        Ty::Array(e) => (&**e, l.at + 32),
                        Ty::FixedArray(_, e) => (&**e, l.at),
                        _ => return None,
                    };
                    if i >= len {
                        return None;
                    }
                    next.push(Item::Data(array_elem(data, elem, base, i)?));
                }
                Step::Slice(a, b) => {
                    let (_, len) = elements(data, *l)?;
                    let norm = |v: i16| if v == NONE_END { len } else if v < 0 { len.saturating_sub(v.unsigned_abs() as usize) } else { (v as usize).min(len) };
                    let (from, to) = (norm(*a), norm(*b));
                    let (elem, base) = match l.ty {
                        Ty::Array(e) => (&**e, l.at + 32),
                        Ty::FixedArray(_, e) => (&**e, l.at),
                        _ => return None,
                    };
                    for i in from..to.min(from + MAX_ELEMENTS) {
                        next.push(Item::Data(array_elem(data, elem, base, i)?));
                    }
                }
            }
        }
        items = next;
    }
    Some(items)
}

fn hex(a: &[u8]) -> String {
    a.iter().map(|x| format!("{x:02x}")).collect()
}

fn address_word(w: &[u8; 32]) -> Option<[u8; 20]> {
    w[..12].iter().all(|&b| b == 0).then(|| w[12..].try_into().unwrap())
}

fn u256(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_of_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn eth(v: u128) -> String {
    format!("{} ETH", scaled(&u256(v), 18))
}

/// `YYYY-MM-DD HH:MM UTC` of a unix time (the civil-from-days algorithm).
fn date(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

fn duration(mut s: u64) -> String {
    if s == 0 {
        return "0s".into();
    }
    let mut out = Vec::new();
    for (unit, n) in [("d", 86_400), ("h", 3600), ("m", 60), ("s", 1)] {
        if s >= n {
            out.push(format!("{}{unit}", s / n));
            s %= n;
        }
    }
    out.join(" ")
}

/// The text of a string argument, or its start in hex when it isn't plain printable text.
fn text_of(b: &[u8]) -> String {
    match core::str::from_utf8(b) {
        Ok(s) if !s.is_empty() && s.chars().all(|c| !c.is_control()) => s.to_string(),
        _ if b.is_empty() => "(empty)".into(),
        _ => format!("0x{}{}", hex(&b[..b.len().min(24)]), if b.len() > 24 { "..." } else { "" }),
    }
}

fn chain_name(id: u64) -> String {
    match id {
        1 => "Ethereum".into(),
        10 => "Optimism".into(),
        56 => "BNB Chain".into(),
        137 => "Polygon".into(),
        8453 => "Base".into(),
        42161 => "Arbitrum".into(),
        3_151_908 => "Hegota devnet".into(),
        n => format!("chain {n}"),
    }
}

/// A signed 256-bit number in decimal.
fn signed_decimal(w: &[u8; 32], bytes: u8) -> String {
    // sign-extend from `bytes` bytes, then show the magnitude
    let start = 32 - bytes as usize;
    if w[start] & 0x80 == 0 {
        return decimal(w);
    }
    let mut mag = [0u8; 32];
    let mut carry = 1u16;
    for i in (0..32).rev() {
        let b = if i < start { 0xff } else { w[i] };
        let v = (!b) as u16 + carry;
        mag[i] = v as u8;
        carry = v >> 8;
    }
    format!("-{}", decimal(&mag))
}

/// What one call renders to.
#[derive(Debug, PartialEq, Eq)]
pub struct Rendered {
    pub intent: String,
    pub lines: Vec<(Option<Tone>, String)>,
    /// The contract's name and the function's signature, when the descriptor carries them.
    pub names: Option<(String, String)>,
}

struct Ctx<'a> {
    bundle: &'a Bundle,
    chain: u32,
    sender: [u8; 20],
    to: Option<[u8; 20]>,
    value: u128,
    nested: usize,
}

type Lines = Vec<(Option<Tone>, String)>;

impl Ctx<'_> {
    fn item_word<'a>(&self, data: &[u8], it: &Item<'a>) -> Option<([u8; 32], &'a Ty)> {
        match it {
            Item::Word(w, t) => Some((*w, *t)),
            Item::Blob(b) if b.len() <= 32 => {
                let mut w = [0u8; 32];
                w[32 - b.len()..].copy_from_slice(b);
                Some((w, if b.len() == 20 { &T_ADDRESS } else { &T_UINT }))
            }
            Item::Blob(_) | Item::Text(_) => None,
            Item::Data(l) => match l.ty {
                Ty::Uint(_) | Ty::Int(_) | Ty::Address | Ty::Bool | Ty::FixedBytes(_) => Some((word_at(data, l.at)?, l.ty)),
                _ => None,
            },
        }
    }

    /// The items a path points at.
    fn eval<'a>(&self, data: &[u8], path: &Path, root: Loc<'a>, element: Option<Loc<'a>>) -> Option<Vec<Item<'a>>> {
        match path.base {
            B_VALUE => Some(vec![Item::Word(u256(self.value), &T_UINT)]),
            B_TO => Some(vec![Item::Word(word_of_addr(&self.to?), &T_ADDRESS)]),
            B_FROM => Some(vec![Item::Word(word_of_addr(&self.sender), &T_ADDRESS)]),
            B_CONST => path.constant.as_ref().map(|k| match k {
                Const::Word(t, w) => vec![Item::Word(*w, if *t == 2 { &T_ADDRESS } else { &T_UINT })],
                Const::Text(t) => vec![Item::Text(t.clone())],
            }),
            _ => walk(data, path, root, element),
        }
    }

    fn address_of(&self, data: &[u8], it: &Item) -> Option<[u8; 20]> {
        let (w, t) = self.item_word(data, it)?;
        matches!(t, Ty::Address | Ty::Uint(_) | Ty::FixedBytes(_)).then(|| address_word(&w)).flatten()
    }

    fn raw(&self, data: &[u8], it: &Item) -> Option<String> {
        if let Item::Text(t) = it {
            return Some(t.clone());
        }
        if let Item::Blob(b) = it {
            return Some(if b.len() > 32 { format!("0x{}... ({} bytes)", hex(&b[..32]), b.len()) } else { format!("0x{}", hex(b)) });
        }
        if let Item::Data(Loc { ty: Ty::Bytes | Ty::Str, at }) = it {
            let len = usize_at(data, *at)?;
            if len > MAX_TEXT {
                return None;
            }
            let b = data.get(at + 32..at + 32 + len)?;
            return Some(if matches!(it, Item::Data(Loc { ty: Ty::Str, .. })) {
                text_of(b)
            } else if b.len() > 32 {
                format!("0x{}... ({} bytes)", hex(&b[..32]), b.len())
            } else {
                format!("0x{}", hex(b))
            });
        }
        let (w, t) = self.item_word(data, it)?;
        Some(match t {
            Ty::Uint(_) => decimal(&w),
            Ty::Int(n) => signed_decimal(&w, *n),
            Ty::Address => format!("0x{}", hex(&address_word(&w)?)),
            Ty::Bool => (if w[31] == 1 && w[..31].iter().all(|&b| b == 0) { "yes" } else { "no" }).into(),
            Ty::FixedBytes(n) => format!("0x{}", hex(&w[..*n as usize])),
            _ => return None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn value_lines(&self, data: &[u8], label: &str, fmt: &Format, it: &Item, root: Loc, element: Option<Loc>, out: &mut Lines, indent: &str) -> Option<()> {
        let mut push = |tone: Option<Tone>, v: String| out.push((tone, format!("{indent}{label}: {v}")));
        match fmt {
            Format::Raw => push(None, self.raw(data, it)?),
            Format::Address => push(None, format!("0x{}", hex(&self.address_of(data, it)?))),
            Format::Amount => {
                let (w, _) = self.item_word(data, it)?;
                push(None, format!("{} ETH", scaled(&w, 18)));
            }
            Format::TokenAmount { token, native, threshold } => {
                let (w, _) = self.item_word(data, it)?;
                // a token the call doesn't name (an inner call's target the descriptor can't know) is unknown
                let token = self.eval(data, token, root, element).and_then(|t| self.address_of(data, t.first()?));
                let Some(token) = token else {
                    push(Some(Tone::Warn), format!("{} raw units of an unknown token", decimal(&w)));
                    return Some(());
                };
                if let Some((t, msg)) = threshold {
                    if w >= *t {
                        push(Some(Tone::Warn), msg.clone());
                        return Some(());
                    }
                }
                if native.contains(&token) {
                    push(None, format!("{} ETH", scaled(&w, 18)));
                } else {
                    match self.bundle.token(self.chain, &token) {
                        Some(t) => push(None, format!("{} {}", scaled(&w, t.decimals), t.symbol)),
                        None => push(Some(Tone::Warn), format!("{} raw units of unknown token 0x{}", decimal(&w), hex(&token))),
                    }
                }
            }
            Format::Date { blocks } => {
                let (w, _) = self.item_word(data, it)?;
                if w[..24].iter().any(|&b| b != 0) {
                    push(None, "no expiry".into());
                } else {
                    let n = u64::from_be_bytes(w[24..].try_into().unwrap());
                    push(None, if *blocks { format!("block {n}") } else if n >= 253_402_300_800 { "no expiry".into() } else { date(n) });
                }
            }
            Format::Unit { decimals, base, prefix } => {
                let (w, _) = self.item_word(data, it)?;
                let v = scaled(&w, *decimals);
                push(None, if *prefix { format!("{base}{v}") } else { format!("{v} {base}") });
            }
            Format::Duration => {
                let (w, _) = self.item_word(data, it)?;
                push(None, if w[..24].iter().any(|&b| b != 0) { "unlimited".into() } else { duration(u64::from_be_bytes(w[24..].try_into().unwrap())) });
            }
            Format::Enum(map) => {
                let (w, _) = self.item_word(data, it)?;
                match map.iter().find(|(v, _)| *v == w) {
                    Some((_, l)) => push(None, l.clone()),
                    None => push(Some(Tone::Warn), format!("unknown ({})", decimal(&w))),
                }
            }
            Format::NftName(collection) => {
                let (id, _) = self.item_word(data, it)?;
                let c = self.eval(data, collection, root, element)?;
                push(None, format!("NFT #{} of 0x{}", decimal(&id), hex(&self.address_of(data, c.first()?)?)));
            }
            Format::TokenTicker => {
                let a = self.address_of(data, it)?;
                push(None, self.bundle.token(self.chain, &a).map_or_else(|| format!("0x{}", hex(&a)), |t| t.symbol.clone()));
            }
            Format::ChainId => {
                let (w, _) = self.item_word(data, it)?;
                push(None, chain_name(u64::try_from(u128::from_be_bytes(w[16..].try_into().unwrap())).ok().filter(|_| w[..16].iter().all(|&b| b == 0))?));
            }
            Format::Call(callee) => {
                // the data of an inner call: read in its own descriptor's words, one level deeper
                let inner_owned;
                let inner: &[u8] = match it {
                    Item::Data(Loc { ty: Ty::Bytes, at }) => {
                        let len = usize_at(data, *at)?;
                        data.get(at + 32..at + 32 + len)?
                    }
                    Item::Blob(b) => {
                        inner_owned = b.clone();
                        &inner_owned
                    }
                    _ => return None,
                };
                let target = match callee {
                    Some(p) => Some(self.address_of(data, self.eval(data, p, root, element)?.first()?)?),
                    None => None,
                };
                let prefix = format!("{indent}  ");
                match self.inner_call(target, inner, &prefix) {
                    Some(r) => {
                        out.push((None, format!("{indent}{label}: {}", r.intent)));
                        out.extend(r.lines);
                    }
                    None => {
                        let sel = inner.get(..4).map_or("none".into(), hex);
                        out.push((Some(Tone::Warn), format!("{indent}{label}: call not read (selector {sel}{})", target.map_or(String::new(), |t| format!(", to 0x{}", hex(&t))))));
                    }
                }
            }
        }
        Some(())
    }

    fn inner_call(&self, target: Option<[u8; 20]>, data: &[u8], indent: &str) -> Option<Rendered> {
        if self.nested >= MAX_NESTED_CALLS || data.len() < 4 {
            return None;
        }
        let ctx = Ctx { bundle: self.bundle, chain: self.chain, sender: self.sender, to: target, value: 0, nested: self.nested + 1 };
        ctx.call(target, data, indent)
    }

    fn visible(&self, rule: &Visible, data: &[u8], items: &[Item]) -> bool {
        match rule {
            Visible::Always => true,
            Visible::Never => false,
            Visible::HideIf(ws) | Visible::ShowIf(ws) => {
                let hit = items.first().and_then(|i| self.item_word(data, i)).is_some_and(|(w, _)| ws.contains(&w));
                matches!(rule, Visible::ShowIf(_)) == hit
            }
        }
    }

    fn fields(&self, data: &[u8], fields: &[Field], root: Loc, element: Option<Loc>, out: &mut Lines, indent: &str) -> Option<()> {
        for f in fields {
            match &f.body {
                Body::Value(path, fmt) => {
                    let items = self.eval(data, path, root, element)?;
                    if !self.visible(&f.visible, data, &items) {
                        continue;
                    }
                    for it in &items {
                        self.value_lines(data, &f.label, fmt, it, root, element, out, indent)?;
                    }
                }
                Body::Group(path, inner) => {
                    let els: Vec<Loc> = walk(data, path, root, element)?.into_iter().map(|i| if let Item::Data(l) = i { Some(l) } else { None }).collect::<Option<_>>()?;
                    if !self.visible(&f.visible, data, &[]) {
                        continue;
                    }
                    let (list, total) = match els.as_slice() {
                        [l] if matches!(l.ty, Ty::Array(_) | Ty::FixedArray(..)) => elements(data, *l)?,
                        other => (other.to_vec(), other.len()),
                    };
                    for (i, e) in list.iter().enumerate() {
                        out.push((None, format!("{indent}{} {}/{total}", f.label, i + 1)));
                        self.fields(data, inner, root, Some(*e), out, &format!("{indent}  "))?;
                    }
                    if total > list.len() {
                        out.push((Some(Tone::Warn), format!("{indent}{}: {} more not shown", f.label, total - list.len())));
                    }
                }
            }
            if out.len() > MAX_LINES {
                return None;
            }
        }
        Some(())
    }

    fn call(&self, target: Option<[u8; 20]>, data: &[u8], indent: &str) -> Option<Rendered> {
        let selector: [u8; 4] = data.get(..4)?.try_into().ok()?;
        let d = self.bundle.descriptor(self.chain, target.as_ref(), selector)?;
        let Ty::Tuple(args) = &d.args else { return None };
        // the arguments' head must at least fit
        if data.len() < 4 + args.iter().map(Ty::head_size).sum::<usize>() {
            return None;
        }
        let root = Loc { ty: &d.args, at: 4 };
        let mut lines = Vec::new();
        self.fields(data, &d.fields, root, None, &mut lines, indent)?;
        Some(Rendered { intent: d.intent.clone(), lines, names: d.names.clone() })
    }
}

/// `f` in the words of its signed descriptor, if the bundle has one and the call's data fits it.
/// `sender` is the transaction's sender (`@.from`).
pub fn render(bundle: &Bundle, chain: u64, sender: [u8; 20], f: &Frame) -> Option<Rendered> {
    let target = f.target?;
    if f.data.len() < f.data_len {
        return None; // more data than the device kept: not read
    }
    let ctx = Ctx { bundle, chain: u32::try_from(chain).ok()?, sender, to: Some(target), value: f.value, nested: 0 };
    let r = ctx.call(Some(target), &f.data, "")?;
    let mut lines: Lines = vec![(Some(Tone::Good), "Words from a signed descriptor".into())];
    match &r.names {
        Some((contract, function)) => {
            lines.push((None, format!("Contract: {contract}")));
            lines.push((None, format!("0x{}", hex(&target))));
            lines.push((None, format!("Function: {function}")));
        }
        None => lines.push((None, format!("Contract 0x{}", hex(&target)))),
    }
    lines.extend(r.lines);
    Some(Rendered { intent: r.intent, lines, names: r.names })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod registry;
