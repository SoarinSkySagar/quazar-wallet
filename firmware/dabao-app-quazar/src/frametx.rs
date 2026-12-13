//! On-device decoding of EIP-8141 frame transactions (as spoken by ethrex bogota-devnet-2):
//!
//! ```text
//! 0x06 || rlp([chain_id, nonce_keys, nonce_seq, sender, frames, signatures,
//!              [max_fee, max_priority_fee_per_gas], blob_versioned_hashes])
//! frame     = [mode, flags, target|empty, [execution_gas, state_gas], value, data]
//! signature = [scheme, signer|empty, msg, signature]
//! ```
//!
//! The host sends the **sig-hash preimage**: the encoding with every empty-msg signature
//! replaced by its byte length. The device hashes exactly these bytes (so it computes the
//! sig hash itself) and decodes them to show what is being signed.

#![allow(dead_code)] // full field set kept for later screens (flags, modes)

pub const MODE_DEFAULT: u8 = 0;
pub const MODE_VERIFY: u8 = 1;
pub const MODE_SENDER: u8 = 2;

#[derive(Debug, Clone)]
pub struct Frame {
    pub mode: u8,
    pub flags: u8,
    pub target: Option<[u8; 20]>,
    pub value: u128,
    pub data_len: usize,
    pub selector: Option<[u8; 4]>,
    /// The first bytes of the call data (up to 164: a selector and five words), enough to show
    /// the calls the device decodes (`calls.rs`) and to check a `rotateKey(bytes32,bytes32)`.
    pub head: Vec<u8>,
    /// The call data up to [`DATA_KEEP`] bytes (the whole data of any call a descriptor reads: clear.rs).
    pub data: Vec<u8>,
}

/// How much of a call's data `Frame::head` keeps.
pub const HEAD_LEN: usize = 4 + 32 * 5;
/// How much of a call's data `Frame::data` keeps.
pub const DATA_KEEP: usize = 2048;

#[derive(Debug, Clone)]
pub struct FrameTx {
    pub chain_id: u64,
    pub nonce_seq: u64,
    pub sender: [u8; 20],
    pub frames: Vec<Frame>,
    /// (scheme, elided signature length) of each empty-msg signature entry
    pub signatures: Vec<(u8, u64)>,
    pub max_fee: u128,
}

#[derive(Debug)]
pub enum DecodeError {
    NotFrameTx,
    Rlp(&'static str),
}

// ---------------------------------------------------------------- minimal RLP

#[derive(Clone, Copy)]
enum Item<'a> {
    Bytes(&'a [u8]),
    List(&'a [u8]),
}

/// Decode one item at the start of `b`; returns (item, rest).
fn item(b: &[u8]) -> Result<(Item<'_>, &[u8]), DecodeError> {
    let e = |m| DecodeError::Rlp(m);
    let p = *b.first().ok_or(e("empty"))?;
    let take = |start: usize, len: usize| -> Result<(&[u8], &[u8]), DecodeError> {
        let end = start.checked_add(len).ok_or(e("overflow"))?;
        if end > b.len() {
            return Err(e("truncated"));
        }
        Ok((&b[start..end], &b[end..]))
    };
    let long_len = |n: usize| -> Result<usize, DecodeError> {
        if n == 0 || n > 4 || 1 + n > b.len() {
            return Err(e("bad length"));
        }
        Ok(b[1..1 + n].iter().fold(0usize, |a, &x| (a << 8) | x as usize))
    };
    Ok(match p {
        0x00..=0x7f => (Item::Bytes(&b[..1]), &b[1..]),
        0x80..=0xb7 => {
            let (v, r) = take(1, (p - 0x80) as usize)?;
            (Item::Bytes(v), r)
        }
        0xb8..=0xbf => {
            let n = (p - 0xb7) as usize;
            let (v, r) = take(1 + n, long_len(n)?)?;
            (Item::Bytes(v), r)
        }
        0xc0..=0xf7 => {
            let (v, r) = take(1, (p - 0xc0) as usize)?;
            (Item::List(v), r)
        }
        0xf8..=0xff => {
            let n = (p - 0xf7) as usize;
            let (v, r) = take(1 + n, long_len(n)?)?;
            (Item::List(v), r)
        }
    })
}

fn list(i: Item<'_>) -> Result<Vec<Item<'_>>, DecodeError> {
    let Item::List(mut b) = i else { return Err(DecodeError::Rlp("expected list")) };
    let mut out = Vec::new();
    while !b.is_empty() {
        let (it, rest) = item(b)?;
        out.push(it);
        b = rest;
    }
    Ok(out)
}

fn bytes(i: Item<'_>) -> Result<&[u8], DecodeError> {
    match i {
        Item::Bytes(b) => Ok(b),
        _ => Err(DecodeError::Rlp("expected bytes")),
    }
}

fn uint(i: Item<'_>) -> Result<u128, DecodeError> {
    let b = bytes(i)?;
    if b.len() > 16 {
        return Err(DecodeError::Rlp("integer too large"));
    }
    Ok(b.iter().fold(0u128, |a, &x| (a << 8) | x as u128))
}

fn addr(i: Item<'_>) -> Result<Option<[u8; 20]>, DecodeError> {
    let b = bytes(i)?;
    match b.len() {
        0 => Ok(None),
        20 => Ok(Some(b.try_into().unwrap())),
        _ => Err(DecodeError::Rlp("bad address")),
    }
}

/// Decode the sig-hash preimage (`0x06 || rlp(...)` with elided signatures).
pub fn decode(enc: &[u8]) -> Result<FrameTx, DecodeError> {
    let (&ty, body) = enc.split_first().ok_or(DecodeError::NotFrameTx)?;
    if ty != 0x06 {
        return Err(DecodeError::NotFrameTx);
    }
    let (top, rest) = item(body)?;
    if !rest.is_empty() {
        return Err(DecodeError::Rlp("trailing bytes"));
    }
    let f = list(top)?;
    if f.len() != 8 {
        return Err(DecodeError::Rlp("expected 8 fields"));
    }
    let mut frames = Vec::new();
    for fr in list(f[4])? {
        let x = list(fr)?;
        if x.len() != 6 {
            return Err(DecodeError::Rlp("frame: expected 6 fields"));
        }
        let data = bytes(x[5])?;
        frames.push(Frame {
            mode: uint(x[0])? as u8,
            flags: uint(x[1])? as u8,
            target: addr(x[2])?,
            value: uint(x[4])?,
            data_len: data.len(),
            selector: (data.len() >= 4).then(|| data[..4].try_into().unwrap()),
            head: data[..data.len().min(HEAD_LEN)].to_vec(),
            data: data[..data.len().min(DATA_KEEP)].to_vec(),
        });
    }
    let mut signatures = Vec::new();
    for s in list(f[5])? {
        let x = list(s)?;
        if x.len() != 4 {
            return Err(DecodeError::Rlp("signature: expected 4 fields"));
        }
        if !bytes(x[2])?.is_empty() {
            return Err(DecodeError::Rlp("explicit-msg signatures are not supported"));
        }
        signatures.push((uint(x[0])? as u8, uint(x[3])? as u64));
    }
    let fees = list(f[6])?;
    Ok(FrameTx {
        chain_id: uint(f[0])? as u64,
        nonce_seq: uint(f[2])? as u64,
        sender: addr(f[3])?.ok_or(DecodeError::Rlp("missing sender"))?,
        frames,
        signatures,
        max_fee: fees.first().map(|&i| uint(i)).transpose()?.unwrap_or(0),
    })
}

/// "0.0100" style ETH amount (4 decimals, rounded down).
pub fn eth(wei: u128) -> String {
    let whole = wei / 1_000_000_000_000_000_000;
    let frac = (wei % 1_000_000_000_000_000_000) / 100_000_000_000_000;
    format!("{whole}.{frac:04}")
}

/// The account paying for a sponsored transaction: the target of a payment-only VERIFY frame
/// (EIP-8141 `[only_verify (flags 2), pay (flags 1)]` prefix), if there is one.
pub fn sponsor_of(tx: &FrameTx) -> Option<[u8; 20]> {
    tx.frames.iter().find(|f| f.mode == MODE_VERIFY && f.flags & 3 == 1).and_then(|f| f.target)
}

/// "0x1234..abcd"
pub fn short_addr(a: &[u8; 20]) -> String {
    let h: String = a.iter().map(|x| format!("{x:02x}")).collect();
    format!("0x{}..{}", &h[..6], &h[36..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_long_and_short() {
        // ["cat", "dog"]
        let enc = [0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g'];
        let (i, rest) = item(&enc).unwrap();
        assert!(rest.is_empty());
        let l = list(i).unwrap();
        assert_eq!(bytes(l[1]).unwrap(), b"dog");
        assert!(item(&[0xb8]).is_err());
        assert!(item(&[0x83, 1]).is_err());
    }

    #[test]
    fn eth_formatting() {
        assert_eq!(eth(10_000_000_000_000_000), "0.0100");
        assert_eq!(eth(1_500_000_000_000_000_000), "1.5000");
    }
}
