//! Key rotation and sponsorship approvals.
//!
//! leanSPHINCS keys are stateless (2^30 signatures each), so a key never wears out; the
//! account contract can still switch to another key with `rotateKey(pkSeed, pkRoot)` (called
//! by the account itself, signed by its current key), e.g. to retire a key. The device signs
//! a rotation only if the new key is this account's *next* generation on this device, so a
//! compromised host can't move the account onto someone else's key.

use crate::frametx::{Frame, FrameTx};

/// `rotateKey(bytes32,bytes32)`
pub const ROTATE_KEY: [u8; 4] = [0xb0, 0x8a, 0x90, 0x66];

/// `recordSponsor(bytes32)`: a sponsor's approval, recorded on the sponsored tx's sender
/// account (the validation prefix may only read the sender's storage). Only signed through
/// SIGN_SPONSOR, which shows what it pays for.
pub const RECORD_SPONSOR: [u8; 4] = [0x37, 0xf5, 0x13, 0xd7];

/// The sig hash a sponsor-approval tx approves: its only call is `recordSponsor(h)` on the
/// account `sender` (whose tx is being sponsored), carrying no value.
pub fn approval_target(calls: &[&Frame], sender: [u8; 20]) -> Option<[u8; 32]> {
    let [f] = calls else { return None };
    if f.target != Some(sender) || f.selector != Some(RECORD_SPONSOR) || f.data_len != 36 || f.value != 0 {
        return None;
    }
    Some(f.head[4..36].try_into().unwrap())
}

/// Does any call change the account's key? Only the exact single-call form checked by
/// `rotation_target` may be signed; anything else (a batch, extra call data) is refused.
pub fn rotates_key(calls: &[&Frame]) -> bool {
    calls.iter().any(|f| f.selector == Some(ROTATE_KEY))
}

/// Does any call approve a sponsorship (to be refused outside SIGN_SPONSOR)?
pub fn approves_sponsorship(calls: &[&Frame]) -> bool {
    calls.iter().any(|f| f.selector == Some(RECORD_SPONSOR))
}

/// The new key of a `rotateKey` call on the sender itself (the tx's only call), if it is one.
pub fn rotation_target(tx: &FrameTx, calls: &[&Frame]) -> Option<([u8; 32], [u8; 32])> {
    let [f] = calls else { return None };
    if f.target != Some(tx.sender) || f.selector != Some(ROTATE_KEY) || f.data_len != 68 || f.value != 0 {
        return None;
    }
    Some((f.head[4..36].try_into().unwrap(), f.head[36..68].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(target: [u8; 20], data: Vec<u8>, value: u128) -> Frame {
        Frame {
            mode: 2,
            flags: 0,
            target: Some(target),
            value,
            data_len: data.len(),
            selector: (data.len() >= 4).then(|| data[..4].try_into().unwrap()),
            head: data[..data.len().min(crate::frametx::HEAD_LEN)].to_vec(),
            data: data.clone(),
        }
    }

    fn tx(sender: [u8; 20]) -> FrameTx {
        FrameTx { chain_id: 1, nonce_seq: 0, sender, frames: vec![], signatures: vec![], max_fee: 0 }
    }

    #[test]
    fn rotation_detected_only_on_self() {
        let me = [7u8; 20];
        let mut data = ROTATE_KEY.to_vec();
        data.extend([1u8; 32]);
        data.extend([2u8; 32]);
        let f = frame(me, data.clone(), 0);
        assert_eq!(rotation_target(&tx(me), &[&f]), Some(([1; 32], [2; 32])));
        let other = frame([9; 20], data.clone(), 0);
        assert_eq!(rotation_target(&tx(me), &[&other]), None, "rotateKey on another contract");
        let paid = frame(me, data, 1);
        assert_eq!(rotation_target(&tx(me), &[&paid]), None, "carries value");
    }

    #[test]
    fn sponsorship_approval_only_on_the_sponsored_sender() {
        let sender = [7u8; 20];
        let mut data = RECORD_SPONSOR.to_vec();
        data.extend([5u8; 32]);
        let f = frame(sender, data.clone(), 0);
        assert_eq!(approval_target(&[&f], sender), Some([5; 32]));
        assert!(approves_sponsorship(&[&f]));
        let other = frame([9; 20], data.clone(), 0);
        assert_eq!(approval_target(&[&other], sender), None, "recorded on another account");
        assert!(approves_sponsorship(&[&other]), "still refused through plain SIGN_TX");
        assert_eq!(approval_target(&[&frame(sender, data, 1)], sender), None, "carries value");
    }

    #[test]
    fn non_canonical_rotation_is_flagged() {
        let me = [7u8; 20];
        let mut data = ROTATE_KEY.to_vec();
        data.extend([1u8; 32]);
        data.extend([2u8; 32]);
        data.push(0); // one extra byte: not the checked form
        let f = frame(me, data, 0);
        assert_eq!(rotation_target(&tx(me), &[&f]), None);
        assert!(rotates_key(&[&f]), "so sign_tx refuses it instead of showing a generic call");
    }
}
