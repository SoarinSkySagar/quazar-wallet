//! Key rotation and the end-of-budget reserve.
//!
//! Each key (account, generation) signs at most 8,192 times. The account contract can switch
//! to another key with `rotateKey(pkSeed, pkRoot)`, called by the account itself, signed by
//! its current key. Two rules make that safe:
//!
//! * **Rotation target check.** The device signs a rotation only if the new key is this
//!   account's *next* generation on this device, so a compromised host can't move the account
//!   onto someone else's key.
//! * **Reserve.** The last [`RESERVE`] signatures of a key are kept for switching to the next
//!   key (or, on the account's last key, for moving plain ETH out). A key that used all 8,192
//!   can't sign the rotation, so without the reserve its funds could be stuck for good.

use crate::frametx::{Frame, FrameTx};

/// Signatures kept at the end of every key's budget for rotation / moving funds.
pub const RESERVE: u32 = 16;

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

/// May a transaction be signed with `remaining` signatures left on key `generation` (of
/// `generations`)? `rotation_ok`: it's a checked rotation to this account's next key.
pub fn reserve_allows(remaining: u32, generation: u32, generations: u32, rotation_ok: bool, calls: &[&Frame]) -> bool {
    if remaining > RESERVE || rotation_ok {
        return true;
    }
    // last key: only plain ETH transfers (moving the funds to another account)
    generation + 1 >= generations && !calls.is_empty() && calls.iter().all(|f| f.data_len == 0)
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

    #[test]
    fn reserve_rules() {
        let transfer = frame([9; 20], vec![], 5);
        let call = frame([9; 20], vec![0xa9, 0x05, 0x9c, 0xbb], 0);
        assert!(reserve_allows(RESERVE + 1, 0, 4, false, &[&call]), "outside the reserve anything goes");
        assert!(!reserve_allows(RESERVE, 0, 4, false, &[&transfer]), "in the reserve: rotate first");
        assert!(reserve_allows(RESERVE, 0, 4, true, &[&call]), "a checked rotation is allowed");
        assert!(reserve_allows(3, 3, 4, false, &[&transfer]), "last key: moving ETH out is allowed");
        assert!(!reserve_allows(3, 3, 4, false, &[&call]), "last key: no contract calls");
    }
}
