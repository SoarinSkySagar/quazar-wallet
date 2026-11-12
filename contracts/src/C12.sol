// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title C12 signature verification (SPHINCS- C12, plain SPHINCS+ over keccak256/16 B)
/// @notice n=16 h=20 d=5 h'=4 a=7 k=20 w=8 l=45, 6,512-byte signatures. Matches the
///         `quazar-c12` Rust signer (crates/c12) byte for byte.
/// @dev    16-byte values live in the high half of a 32-byte word (low half zero), both in
///         keys (`pkSeed`, `pkRoot`) and as hash inputs. Every tweakable hash is
///         keccak256(seed32 | adrs32 | payload) truncated to its first 16 bytes.
///
///         ADRS word: layer<<224 | tree<<160 | type<<128 | kp<<96 | ci<<64 | cp<<32 | ha
///           type 0 WOTS_HASH  kp=leaf ci=chain cp=step
///           type 1 WOTS_PK    kp=leaf
///           type 2 XMSS_TREE  cp=height ha=index
///           type 3 FORS_TREE  kp=ht leaf cp=height ha=(t << (7 - height)) | index
///           type 4 FORS_ROOTS kp=ht leaf
///
///         Signature: R word (32) | 20 x FORS (sk 16 + 7 x 16 auth) | 5 x (45 x 16 WOTS + 4 x 16 auth)
library C12 {
    uint256 internal constant SIG_LEN = 6512;

    /// @notice Verify `sig` (in memory at `sig`, without length prefix) for `message`.
    /// @param pkSeed public seed, value in the high 16 bytes
    /// @param pkRoot public root, value in the high 16 bytes
    /// @param message 32-byte message (the EIP-8141 sig hash for transactions)
    /// @param sig memory pointer to the first signature byte (exactly SIG_LEN bytes readable)
    function verifyMem(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, uint256 sig)
        internal
        pure
        returns (bool ok)
    {
        // Not "memory-safe": the hot loops hash from fixed scratch at 0x00..0x7f
        // (seed | adrs | left | right), which overwrites the free-memory pointer and the
        // zero slot; both are restored before returning. The T_k / T_l buffer goes at the
        // free-memory pointer (callers must have bumped it past the signature).
        assembly {
            let MASK := not(0xffffffffffffffffffffffffffffffff)
            let fmp := mload(0x40)
            let tb := fmp

            // H_msg = keccak(seed | root | R | msg | 0xff..fc), built in tb
            mstore(tb, pkSeed)
            mstore(add(tb, 0x20), pkRoot)
            mstore(add(tb, 0x40), mload(sig))
            mstore(add(tb, 0x60), message)
            mstore(add(tb, 0x80), not(3))
            let digest := keccak256(tb, 0xa0)
            let tree := and(shr(140, digest), 0xffff)
            let leaf := and(shr(156, digest), 0xf)

            mstore(0x00, pkSeed)

            // ---------------- FORS: 20 trees of height 7 ----------------
            let forsBase := or(or(shl(160, tree), shl(128, 3)), shl(96, leaf))
            let p := add(sig, 32)
            let rootPtr := add(tb, 0x40)
            for { let t := 0 } lt(t, 20) { t := add(t, 1) } {
                let idx := and(shr(mul(7, t), digest), 0x7f)
                mstore(0x20, or(forsBase, or(shl(7, t), idx)))
                mstore(0x40, and(mload(p), MASK))
                let node := and(keccak256(0x00, 0x60), MASK)
                // height h+1 address: cp = h+1, ha = (t << (6-h)) | parent
                let a := or(forsBase, shl(32, 1))
                for { let sh := 6 } 1 { sh := sub(sh, 1) } {
                    p := add(p, 16)
                    let parent := shr(1, idx)
                    mstore(0x20, or(a, or(shl(sh, t), parent)))
                    let s := shl(5, and(idx, 1))
                    mstore(add(0x40, s), node)
                    mstore(sub(0x60, s), and(mload(p), MASK))
                    node := and(keccak256(0x00, 0x80), MASK)
                    idx := parent
                    if iszero(sh) { break }
                    a := add(a, 0x100000000)
                }
                p := add(p, 16)
                mstore(rootPtr, node)
                rootPtr := add(rootPtr, 0x20)
            }
            mstore(add(tb, 0x20), or(or(shl(160, tree), shl(128, 4)), shl(96, leaf)))
            let cur := and(keccak256(tb, 0x2c0), MASK) // 64 + 20*32

            // ---------------- Hypertree: 5 layers ----------------
            for { let layer := 0 } lt(layer, 5) { layer := add(layer, 1) } {
                let lt_ := or(shl(224, layer), shl(160, tree))
                let wotsBase := or(lt_, shl(96, leaf))
                let v := shr(128, cur)
                let csum := 0
                let out := add(tb, 0x40)
                let a := wotsBase // ci = i at bits 64.., cp = d at bits 32..
                for { let i := 0 } lt(i, 42) { i := add(i, 1) } {
                    let d := and(v, 7)
                    v := shr(3, v)
                    csum := add(csum, sub(7, d))
                    let val := and(mload(p), MASK)
                    for { let c := or(a, shl(32, d)) } lt(d, 7) { d := add(d, 1) } {
                        mstore(0x20, c)
                        mstore(0x40, val)
                        val := and(keccak256(0x00, 0x60), MASK)
                        c := add(c, 0x100000000)
                    }
                    mstore(out, val)
                    out := add(out, 0x20)
                    p := add(p, 16)
                    a := add(a, 0x10000000000000000)
                }
                csum := shl(7, csum)
                for { let j := 13 } 1 { j := sub(j, 3) } {
                    let d := and(shr(j, csum), 7)
                    let val := and(mload(p), MASK)
                    for { let c := or(a, shl(32, d)) } lt(d, 7) { d := add(d, 1) } {
                        mstore(0x20, c)
                        mstore(0x40, val)
                        val := and(keccak256(0x00, 0x60), MASK)
                        c := add(c, 0x100000000)
                    }
                    mstore(out, val)
                    out := add(out, 0x20)
                    p := add(p, 16)
                    a := add(a, 0x10000000000000000)
                    if eq(j, 7) { break }
                }
                mstore(add(tb, 0x20), or(wotsBase, shl(128, 1)))
                let node := and(keccak256(tb, 0x5e0), MASK) // 64 + 45*32

                let x := or(or(lt_, shl(128, 2)), shl(32, 1))
                let idx := leaf
                for { let h := 0 } lt(h, 4) { h := add(h, 1) } {
                    let parent := shr(1, idx)
                    mstore(0x20, or(x, parent))
                    let s := shl(5, and(idx, 1))
                    mstore(add(0x40, s), node)
                    mstore(sub(0x60, s), and(mload(p), MASK))
                    node := and(keccak256(0x00, 0x80), MASK)
                    idx := parent
                    p := add(p, 16)
                    x := add(x, 0x100000000)
                }
                cur := node
                leaf := and(tree, 0xf)
                tree := shr(4, tree)
            }
            ok := eq(cur, pkRoot)
            mstore(0x40, fmp)
            mstore(0x60, 0)
        }
    }

    /// @notice Calldata convenience wrapper (copies the signature to memory).
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        internal
        pure
        returns (bool ok)
    {
        if (sig.length != SIG_LEN) return false;
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            calldatacopy(ptr, sig.offset, SIG_LEN)
            mstore(0x40, add(ptr, SIG_LEN))
        }
        ok = verifyMem(pkSeed, pkRoot, message, ptr);
        assembly ("memory-safe") {
            mstore(0x40, ptr)
        }
    }
}

/// @notice Stateless shared C12 verifier: `verify(pkSeed, pkRoot, message, sig) -> bool`.
contract C12Verifier {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        return C12.verify(pkSeed, pkRoot, message, sig);
    }
}
