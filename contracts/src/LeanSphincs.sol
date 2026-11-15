// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title leanSPHINCS signature verification
/// @notice SLH-DSA on keccak256 truncated to 16 bytes, WOTS+C (64 chains of 4, digit sum 128),
///         FORS 24 x height 10, hypertree layers of heights 8 / 8 / 10 (2^30 signatures per
///         key). 7,740-byte signatures, a constant 515 keccak256 calls. Follows the EthLib
///         specification (ethereum/EthLib, EthLib/Cryptography/Sphincs, commit b35d9e0) and
///         matches the `quazar-lean-sphincs` Rust crate, which passes its test vectors.
/// @dev    Keys are passed as two words with the 16-byte value in the high half (low half
///         zero): `pkSeed`, `pkRoot`. Hash inputs are packed: every tweakable hash is
///         keccak256(PK.seed 16 | ADRS 32 | payload)[0..16].
///
///         ADRS word: layer<<224 | tree<<128 | type<<96 | keyPair<<64 | word2<<32 | word3
///           0 WOTS_HASH  kp=leaf w2=chain w3=position left
///           1 WOTS_PK    kp=leaf
///           2 TREE       w2=height w3=index
///           3 FORS_TREE  kp=bottom leaf w2=height w3=(tree << (10 - height)) + index
///           4 FORS_ROOTS kp=bottom leaf
///           7 WOTS_ENC   kp=leaf
///
///         Signature: R 16 | 24 x (secret 16 | path 10 x 16)
///                    | bottom, middle: counter 4 | 64 x 16 | 8 x 16 | top: counter 4 | 64 x 16 | 10 x 16
library LeanSphincs {
    uint256 internal constant SIG_LEN = 7740;

    /// @notice Verify `sig` (in memory at `sig`, without length prefix) for `message`.
    /// @param pkSeed PK.seed in the high 16 bytes
    /// @param pkRoot PK.root in the high 16 bytes
    /// @param message 32-byte message (the EIP-8141 sig hash for transactions)
    /// @param sig memory pointer to the first signature byte (SIG_LEN bytes readable)
    function verifyMem(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, uint256 sig)
        internal
        pure
        returns (bool ok)
    {
        // Not "memory-safe": single-block hashes are built in scratch 0x00..0x4f
        // (seed 0x00 | adrs 0x10 | payload 0x30..), over the free-memory pointer, which is
        // restored before returning. Longer inputs (H_msg, T_k, T_v) go at the free-memory
        // pointer (callers must have bumped it past the signature).
        assembly {
            let LOW := 0xffffffffffffffffffffffffffffffff
            let fmp := mload(0x40)
            let L := fmp
            ok := iszero(or(and(pkSeed, LOW), and(pkRoot, LOW)))

            // ---------------- H_msg: R | seed | root | msg | BE32(i), i = 0, 1 ----------------
            mstore(L, mload(sig))
            mstore(add(L, 0x10), pkSeed)
            mstore(add(L, 0x20), pkRoot)
            mstore(add(L, 0x30), message)
            mstore(add(L, 0x50), 0)
            let d0 := keccak256(L, 0x54)
            mstore(add(L, 0x50), shl(224, 1))
            let d1 := keccak256(L, 0x54)
            let tree := and(or(shl(8, and(d0, 0xffff)), shr(248, d1)), 0x3ffff)
            let idx := or(shl(8, tree), and(shr(240, d1), 0xff))

            mstore(0x00, pkSeed)

            // ---------------- FORS: 24 trees of height 10 ----------------
            let forsBase := or(or(shl(128, tree), shl(96, 3)), shl(64, and(idx, 0xff)))
            let p := add(sig, 16)
            let rootPtr := add(L, 0x30)
            for { let k := 0 } lt(k, 24) { k := add(k, 1) } {
                let j := and(shr(sub(246, mul(10, k)), d0), 0x3ff)
                mstore(0x10, or(forsBase, or(shl(10, k), j)))
                mstore(0x30, mload(p))
                let node := keccak256(0x00, 0x40)
                for { let z := 1 } lt(z, 11) { z := add(z, 1) } {
                    p := add(p, 16)
                    let parent := shr(1, j)
                    mstore(0x10, or(or(forsBase, shl(32, z)), add(shl(sub(10, z), k), parent)))
                    switch and(j, 1)
                    case 0 {
                        mstore(0x30, node)
                        mstore(0x40, mload(p))
                    }
                    default {
                        mstore(0x30, mload(p))
                        mstore(0x40, node)
                    }
                    node := keccak256(0x00, 0x50)
                    j := parent
                }
                p := add(p, 16)
                mstore(rootPtr, node)
                rootPtr := add(rootPtr, 16)
            }
            mstore(L, pkSeed)
            mstore(add(L, 0x10), or(or(shl(128, tree), shl(96, 4)), shl(64, and(idx, 0xff))))
            let cur := keccak256(L, 0x1b0) // 48 + 24 * 16

            // ---------------- Hypertree: layers of height 8, 8, 10 ----------------
            for { let layer := 0 } lt(layer, 3) { layer := add(layer, 1) } {
                let below := shl(3, layer)
                let height := 8
                if eq(layer, 2) { height := 10 }
                let ltree := shr(add(below, height), idx)
                let lleaf := and(shr(below, idx), sub(shl(height, 1), 1))
                let lt_ := or(shl(224, layer), shl(128, ltree))
                let ka := or(lt_, shl(64, lleaf))

                // WOTS+C encoding: Th(ADRS_enc, msg | counter) must have digit sum 128
                mstore(0x10, or(ka, shl(96, 7)))
                mstore(0x30, cur)
                mstore(0x40, and(mload(p), shl(224, 0xffffffff)))
                let enc := keccak256(0x00, 0x44)
                p := add(p, 4)

                let sum := 0
                let out := add(L, 0x30)
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let x := and(shr(sub(254, shl(1, i)), enc), 3)
                    sum := add(sum, x)
                    let val := mload(p)
                    for { let c := or(ka, or(shl(32, i), x)) } lt(x, 3) { x := add(x, 1) } {
                        mstore(0x10, c)
                        mstore(0x30, val)
                        val := keccak256(0x00, 0x40)
                        c := add(c, 1)
                    }
                    mstore(out, val)
                    out := add(out, 16)
                    p := add(p, 16)
                }
                if iszero(eq(sum, 128)) { ok := 0 }
                mstore(L, pkSeed)
                mstore(add(L, 0x10), or(ka, shl(96, 1)))
                let node := keccak256(L, 0x430) // 48 + 64 * 16

                let j := lleaf
                let x := or(lt_, shl(96, 2))
                for { let z := 1 } iszero(gt(z, height)) { z := add(z, 1) } {
                    let parent := shr(1, j)
                    mstore(0x10, or(x, or(shl(32, z), parent)))
                    switch and(j, 1)
                    case 0 {
                        mstore(0x30, node)
                        mstore(0x40, mload(p))
                    }
                    default {
                        mstore(0x30, mload(p))
                        mstore(0x40, node)
                    }
                    node := keccak256(0x00, 0x50)
                    j := parent
                    p := add(p, 16)
                }
                cur := node
            }
            ok := and(ok, eq(and(cur, not(LOW)), pkRoot))
            mstore(0x40, fmp)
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

/// @notice Stateless shared leanSPHINCS verifier: `verify(pkSeed, pkRoot, message, sig) -> bool`.
contract LeanSphincsVerifier {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        return LeanSphincs.verify(pkSeed, pkRoot, message, sig);
    }
}
