// SPDX-License-Identifier: MIT OR Apache-2.0
//
// QuazarAccount: EIP-8141 smart account authorised by a leanSPHINCS key.
//
// Written in Yul because Solidity inline assembly cannot emit the EIP-8141 opcodes
// (APPROVE 0xaa, TXPARAM 0xb0, FRAMEPARAM 0xb3, SIGPARAM 0xb4, SIGDATACOPY 0xb5); they are
// inserted with `verbatim`, whose first argument ends up on top of the stack.
//
// Constructor arguments (appended to the init code, 3 x 32 bytes):
//   verifier  address of the shared LeanSphincsVerifier
//   pkSeed    leanSPHINCS P, the public parameter (value in the high 18 bytes, low 14 bytes zero)
//   pkRoot    leanSPHINCS root (same convention)
//
// Storage: slot 0 = pkSeed word, slot 1 = pkRoot word (the 18-byte values in the high bytes).
//
// Entry points:
//   VERIFY frame (caller = ENTRY_POINT 0xaa, current frame mode = VERIFY):
//     frame data: empty (use signature 0) or one 32-byte word = signature index.
//     The signature entry must be ARBITRARY (scheme 0), signed over the canonical sig hash
//     (empty msg) and exactly 5,646 bytes; it is checked with the leanSPHINCS verifier against
//     TXPARAM(SIG_HASH), then APPROVE(frame's allowed scope).
//     Gas sponsorship (EIP-8141 canonical paymaster shape [only_verify, pay]): in a
//     payment-only VERIFY frame (allowed scope APPROVE_PAYMENT = 1: this account pays for
//     someone else's transaction) no signature is checked. Instead this account must have
//     recorded the sig hash beforehand, with a leanSPHINCS-signed tx calling recordSponsor(sigHash) on
//     the SENDER's account (the validation prefix may only read tx.sender's storage), and the
//     pay frame asks the sender's account sponsoredBy(sigHash, this). The sender must run this
//     same account code (EXTCODEHASH equal to the sponsor's): any other contract could answer
//     "yes" and make the sponsor pay for its transactions. ~10k gas, so a leanSPHINCS sender + sponsor
//     fit a 300k verify budget.
//   publicKey() -> (bytes32 pkSeed, bytes32 pkRoot)
//   verifier()  -> address
//   rotateKey(bytes32 pkSeed, bytes32 pkRoot)   only from the account itself (SENDER frame)
//   recordSponsor(bytes32 sigHash)               any caller: "I (msg.sender) pay the gas of this
//       account's frame tx with that sig hash" (each caller writes only its own entry; the sig
//       hash binds nonce, calls, fees and the pay frame, so it covers exactly one transaction)
//   sponsoredBy(bytes32 sigHash, address sponsor) -> bool
//   isValidSignature(bytes32 hash, bytes sig)    ERC-1271: leanSPHINCS signature over
//       keccak256(0x19 0x51 | chainid (32) | address(this) (20) | hash)
//     (domain-separated from transaction sig hashes, bound to this account and chain;
//      quazar-signer's digest::account_message_digest computes the same value)
//   empty calldata: accept ETH
object "QuazarAccount" {
    code {
        let args := sub(codesize(), 96)
        codecopy(0, args, 96)
        let verifier := mload(0)
        let seed := mload(0x20)
        let root := mload(0x40)
        let LOW := 0xffffffffffffffffffffffffffff
        if or(or(and(seed, LOW), and(root, LOW)), or(iszero(root), iszero(extcodesize(verifier)))) {
            revert(0, 0)
        }
        sstore(0, seed)
        sstore(1, root)
        log3(0, 0, 0xfd183d4c203ab892b8e846399280cb7c663e815d951950a167386a86af9fbe54, seed, root)

        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        setimmutable(0, "verifier", verifier)
        return(0, datasize("runtime"))
    }

    object "runtime" {
        code {
            let SIG_LEN := 5646
            let LOW := 0xffffffffffffffffffffffffffff

            // ---------------- EIP-8141 VERIFY frame ----------------
            if eq(caller(), 0xaa) {
                let fi := verbatim_1i_1o(hex"b0", 0x0a)              // TXPARAM_CURRENT_FRAME_INDEX
                if iszero(eq(verbatim_2i_1o(hex"b3", fi, 0x02), 1)) { // FRAMEPARAM_MODE == VERIFY
                    revert(0, 0)
                }
                let si := 0
                if calldatasize() { si := calldataload(0) }
                let scope := verbatim_2i_1o(hex"b3", fi, 0x06)        // FRAMEPARAM_ALLOWED_SCOPE
                if eq(scope, 1) {                                     // pay frame: recorded at the sender
                    let sender := verbatim_1i_1o(hex"b0", 0x02)       // TXPARAM_SENDER
                    // Only a sender running this same QuazarAccount code answers sponsoredBy
                    // honestly (entries keyed by the caller of recordSponsor). Any other sender
                    // could return true and make this account pay for its transactions.
                    if iszero(eq(extcodehash(sender), extcodehash(address()))) { revert(0, 0) }
                    mstore(0x00, shl(224, 0x03582670))                // sponsoredBy(bytes32,address)
                    mstore(0x04, verbatim_1i_1o(hex"b0", 0x08))       // TXPARAM_SIG_HASH
                    mstore(0x24, address())
                    if iszero(staticcall(gas(), sender, 0x00, 0x44, 0x00, 0x20)) { revert(0, 0) }
                    if iszero(and(eq(returndatasize(), 0x20), eq(mload(0x00), 1))) { revert(0, 0) }
                    verbatim_3i_0o(hex"aa", 0, 0, 1)                  // APPROVE(payment)
                    stop()
                }
                if iszero(lt(si, verbatim_1i_1o(hex"b0", 0x0b))) { revert(0, 0) } // SIGNATURE_COUNT
                if verbatim_2i_1o(hex"b4", si, 0x01) { revert(0, 0) }              // scheme != ARBITRARY
                if verbatim_2i_1o(hex"b4", si, 0x02) { revert(0, 0) }              // explicit msg: not ours
                if iszero(eq(verbatim_2i_1o(hex"b4", si, 0x03), SIG_LEN)) { revert(0, 0) }

                // verify(P, root, m0, m1, sig) calldata at 0x1c: the 36-byte message is the sig hash
                // and four zero bytes (m1 = 0); quazar-signer's message_of builds the same
                mstore(0x00, 0xf2fd7e98)
                mstore(0x20, sload(0))
                mstore(0x40, sload(1))
                mstore(0x60, verbatim_1i_1o(hex"b0", 0x08))           // TXPARAM_SIG_HASH
                mstore(0x80, 0)
                mstore(0xa0, 0xa0)
                mstore(0xc0, SIG_LEN)
                verbatim_4i_0o(hex"b5", 0xe0, 0, SIG_LEN, si)          // SIGDATACOPY
                if iszero(staticcall(gas(), loadimmutable("verifier"), 0x1c, add(0xc4, SIG_LEN), 0, 0x20)) {
                    revert(0, 0)
                }
                if iszero(and(eq(returndatasize(), 0x20), eq(mload(0), 1))) { revert(0, 0) }

                verbatim_3i_0o(hex"aa", 0, 0, scope)                  // APPROVE(offset, length, scope)
                stop()
            }

            if iszero(calldatasize()) { stop() }                      // receive ETH
            if callvalue() { revert(0, 0) }

            switch shr(224, calldataload(0))
            case 0x63ffab31 { // publicKey()
                mstore(0x00, sload(0))
                mstore(0x20, sload(1))
                return(0, 0x40)
            }
            case 0x2b7ac3f3 { // verifier()
                mstore(0, loadimmutable("verifier"))
                return(0, 0x20)
            }
            case 0xb08a9066 { // rotateKey(bytes32,bytes32)
                if iszero(eq(caller(), address())) { revert(0, 0) }
                if iszero(eq(calldatasize(), 68)) { revert(0, 0) }  // exactly the form the device checks
                let seed := calldataload(4)
                let root := calldataload(0x24)
                if or(or(and(seed, LOW), and(root, LOW)), iszero(root)) { revert(0, 0) }
                sstore(0, seed)
                sstore(1, root)
                log3(0, 0, 0xfd183d4c203ab892b8e846399280cb7c663e815d951950a167386a86af9fbe54, seed, root)
                stop()
            }
            case 0x37f513d7 { // recordSponsor(bytes32 sigHash): the caller sponsors that tx
                if iszero(eq(calldatasize(), 36)) { revert(0, 0) }
                mstore(0x00, calldataload(4))
                mstore(0x20, caller())
                mstore(0x40, 0xf1387b0fef5d99326a7bd9a916c1a100f8d79a0496a0651420b7c67a76e7c900) // keccak("quazar.sponsorship")
                sstore(keccak256(0x00, 0x60), 1)
                log3(0, 0, 0xd5060de024c96ee0a03c189e3ea56689c55af84a75e0e59604cbdd4f7a0433c0, calldataload(4), caller())
                stop()
            }
            case 0x03582670 { // sponsoredBy(bytes32 sigHash, address sponsor) -> bool
                mstore(0x00, calldataload(4))
                mstore(0x20, and(calldataload(0x24), 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(0x40, 0xf1387b0fef5d99326a7bd9a916c1a100f8d79a0496a0651420b7c67a76e7c900)
                mstore(0x00, sload(keccak256(0x00, 0x60)))
                return(0, 0x20)
            }
            case 0x1626ba7e { // isValidSignature(bytes32 hash, bytes sig)
                let off := add(4, calldataload(0x24))
                let len := calldataload(off)
                let valid := 0
                if eq(len, SIG_LEN) {
                    // digest = keccak256(0x19 0x51 | chainid | address(this) | hash), 86 bytes
                    mstore(0x00, shl(240, 0x1951))
                    mstore(0x02, chainid())
                    mstore(0x22, shl(96, address()))
                    mstore(0x36, calldataload(4))
                    let digest := keccak256(0x00, 86)
                    mstore(0x00, 0xf2fd7e98)
                    mstore(0x20, sload(0))
                    mstore(0x40, sload(1))
                    mstore(0x60, digest)
                    mstore(0x80, 0)
                    mstore(0xa0, 0xa0)
                    mstore(0xc0, SIG_LEN)
                    calldatacopy(0xe0, add(off, 0x20), SIG_LEN)
                    if staticcall(gas(), loadimmutable("verifier"), 0x1c, add(0xc4, SIG_LEN), 0, 0x20) {
                        valid := and(eq(returndatasize(), 0x20), eq(mload(0), 1))
                    }
                }
                mstore(0, shl(224, 0xffffffff))
                if valid { mstore(0, shl(224, 0x1626ba7e)) }
                return(0, 0x20)
            }
            default { revert(0, 0) }
        }
    }
}
