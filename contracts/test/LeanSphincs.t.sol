// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {LeanSphincs, LeanSphincsVerifier} from "../src/LeanSphincs.sol";

/// Vectors come from the quazar-c12 Rust signer (first 8 = reference-signer cases):
///   cargo run --release --example emit_vectors -- 32 > contracts/test/fixtures/lean-vectors.json
contract LeanSphincsTest is Test {
    LeanSphincsVerifier v;
    string json;
    uint256 count;

    function setUp() public {
        v = new LeanSphincsVerifier();
        json = vm.readFile("test/fixtures/lean-vectors.json");
        count = vm.parseJsonUint(json, ".count");
    }

    function vec(uint256 i) internal view returns (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) {
        string memory b = string.concat(".vectors[", vm.toString(i), "]");
        s = vm.parseJsonBytes32(json, string.concat(b, ".pkSeed"));
        r = vm.parseJsonBytes32(json, string.concat(b, ".pkRoot"));
        m = vm.parseJsonBytes32(json, string.concat(b, ".msg"));
        sig = vm.parseJsonBytes(json, string.concat(b, ".sig"));
    }

    /// Gas of one external verify call (callee side, warm account), excluding caller ABI work.
    function gasOf(bytes32 s, bytes32 r, bytes32 m, bytes memory sig) internal view returns (uint256 g, bool ok) {
        bytes memory cd = abi.encodeCall(LeanSphincsVerifier.verify, (s, r, m, sig));
        address t = address(v);
        uint256 g0 = gasleft();
        (bool success, bytes memory ret) = t.staticcall(cd);
        g = g0 - gasleft();
        ok = success && ret.length == 32 && abi.decode(ret, (bool));
    }

    function test_allVectorsVerify() public view {
        assertGe(count, 3);
        uint256 mn = type(uint256).max;
        uint256 mx;
        uint256 sum;
        for (uint256 i; i < count; i++) {
            (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(i);
            assertEq(sig.length, LeanSphincs.SIG_LEN);
            assertTrue(v.verify(s, r, m, sig), string.concat("vector ", vm.toString(i)));
            (uint256 g, bool ok) = gasOf(s, r, m, sig);
            assertTrue(ok);
            if (g < mn) mn = g;
            if (g > mx) mx = g;
            sum += g;
        }
        console.log("vectors", count);
        console.log("verify gas min / avg / max", mn, sum / count, mx);
    }

    function test_rejectsWrongMessage() public view {
        for (uint256 i; i < 3; i++) {
            (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(i);
            assertFalse(v.verify(s, r, m ^ bytes32(uint256(1)), sig));
            assertFalse(v.verify(s, r, m ^ bytes32(uint256(1) << 255), sig));
        }
    }

    function test_rejectsWrongKey() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(0);
        (bytes32 s1, bytes32 r1,,) = vec(2);
        assertFalse(v.verify(s1, r, m, sig));
        assertFalse(v.verify(s, r1, m, sig));
        assertFalse(v.verify(s, r ^ bytes32(uint256(1) << 128), m, sig));
        // Low half of the key words must be zero: a set low bit is a different key.
        assertFalse(v.verify(s, r | bytes32(uint256(1)), m, sig));
    }

    function test_rejectsBadLength() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(0);
        bytes memory shortSig = new bytes(7739);
        bytes memory longSig = bytes.concat(sig, hex"00");
        assertFalse(v.verify(s, r, m, shortSig));
        assertFalse(v.verify(s, r, m, longSig));
        assertFalse(v.verify(s, r, m, ""));
    }

    /// Flip the first and last byte of every 16-byte value (R, FORS secrets and paths, chain
    /// values, tree paths) and every counter byte: each flip must break the signature.
    function test_everyValueBound() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(3);
        uint256 off;
        uint256 n;
        for (uint256 part; part < 4; part++) {
            // R + FORS (1 + 24 * 11 values), then each layer: counter, 64 chains, 8/8/10 path
            uint256 values = part == 0 ? 265 : (part == 3 ? 74 : 72);
            if (part > 0) {
                for (uint256 b; b < 4; b++) n += flip(s, r, m, sig, off + b);
                off += 4;
            }
            for (uint256 e; e < values; e++) {
                n += flip(s, r, m, sig, off);
                n += flip(s, r, m, sig, off + 15);
                off += 16;
            }
        }
        assertEq(off, LeanSphincs.SIG_LEN);
        assertEq(n, 2 * (265 + 72 + 72 + 74) + 12);
        assertTrue(v.verify(s, r, m, sig));
    }

    function flip(bytes32 s, bytes32 r, bytes32 m, bytes memory sig, uint256 off) internal view returns (uint256) {
        sig[off] ^= 0x01;
        assertFalse(v.verify(s, r, m, sig), string.concat("byte ", vm.toString(off)));
        sig[off] ^= 0x01;
        return 1;
    }

    /// The EthLib known answer (an independent implementation's signature).
    function test_ethlibKnownAnswer() public view {
        (bytes32 s, bytes32 r,,) = vec(0);
        assertEq(s, bytes32(0xe316da87de2d05b3ccd0a39c30bfda6800000000000000000000000000000000));
        assertEq(r, bytes32(0x303b3741edeb4da5f028855bcd31b9ee00000000000000000000000000000000));
    }

    function test_rejectsLowHalfOfSeed() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(0);
        assertFalse(v.verify(s | bytes32(uint256(1)), r, m, sig));
    }

    function testFuzz_randomByteFlip(uint16 pos, uint8 mask) public view {
        vm.assume(mask != 0);
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(5);
        sig[uint256(pos) % 7740] ^= bytes1(mask);
        assertFalse(v.verify(s, r, m, sig));
    }

    function test_memoryVariantMatches() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(2);
        uint256 ptr;
        assembly {
            ptr := add(sig, 32)
        }
        assertTrue(LeanSphincs.verifyMem(s, r, m, ptr));
    }
}
