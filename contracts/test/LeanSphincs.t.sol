// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../src/LeanSphincs.sol";

/// Vectors come from the quazar-lean-sphincs Rust signer; the first is the known answer of
/// ethereum/lean-sphincs (its 36-byte message is m0 | the first 4 bytes of m1):
///   cargo run --release -p quazar-lean-sphincs --example emit_vectors -- 6 > contracts/test/fixtures/lean-vectors.json
contract LeanSphincsTest is Test {
    uint256 constant SIG_LEN = 5646;

    LeanSphincsVerifier v;
    string json;
    uint256 count;

    function setUp() public {
        v = new LeanSphincsVerifier();
        json = vm.readFile("test/fixtures/lean-vectors.json");
        count = vm.parseJsonUint(json, ".count");
    }

    function vec(uint256 i) internal view returns (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) {
        string memory b = string.concat(".vectors[", vm.toString(i), "]");
        s = vm.parseJsonBytes32(json, string.concat(b, ".pkSeed"));
        r = vm.parseJsonBytes32(json, string.concat(b, ".pkRoot"));
        m0 = vm.parseJsonBytes32(json, string.concat(b, ".m0"));
        m1 = vm.parseJsonBytes32(json, string.concat(b, ".m1"));
        sig = vm.parseJsonBytes(json, string.concat(b, ".sig"));
    }

    /// Gas of one external verify call (callee side, warm account).
    function gasOf(bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) internal view returns (uint256 g, bool ok) {
        bytes memory cd = abi.encodeCall(LeanSphincsVerifier.verify, (s, r, m0, m1, sig));
        address t = address(v);
        uint256 g0 = gasleft();
        (bool success, bytes memory ret) = t.staticcall(cd);
        g = g0 - gasleft();
        ok = success && ret.length == 32 && abi.decode(ret, (bool));
    }

    function test_allVectorsVerify() public view {
        assertGe(count, 7);
        uint256 mn = type(uint256).max;
        uint256 mx;
        uint256 sum;
        for (uint256 i; i < count; i++) {
            (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(i);
            assertEq(sig.length, SIG_LEN);
            assertTrue(v.verify(s, r, m0, m1, sig), string.concat("vector ", vm.toString(i)));
            (uint256 g, bool ok) = gasOf(s, r, m0, m1, sig);
            assertTrue(ok);
            if (g < mn) mn = g;
            if (g > mx) mx = g;
            sum += g;
        }
        console.log("vectors", count);
        console.log("verify gas min / avg / max", mn, sum / count, mx);
    }

    /// The specification's known answer: seed 80 81 .. 9f, message a0 a1 .. c3.
    function test_knownAnswer() public view {
        (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1,) = vec(0);
        assertEq(s, bytes32(0x44912ee3d24337b15f6a4a72f5a7660a52490000000000000000000000000000));
        assertEq(r, bytes32(0x8f47d487be44cb276ae40de787f98b48a2d30000000000000000000000000000));
        assertEq(m0, bytes32(0xa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf));
        assertEq(m1, bytes32(0xc0c1c2c300000000000000000000000000000000000000000000000000000000));
    }

    function test_rejectsWrongMessage() public view {
        for (uint256 i; i < 3; i++) {
            (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(i);
            assertFalse(v.verify(s, r, m0 ^ bytes32(uint256(1)), m1, sig));
            assertFalse(v.verify(s, r, m0 ^ bytes32(uint256(1) << 255), m1, sig));
            assertFalse(v.verify(s, r, m0, m1 ^ bytes32(uint256(1) << 224), sig));
            // the last four bytes of the message are part of it; the 28 after them must be zero
            assertFalse(v.verify(s, r, m0, m1 | bytes32(uint256(1)), sig));
        }
    }

    function test_rejectsWrongKey() public view {
        (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(0);
        (bytes32 s1, bytes32 r1,,,) = vec(2);
        assertFalse(v.verify(s1, r, m0, m1, sig));
        assertFalse(v.verify(s, r1, m0, m1, sig));
        assertFalse(v.verify(s, r ^ bytes32(uint256(1) << 128), m0, m1, sig));
        // the low 14 bytes of the key words must be zero: a set low bit is a different key
        assertFalse(v.verify(s | bytes32(uint256(1)), r, m0, m1, sig));
        assertFalse(v.verify(s, r | bytes32(uint256(1)), m0, m1, sig));
    }

    function test_rejectsBadLength() public view {
        (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(0);
        assertFalse(v.verify(s, r, m0, m1, new bytes(SIG_LEN - 1)));
        assertFalse(v.verify(s, r, m0, m1, bytes.concat(sig, hex"00")));
        assertFalse(v.verify(s, r, m0, m1, ""));
    }

    /// Flip the first and last byte of every 18-byte value (R, FORS secrets and paths, chain
    /// values, tree paths) and every counter byte: each flip must break the signature.
    function test_everyValueBound() public view {
        (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(3);
        uint256 off;
        uint256 n;
        for (uint256 part; part < 4; part++) {
            // R + FORS (1 + 16 * 11 values), then each layer: counter, 36 chains, 5 / 5 / 18 path
            uint256 values = part == 0 ? 177 : (part == 3 ? 54 : 41);
            if (part > 0) {
                for (uint256 b; b < 4; b++) n += flip(s, r, m0, m1, sig, off + b);
                off += 4;
            }
            for (uint256 e; e < values; e++) {
                n += flip(s, r, m0, m1, sig, off);
                n += flip(s, r, m0, m1, sig, off + 17);
                off += 18;
            }
        }
        assertEq(off, SIG_LEN);
        assertEq(n, 2 * (177 + 41 + 41 + 54) + 12);
        assertTrue(v.verify(s, r, m0, m1, sig));
    }

    function flip(bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig, uint256 off) internal view returns (uint256) {
        sig[off] ^= 0x01;
        assertFalse(v.verify(s, r, m0, m1, sig), string.concat("byte ", vm.toString(off)));
        sig[off] ^= 0x01;
        return 1;
    }

    function testFuzz_randomByteFlip(uint16 pos, uint8 mask) public view {
        vm.assume(mask != 0);
        (bytes32 s, bytes32 r, bytes32 m0, bytes32 m1, bytes memory sig) = vec(5);
        sig[uint256(pos) % SIG_LEN] ^= bytes1(mask);
        assertFalse(v.verify(s, r, m0, m1, sig));
    }
}
