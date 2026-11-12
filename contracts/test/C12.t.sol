// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {C12, C12Verifier} from "../src/C12.sol";

/// Vectors come from the quazar-c12 Rust signer (first 8 = reference-signer cases):
///   cargo run --release --example emit_vectors -- 32 > contracts/test/fixtures/c12-vectors.json
contract C12Test is Test {
    C12Verifier v;
    string json;
    uint256 count;

    function setUp() public {
        v = new C12Verifier();
        json = vm.readFile("test/fixtures/c12-vectors.json");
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
        bytes memory cd = abi.encodeCall(C12Verifier.verify, (s, r, m, sig));
        address t = address(v);
        uint256 g0 = gasleft();
        (bool success, bytes memory ret) = t.staticcall(cd);
        g = g0 - gasleft();
        ok = success && ret.length == 32 && abi.decode(ret, (bool));
    }

    function test_allVectorsVerify() public view {
        assertGe(count, 8);
        uint256 mn = type(uint256).max;
        uint256 mx;
        uint256 sum;
        for (uint256 i; i < count; i++) {
            (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(i);
            assertEq(sig.length, C12.SIG_LEN);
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
        for (uint256 i; i < 8; i++) {
            (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(i);
            assertFalse(v.verify(s, r, m ^ bytes32(uint256(1)), sig));
            assertFalse(v.verify(s, r, m ^ bytes32(uint256(1) << 255), sig));
        }
    }

    function test_rejectsWrongKey() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(0);
        (bytes32 s1, bytes32 r1,,) = vec(1);
        assertFalse(v.verify(s1, r, m, sig));
        assertFalse(v.verify(s, r1, m, sig));
        assertFalse(v.verify(s, r ^ bytes32(uint256(1) << 128), m, sig));
        // Low half of the key words must be zero: a set low bit is a different key.
        assertFalse(v.verify(s, r | bytes32(uint256(1)), m, sig));
    }

    function test_rejectsBadLength() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(0);
        bytes memory shortSig = new bytes(6511);
        bytes memory longSig = bytes.concat(sig, hex"00");
        assertFalse(v.verify(s, r, m, shortSig));
        assertFalse(v.verify(s, r, m, longSig));
        assertFalse(v.verify(s, r, m, ""));
    }

    /// Flip the first and last byte of every 16-byte element (R halves, FORS secrets and
    /// auth nodes, WOTS chains, XMSS auth nodes): each flip must break the signature.
    function test_everyElementBound() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(3);
        for (uint256 e; e < 6512 / 16; e++) {
            for (uint256 k; k < 2; k++) {
                uint256 off = e * 16 + (k == 0 ? 0 : 15);
                sig[off] ^= 0x01;
                assertFalse(v.verify(s, r, m, sig), string.concat("byte ", vm.toString(off)));
                sig[off] ^= 0x01;
            }
        }
        assertTrue(v.verify(s, r, m, sig));
    }

    function testFuzz_randomByteFlip(uint16 pos, uint8 mask) public view {
        vm.assume(mask != 0);
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(5);
        sig[uint256(pos) % 6512] ^= bytes1(mask);
        assertFalse(v.verify(s, r, m, sig));
    }

    function test_memoryVariantMatches() public view {
        (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) = vec(2);
        uint256 ptr;
        assembly {
            ptr := add(sig, 32)
        }
        assertTrue(C12.verifyMem(s, r, m, ptr));
    }
}
