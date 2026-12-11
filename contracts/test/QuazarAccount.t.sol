// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../src/LeanSphincs.sol";
import {QuazarFactory} from "../src/QuazarFactory.sol";

interface IQuazarAccount {
    function publicKey() external view returns (bytes32 pkSeed, bytes32 pkRoot);
    function verifier() external view returns (address);
    function rotateKey(bytes32 pkSeed, bytes32 pkRoot) external;
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
    function recordSponsor(bytes32 sigHash) external;
    function sponsoredBy(bytes32 sigHash, address sponsor) external view returns (bool);
}

/// Non-frame paths of QuazarAccount and the factory. The VERIFY-frame path uses EIP-8141
/// opcodes that Foundry's EVM does not have; it is tested on the devnet (tools/m1-e2e).
contract QuazarAccountTest is Test {
    event KeyRotated(bytes32 indexed pkSeed, bytes32 indexed pkRoot);
    event SponsorRecorded(bytes32 indexed sigHash, address indexed sponsor);

    LeanSphincsVerifier verifier;
    QuazarFactory factory;
    string json;

    function setUp() public {
        verifier = new LeanSphincsVerifier();
        factory = new QuazarFactory(address(verifier), accountInitCode());
        json = vm.readFile("test/fixtures/lean-vectors.json");
    }

    /// Yul artifacts have no ABI, so vm.getCode cannot load them; read the bytecode directly.
    function accountInitCode() internal view returns (bytes memory) {
        string memory art = vm.readFile("out/QuazarAccount.yul/QuazarAccount.json");
        return vm.parseJsonBytes(art, ".bytecode.object");
    }

    function vec(uint256 i) internal view returns (bytes32 s, bytes32 r, bytes32 m, bytes memory sig) {
        string memory b = string.concat(".vectors[", vm.toString(i), "]");
        s = vm.parseJsonBytes32(json, string.concat(b, ".pkSeed"));
        r = vm.parseJsonBytes32(json, string.concat(b, ".pkRoot"));
        m = vm.parseJsonBytes32(json, string.concat(b, ".m0"));
        sig = vm.parseJsonBytes(json, string.concat(b, ".sig"));
    }

    function deploy(uint256 i) internal returns (IQuazarAccount a, bytes32 s, bytes32 r) {
        (s, r,,) = vec(i);
        a = IQuazarAccount(factory.createAccount(s, r, 0));
    }

    function test_factoryAddressIsDeterministic() public {
        (bytes32 s, bytes32 r,,) = vec(0);
        address predicted = factory.getAddress(s, r, 0);
        assertEq(predicted.code.length, 0);
        address a = factory.createAccount(s, r, 0);
        assertEq(a, predicted);
        assertGt(a.code.length, 0);
        // idempotent
        assertEq(factory.createAccount(s, r, 0), a);
        // salt and key change the address
        assertTrue(factory.getAddress(s, r, 1) != a);
        (bytes32 s1, bytes32 r1,,) = vec(3);
        assertTrue(factory.getAddress(s1, r1, 0) != a);
    }

    function test_storesKeyAndVerifier() public {
        (IQuazarAccount a, bytes32 s, bytes32 r) = deploy(0);
        (bytes32 s2, bytes32 r2) = a.publicKey();
        assertEq(s2, s);
        assertEq(r2, r);
        assertEq(a.verifier(), address(verifier));
        assertEq(vm.load(address(a), 0), s, "P slot");
        assertEq(vm.load(address(a), bytes32(uint256(1))), r, "root slot");
    }

    function test_rejectsMalformedKeys() public {
        (bytes32 s, bytes32 r,,) = vec(0);
        vm.expectRevert(QuazarFactory.DeployFailed.selector);
        factory.createAccount(s | bytes32(uint256(1)), r, 0);
        vm.expectRevert(QuazarFactory.DeployFailed.selector);
        factory.createAccount(s, r | bytes32(uint256(1)), 0);
        vm.expectRevert(QuazarFactory.DeployFailed.selector);
        factory.createAccount(s, bytes32(0), 0);
    }

    function test_recordSponsorKeyedByCaller() public {
        (IQuazarAccount a,,) = deploy(0);
        bytes32 h = keccak256("a sponsored frame tx");
        address sponsor = address(0x5905);
        assertFalse(a.sponsoredBy(h, sponsor));

        vm.expectEmit(true, true, false, false, address(a));
        emit SponsorRecorded(h, sponsor);
        vm.prank(sponsor);
        a.recordSponsor(h);
        assertTrue(a.sponsoredBy(h, sponsor));
        assertFalse(a.sponsoredBy(h, address(0xbad)), "someone else's entry is not set");
        assertFalse(a.sponsoredBy(keccak256("another tx"), sponsor), "one sig hash only");

        // anyone writes only their own entry
        vm.prank(address(0xbad));
        a.recordSponsor(h);
        assertTrue(a.sponsoredBy(h, address(0xbad)));
        assertTrue(a.sponsoredBy(h, sponsor));
    }

    /// The device checks rotateKey only in its exact 68-byte form: anything longer must fail.
    function test_rotateKeyAndRecordSponsorRejectExtraCalldata() public {
        (IQuazarAccount a,,) = deploy(0);
        (bytes32 s1, bytes32 r1,,) = vec(3);
        vm.prank(address(a));
        (bool ok,) = address(a).call(abi.encodePacked(abi.encodeCall(IQuazarAccount.rotateKey, (s1, r1)), bytes1(0)));
        assertFalse(ok, "rotateKey with trailing bytes");
        (bool ok2,) = address(a).call(abi.encodePacked(abi.encodeCall(IQuazarAccount.recordSponsor, (bytes32(uint256(1)))), bytes1(0)));
        assertFalse(ok2, "recordSponsor with trailing bytes");
        vm.prank(address(a));
        a.rotateKey(s1, r1); // the exact form still works
    }

    function test_rotateKeyOnlyBySelf() public {
        (IQuazarAccount a,,) = deploy(0);
        (bytes32 s1, bytes32 r1,,) = vec(3);
        vm.expectRevert();
        a.rotateKey(s1, r1);
        vm.prank(address(0xaa));
        vm.expectRevert();
        a.rotateKey(s1, r1);

        vm.expectEmit(true, true, false, false, address(a));
        emit KeyRotated(s1, r1);
        vm.prank(address(a));
        a.rotateKey(s1, r1);
        (bytes32 s2, bytes32 r2) = a.publicKey();
        assertEq(s2, s1);
        assertEq(r2, r1);
    }

    function test_rotateKeyRejectsMalformed() public {
        (IQuazarAccount a,,) = deploy(0);
        (bytes32 s1, bytes32 r1,,) = vec(3);
        vm.startPrank(address(a));
        vm.expectRevert();
        a.rotateKey(s1 | bytes32(uint256(1)), r1);
        vm.expectRevert();
        a.rotateKey(s1, bytes32(0));
        vm.stopPrank();
    }

    // ---------------- ERC-1271 (vectors from quazar-signer: emit_1271_vectors) ----------------

    /// The account from lean-1271.json, placed at the address its signatures are bound to.
    function account1271() internal returns (IQuazarAccount a, string memory j) {
        j = vm.readFile("test/fixtures/lean-1271.json");
        bytes32 s = vm.parseJsonBytes32(j, ".pkSeed");
        bytes32 r = vm.parseJsonBytes32(j, ".pkRoot");
        address at = vm.parseJsonAddress(j, ".account");
        address deployed = factory.createAccount(s, r, 0);
        vm.etch(at, deployed.code);
        vm.store(at, 0, vm.load(deployed, 0));
        vm.store(at, bytes32(uint256(1)), vm.load(deployed, bytes32(uint256(1))));
        vm.chainId(vm.parseJsonUint(j, ".chainId"));
        a = IQuazarAccount(at);
    }

    function v1271(string memory j, uint256 i) internal pure returns (bytes32 h, bytes memory sig) {
        string memory b = string.concat(".vectors[", vm.toString(i), "]");
        h = vm.parseJsonBytes32(j, string.concat(b, ".hash"));
        sig = vm.parseJsonBytes(j, string.concat(b, ".sig"));
    }

    function test_erc1271PersonalSignAndTypedData() public {
        (IQuazarAccount a, string memory j) = account1271();
        for (uint256 i; i < 2; i++) {
            (bytes32 h, bytes memory sig) = v1271(j, i);
            assertEq(a.isValidSignature(h, sig), bytes4(0x1626ba7e), "valid message signature");
            assertEq(a.isValidSignature(h ^ bytes32(uint256(1)), sig), bytes4(0xffffffff), "other hash");
            bytes memory bad = bytes.concat(sig);
            bad[500] ^= 0x01;
            assertEq(a.isValidSignature(h, bad), bytes4(0xffffffff), "tampered");
        }
        (bytes32 h0,) = v1271(j, 0);
        assertEq(a.isValidSignature(h0, hex"1234"), bytes4(0xffffffff), "short signature");
    }

    function test_erc1271BoundToChainAndAccount() public {
        (IQuazarAccount a, string memory j) = account1271();
        (bytes32 h, bytes memory sig) = v1271(j, 0);
        assertEq(a.isValidSignature(h, sig), bytes4(0x1626ba7e));
        // same key, same code, different address: the signature does not transfer
        IQuazarAccount other = IQuazarAccount(address(0xbeef));
        vm.etch(address(other), address(a).code);
        vm.store(address(other), 0, vm.load(address(a), 0));
        vm.store(address(other), bytes32(uint256(1)), vm.load(address(a), bytes32(uint256(1))));
        assertEq(other.isValidSignature(h, sig), bytes4(0xffffffff), "other account");
        // different chain
        vm.chainId(1);
        assertEq(a.isValidSignature(h, sig), bytes4(0xffffffff), "other chain");
    }

    function test_erc1271RejectsTransactionStyleSignatures() public {
        // A leanSPHINCS signature over the bare hash (how frame-tx sig hashes are signed) is not a
        // message signature: domain separation.
        (IQuazarAccount a,,) = deploy(4);
        (,, bytes32 m, bytes memory sig) = vec(4);
        assertEq(a.isValidSignature(m, sig), bytes4(0xffffffff));
    }

    function test_erc1271AfterRotation() public {
        (IQuazarAccount a, string memory j) = account1271();
        (bytes32 h, bytes memory sig) = v1271(j, 1);
        assertEq(a.isValidSignature(h, sig), bytes4(0x1626ba7e));
        (bytes32 s6, bytes32 r6,,) = vec(6);
        vm.prank(address(a));
        a.rotateKey(s6, r6);
        assertEq(a.isValidSignature(h, sig), bytes4(0xffffffff), "old key must stop working");
    }

    function test_receivesEth() public {
        (IQuazarAccount a,,) = deploy(0);
        (bool ok,) = address(a).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(a).balance, 1 ether);
    }

    function test_unknownSelectorReverts() public {
        (IQuazarAccount a,,) = deploy(0);
        (bool ok,) = address(a).call(abi.encodeWithSignature("transfer(address,uint256)", address(1), 1));
        assertFalse(ok);
    }

    function test_entryPointOutsideFrameTxHalts() public {
        // A call "from" ENTRY_POINT in a normal tx hits the frame opcodes, which do not exist
        // outside EIP-8141 execution: it must fail, never approve anything.
        (IQuazarAccount a,,) = deploy(0);
        vm.prank(address(0xaa));
        (bool ok,) = address(a).call("");
        assertFalse(ok);
    }
}
