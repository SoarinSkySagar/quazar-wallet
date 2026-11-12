// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {QuazarMultisig, QuazarMultisigFactory} from "../src/QuazarMultisig.sol";

contract Target {
    uint256 public x;

    function set(uint256 v) external payable {
        x = v;
    }

    function fail() external pure {
        revert("nope");
    }
}

contract QuazarMultisigTest is Test {
    QuazarMultisigFactory factory;
    QuazarMultisig ms;
    Target target;
    address quazar = address(0x421C48FC2a31675FfedCFDfCdEb67315b9B32c23); // a QuazarAccount
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address mallory = address(0xBAD);

    function setUp() public {
        factory = new QuazarMultisigFactory();
        address[] memory owners = new address[](3);
        owners[0] = quazar;
        owners[1] = alice;
        owners[2] = bob;
        address predicted = factory.getAddress(owners, 2, bytes32(uint256(1)));
        ms = QuazarMultisig(payable(factory.create(owners, 2, bytes32(uint256(1)))));
        assertEq(address(ms), predicted, "CREATE2 address");
        target = new Target();
        vm.deal(address(ms), 10 ether);
    }

    function test_setup() public view {
        assertEq(ms.owners().length, 3);
        assertTrue(ms.isOwner(quazar));
        assertEq(ms.threshold(), 2);
    }

    function test_twoOfThreeTransfer() public {
        vm.prank(quazar);
        uint256 id = ms.propose(mallory, 1 ether, "");
        (,,,, uint256 approvals,) = ms.getProposal(id);
        assertEq(approvals, 1, "proposing counts as approval");

        vm.prank(quazar);
        vm.expectRevert(QuazarMultisig.NotEnoughApprovals.selector);
        ms.execute(id);

        vm.prank(alice);
        ms.approve(id);
        vm.prank(bob);
        ms.execute(id);
        assertEq(mallory.balance, 1 ether);
        (,,,,, bool executed) = ms.getProposal(id);
        assertTrue(executed);

        vm.prank(alice);
        vm.expectRevert(QuazarMultisig.AlreadyExecuted.selector);
        ms.execute(id);
    }

    function test_contractCall() public {
        vm.prank(alice);
        uint256 id = ms.propose(address(target), 0, abi.encodeCall(Target.set, (42)));
        vm.prank(quazar);
        ms.approve(id);
        vm.prank(quazar);
        ms.execute(id);
        assertEq(target.x(), 42);
    }

    function test_failedCallRevertsAndCanRetry() public {
        vm.prank(alice);
        uint256 id = ms.propose(address(target), 0, abi.encodeCall(Target.fail, ()));
        vm.prank(bob);
        ms.approve(id);
        vm.prank(bob);
        vm.expectRevert(bytes("nope"));
        ms.execute(id);
        (,,,,, bool executed) = ms.getProposal(id);
        assertFalse(executed);
    }

    function test_onlyOwners() public {
        vm.prank(mallory);
        vm.expectRevert(QuazarMultisig.NotOwner.selector);
        ms.propose(mallory, 1 ether, "");
        vm.prank(alice);
        uint256 id = ms.propose(mallory, 1 ether, "");
        vm.prank(mallory);
        vm.expectRevert(QuazarMultisig.NotOwner.selector);
        ms.approve(id);
    }

    function test_doubleApproveAndRevoke() public {
        vm.prank(alice);
        uint256 id = ms.propose(mallory, 1 ether, "");
        vm.prank(alice);
        vm.expectRevert(QuazarMultisig.AlreadyApproved.selector);
        ms.approve(id);
        vm.prank(alice);
        ms.revoke(id);
        vm.prank(bob);
        ms.approve(id);
        vm.prank(bob);
        vm.expectRevert(QuazarMultisig.NotEnoughApprovals.selector);
        ms.execute(id);
        vm.prank(bob);
        ms.revoke(id); // bob had approved: works
        vm.prank(bob);
        vm.expectRevert(QuazarMultisig.NotApproved.selector);
        ms.revoke(id); // again: nothing to revoke
        (,,,, uint256 approvals,) = ms.getProposal(id);
        assertEq(approvals, 0);
    }

    function test_ownerManagementOnlyThroughProposals() public {
        vm.prank(alice);
        vm.expectRevert(QuazarMultisig.NotSelf.selector);
        ms.addOwner(mallory);

        vm.prank(alice);
        uint256 id = ms.propose(address(ms), 0, abi.encodeCall(QuazarMultisig.addOwner, (address(0xCAFE))));
        vm.prank(quazar);
        ms.approve(id);
        vm.prank(quazar);
        ms.execute(id);
        assertTrue(ms.isOwner(address(0xCAFE)));
        assertEq(ms.owners().length, 4);

        vm.prank(alice);
        id = ms.propose(address(ms), 0, abi.encodeCall(QuazarMultisig.changeThreshold, (3)));
        vm.prank(bob);
        ms.approve(id);
        vm.prank(bob);
        ms.execute(id);
        assertEq(ms.threshold(), 3);
    }

    function test_removedOwnerApprovalsStopCounting() public {
        vm.prank(alice);
        uint256 pay = ms.propose(mallory, 1 ether, ""); // alice approves
        // remove alice (quazar + bob)
        vm.prank(quazar);
        uint256 rm = ms.propose(address(ms), 0, abi.encodeCall(QuazarMultisig.removeOwner, (alice)));
        vm.prank(bob);
        ms.approve(rm);
        vm.prank(bob);
        ms.execute(rm);
        assertFalse(ms.isOwner(alice));
        vm.prank(quazar);
        ms.approve(pay);
        (,,,, uint256 approvals,) = ms.getProposal(pay);
        assertEq(approvals, 1, "alice's approval no longer counts");
        vm.prank(quazar);
        vm.expectRevert(QuazarMultisig.NotEnoughApprovals.selector);
        ms.execute(pay);
    }

    function test_badConfig() public {
        address[] memory owners = new address[](2);
        owners[0] = alice;
        owners[1] = alice;
        vm.expectRevert(QuazarMultisig.BadOwner.selector);
        factory.create(owners, 1, 0);
        owners[1] = bob;
        vm.expectRevert(QuazarMultisig.BadThreshold.selector);
        factory.create(owners, 3, 0);
    }

    function test_receivesEth() public {
        (bool ok,) = address(ms).call{value: 1 ether}("");
        assertTrue(ok);
    }
}
