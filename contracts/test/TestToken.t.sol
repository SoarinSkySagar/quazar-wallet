// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TestToken} from "../src/TestToken.sol";

contract TestTokenTest is Test {
    TestToken t = new TestToken("Test USD", "tUSD", 6);
    address a = address(0xA);
    address b = address(0xB);

    function test_metadata() public view {
        assertEq(t.symbol(), "tUSD");
        assertEq(t.name(), "Test USD");
        assertEq(t.decimals(), 6);
    }

    function test_mintAndTransfer() public {
        t.mint(a, 100e6);
        vm.prank(a);
        t.transfer(b, 40e6);
        assertEq(t.balanceOf(a), 60e6);
        assertEq(t.balanceOf(b), 40e6);
        assertEq(t.totalSupply(), 100e6);
    }

    function test_transferTooMuchReverts() public {
        t.mint(a, 1);
        vm.prank(a);
        vm.expectRevert("balance");
        t.transfer(b, 2);
    }

    function test_transferFromUsesAllowance() public {
        t.mint(a, 10);
        vm.prank(a);
        t.approve(b, 7);
        vm.prank(b);
        t.transferFrom(a, b, 5);
        assertEq(t.allowance(a, b), 2);
        vm.prank(b);
        vm.expectRevert("allowance");
        t.transferFrom(a, b, 3);
    }
}
