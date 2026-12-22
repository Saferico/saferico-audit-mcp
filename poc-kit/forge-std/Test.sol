// SPDX-License-Identifier: MIT
pragma solidity >=0.7.0 <0.9.0;
pragma abicoder v2;

/// A minimal stand-in for forge-std's Test, shipped with saferico-audit-mcp so a
/// generated exploit test can be compiled and run with nothing but Foundry
/// installed: no git clone, no network. It covers only the cheatcodes and
/// assertions the generated tests use. In a project that already has forge-std,
/// the real one is used instead.

interface Vm {
    function prank(address sender) external;
    function prank(address sender, address origin) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function deal(address who, uint256 amount) external;
    function warp(uint256 timestamp) external;
    function roll(uint256 blockNumber) external;
    function prevrandao(bytes32 value) external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function load(address target, bytes32 slot) external view returns (bytes32);
    function label(address who, string calldata name) external;
}

contract Test {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bool public IS_TEST = true;

    function makeAddr(string memory name) internal returns (address a) {
        a = vm.addr(uint256(keccak256(abi.encodePacked(name))));
        vm.label(a, name);
    }

    function fail(string memory why) internal pure {
        revert(why);
    }

    function assertTrue(bool ok, string memory why) internal pure {
        if (!ok) fail(why);
    }

    function assertEq(uint256 a, uint256 b, string memory why) internal pure {
        if (a != b) fail(why);
    }

    function assertEq(address a, address b, string memory why) internal pure {
        if (a != b) fail(why);
    }

    function assertEq(bytes32 a, bytes32 b, string memory why) internal pure {
        if (a != b) fail(why);
    }

    function assertGt(uint256 a, uint256 b, string memory why) internal pure {
        if (a <= b) fail(why);
    }

    function assertGe(uint256 a, uint256 b, string memory why) internal pure {
        if (a < b) fail(why);
    }

    function assertLt(uint256 a, uint256 b, string memory why) internal pure {
        if (a >= b) fail(why);
    }
}
