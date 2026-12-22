// SPDX-License-Identifier: MIT
// The fix for bench/contracts/04-delegatecall.sol: only the owner may forward.
pragma solidity 0.8.24;

contract Forwarder {
    address public owner;
    bytes public lastResult;

    constructor() {
        owner = msg.sender;
    }

    function forward(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        (bool ok, bytes memory out) = target.delegatecall(data);
        require(ok, "call failed");
        lastResult = out;
        return out;
    }
}
