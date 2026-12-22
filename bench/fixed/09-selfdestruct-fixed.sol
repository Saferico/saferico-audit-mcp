// SPDX-License-Identifier: MIT
// The fix for bench/contracts/09-selfdestruct.sol: only the owner may destroy it.
pragma solidity 0.8.24;

contract Ephemeral {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function destroy() external {
        require(msg.sender == owner, "not owner");
        selfdestruct(payable(msg.sender));
    }
}
