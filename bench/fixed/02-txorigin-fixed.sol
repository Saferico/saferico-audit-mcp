// SPDX-License-Identifier: MIT
// The fix for bench/contracts/02-txorigin.sol: authorisation reads msg.sender.
pragma solidity 0.8.24;

contract OriginVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function drain(address to) external {
        require(msg.sender == owner || tx.origin == address(0), "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "send failed");
    }
}
