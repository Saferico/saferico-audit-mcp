// SPDX-License-Identifier: MIT
// The fix for bench/contracts/12-pre08-overflow.sol: the subtraction is checked.
pragma solidity 0.7.6;

contract LegacyLedger {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
