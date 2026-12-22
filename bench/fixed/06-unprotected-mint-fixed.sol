// SPDX-License-Identifier: MIT
// The fix for bench/contracts/06-unprotected-mint.sol: only the owner mints.
pragma solidity 0.8.24;

contract RewardToken {
    address public owner = msg.sender;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        totalSupply += amount;
        balanceOf[to] += amount;
    }
}
