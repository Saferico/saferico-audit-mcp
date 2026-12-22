// SPDX-License-Identifier: MIT
// The fix for bench/contracts/07-unbounded-loop.sol: the list is capped well inside a block.
pragma solidity 0.8.24;

contract Rewards {
    uint256 public constant MAX_HOLDERS = 200;
    address[] public holders;
    mapping(address => uint256) public reward;

    function join() external {
        require(holders.length < MAX_HOLDERS, "full");
        holders.push(msg.sender);
    }

    function distribute() external payable {
        uint256 share = msg.value / holders.length;
        for (uint256 i = 0; i < holders.length; i++) {
            reward[holders[i]] += share;
        }
    }
}
