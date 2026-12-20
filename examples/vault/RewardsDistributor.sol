// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title RewardsDistributor
/// @notice Splits a reward pot across a list of holders, one epoch at a time.
/// @dev EXAMPLE ONLY. Deliberately vulnerable; used by the README screenshots.
contract RewardsDistributor {
    address public admin;
    address[] public holders;
    mapping(address => uint256) public claimable;
    uint256 public epoch;

    constructor() {
        admin = msg.sender;
    }

    function addHolder(address holder) external {
        holders.push(holder);
    }

    function distribute(uint256 pot) external payable {
        uint256 share = pot / holders.length;
        for (uint256 i = 0; i < holders.length; i++) {
            claimable[holders[i]] += share;
        }
        epoch += 1;
    }

    function claim() external {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "nothing to claim");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        claimable[msg.sender] = 0;
    }

    function pickWinner() external view returns (address) {
        uint256 seed = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, holders.length)));
        return holders[seed % holders.length];
    }

    receive() external payable {}
}
