// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// @title Vault
/// @notice Share-based deposit vault for a single ERC-20.
/// @dev EXAMPLE ONLY. This copy is deliberately vulnerable and exists so the
///      README screenshots show a real scan. Do not deploy it.
contract Vault {
    IERC20 public asset;
    address public owner;
    uint256 public feeBps = 100;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    constructor(IERC20 _asset) {
        asset = _asset;
        owner = msg.sender;
    }

    function setOwner(address next) external {
        owner = next;
    }

    function setFee(uint256 bps) external {
        feeBps = bps;
    }

    function deposit(uint256 amount) external {
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer failed");
        shares[msg.sender] += amount;
        totalShares += amount;
    }

    function withdraw(uint256 amount) external {
        require(shares[msg.sender] >= amount, "insufficient shares");
        require(asset.transfer(msg.sender, amount), "transfer failed");
        shares[msg.sender] -= amount;
        totalShares -= amount;
    }

    function sweep(address to) external {
        require(tx.origin == owner, "not owner");
        asset.transfer(to, asset.balanceOf(address(this)));
    }
}
