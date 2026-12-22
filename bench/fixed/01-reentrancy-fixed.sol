// SPDX-License-Identifier: MIT
// The fix for bench/contracts/01-reentrancy.sol: the balance is zeroed before the ether is sent.
pragma solidity 0.8.24;

contract EtherBank {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balanceOf[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
