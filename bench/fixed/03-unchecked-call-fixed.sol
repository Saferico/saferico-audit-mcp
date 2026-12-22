// SPDX-License-Identifier: MIT
// The fix for bench/contracts/03-unchecked-call.sol: a failed payment reverts.
pragma solidity 0.8.24;

contract Payouts {
    mapping(address => uint256) public owed;
    mapping(address => bool) public paid;

    function credit(address who, uint256 amount) external {
        owed[who] += amount;
    }

    function pay(address payable who) external {
        require(!paid[who], "already paid");
        (bool ok, ) = who.call{value: owed[who]}("");
        require(ok, "payment failed");
        paid[who] = true;
        owed[who] = 0;
    }

    receive() external payable {}
}
