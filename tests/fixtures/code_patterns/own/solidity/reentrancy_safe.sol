// SPDX-License-Identifier: MIT
// Careful sample for own-sol-reentrancy: the balance is written down before the payout, or the
// function has a reentrancy guard, or nothing of the contract's own changes after the call.
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract TipJar is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "too much");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "failed");
    }

    function withdrawGuarded(uint256 amount) external nonReentrant {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "failed");
        balances[msg.sender] -= amount;
    }

    function forward(address payable to) external payable {
        (bool ok, ) = to.call{value: msg.value}("");
        require(ok, "failed");
        emit Forwarded(to, msg.value);
    }

    event Forwarded(address to, uint256 amount);
}
