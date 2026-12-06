// SPDX-License-Identifier: MIT
// Sample for own-sol-overflow: must be caught on the marked lines. Before 0.8 and without
// SafeMath a balance can go below zero and a product can wrap around.
pragma solidity ^0.4.24;

contract Token {
    mapping(address => uint256) public balances;
    mapping(address => uint256) public lockTime;

    function transfer(address to, uint256 value) public returns (bool) {
        balances[msg.sender] -= value; // expect: own-sol-overflow
        balances[to] += value;
        return true;
    }

    function increaseLockTime(uint256 secondsToAdd) public {
        lockTime[msg.sender] += secondsToAdd; // expect: own-sol-overflow
    }

    function batchTransfer(address[] receivers, uint256 value) public returns (bool) {
        uint cnt = receivers.length;
        uint256 amount = uint256(cnt) * value; // expect: own-sol-overflow
        require(balances[msg.sender] >= amount);
        balances[msg.sender] = balances[msg.sender] - amount;
        return true;
    }
}
