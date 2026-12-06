// SPDX-License-Identifier: MIT
// Careful sample for own-sol-unprotected: the owner is set in the constructor or by the owner,
// an initializer runs once, a caller only moves their own money or what they send along.
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";

contract Treasury is Ownable {
    address public admin;
    bool private initialized;
    mapping(address => uint256) public balances;

    constructor() Ownable(msg.sender) {
        admin = msg.sender;
    }

    function setAdmin(address next) external onlyOwner {
        admin = next;
    }

    function init(address first) external {
        require(!initialized, "done");
        initialized = true;
        admin = first;
    }

    function withdraw(address payable to, uint256 amount) external {
        require(balances[msg.sender] >= amount, "too much");
        balances[msg.sender] -= amount;
        to.transfer(amount);
    }

    function tip(address payable to) external payable {
        to.transfer(msg.value);
    }

    function _pay(address payable to, uint256 amount) internal {
        to.transfer(amount);
    }
}
