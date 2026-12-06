// SPDX-License-Identifier: MIT
// Sample for own-sol-txorigin: must be caught on the marked lines. The wallet that started the
// transaction decides who may call.
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => bool) public admins;

    constructor() {
        owner = msg.sender;
    }

    function sweep(address payable to) external {
        require(tx.origin == owner, "not owner"); // expect: own-sol-txorigin
        to.transfer(address(this).balance);
    }

    function addAdmin(address who) external {
        if (!admins[tx.origin]) revert("no"); // expect: own-sol-txorigin
        admins[who] = true;
    }
}
