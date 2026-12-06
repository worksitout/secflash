// SPDX-License-Identifier: MIT
// Careful sample for own-sol-txorigin: msg.sender decides; tx.origin only keeps contracts out
// or goes into an event.
pragma solidity ^0.8.20;

contract Vault {
    address public owner;

    event Seen(address origin);

    constructor() {
        owner = msg.sender;
    }

    function sweep(address payable to) external {
        require(msg.sender == owner, "not owner");
        to.transfer(address(this).balance);
    }

    function play() external {
        require(tx.origin == msg.sender, "no contracts");
        emit Seen(tx.origin);
    }
}
