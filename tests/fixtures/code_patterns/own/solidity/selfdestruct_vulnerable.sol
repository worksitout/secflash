// SPDX-License-Identifier: MIT
// Sample for own-sol-selfdestruct: must be caught on the marked lines. Anyone can destroy the
// contract and take what it holds.
pragma solidity ^0.7.6;

contract Library {
    address payable public owner;

    function kill(address payable to) public {
        selfdestruct(to); // expect: own-sol-selfdestruct
    }
}

contract Legacy {
    function close() {
        suicide(msg.sender); // expect: own-sol-selfdestruct
    }
}
