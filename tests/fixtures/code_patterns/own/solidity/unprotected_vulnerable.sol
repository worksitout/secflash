// SPDX-License-Identifier: MIT
// Sample for own-sol-unprotected: must be caught on the marked lines. Anyone can make themselves
// the owner, set up the wallet again, or have the contract pay an address they name.
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Treasury {
    address public owner;
    IERC20 public token;

    function setOwner(address next) external {
        owner = next; // expect: own-sol-unprotected
    }

    function initWallet(address first) public {
        owner = first; // expect: own-sol-unprotected
    }

    function withdrawAll(address payable to) external {
        to.transfer(address(this).balance); // expect: own-sol-unprotected
    }

    function rescue(address to, uint256 amount) external {
        require(token.transfer(to, amount), "failed"); // expect: own-sol-unprotected
    }
}
