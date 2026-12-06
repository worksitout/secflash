// SPDX-License-Identifier: MIT
// Careful sample for own-sol-selfdestruct: only the owner may destroy the contract, or only
// the contract itself from an internal function.
pragma solidity ^0.7.6;

contract Library {
    address payable public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function kill() public onlyOwner {
        selfdestruct(owner);
    }

    function close() external {
        if (msg.sender != owner) revert("not owner");
        selfdestruct(owner);
    }

    function _end() internal {
        selfdestruct(owner);
    }
}
