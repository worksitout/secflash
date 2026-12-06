// SPDX-License-Identifier: MIT
// Careful sample for own-sol-delegatecall: a proxy delegates to the address it stores, and only
// the owner may pass one in.
pragma solidity ^0.8.20;

contract Proxy {
    address public implementation;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function upgradeAndCall(address impl, bytes memory data) external onlyOwner {
        implementation = impl;
        (bool ok, ) = impl.delegatecall(data);
        require(ok, "failed");
    }

    fallback() external payable {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok, "failed");
    }
}
