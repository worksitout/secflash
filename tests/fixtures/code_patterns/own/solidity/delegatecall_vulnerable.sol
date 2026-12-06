// SPDX-License-Identifier: MIT
// Sample for own-sol-delegatecall: must be caught on the marked lines. Anyone can make the
// contract run the code at an address they pass in, with the contract's storage and money.
pragma solidity ^0.8.20;

contract Wallet {
    address public owner;

    function execute(address module, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory out) = module.delegatecall(data); // expect: own-sol-delegatecall
        require(ok, "failed");
        return out;
    }

    function upgradeAndCall(address impl, bytes memory data) public {
        (bool ok, ) = address(impl).delegatecall(data); // expect: own-sol-delegatecall
        require(ok, "failed");
    }
}
