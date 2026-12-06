// SPDX-License-Identifier: MIT
// Careful sample for own-sol-random: block values used for time and ids, not for chance.
pragma solidity ^0.8.20;

contract Staking {
    mapping(address => uint256) public since;
    uint256 public constant EPOCH = 100;

    function stake() external {
        since[msg.sender] = block.timestamp;
    }

    function epoch() external view returns (uint256) {
        return block.number % EPOCH;
    }

    function orderId(address buyer) external view returns (bytes32) {
        return keccak256(abi.encodePacked(buyer, block.timestamp));
    }
}
