// SPDX-License-Identifier: MIT
// Sample for own-sol-random: must be caught on the marked lines. A winner picked from values
// everyone in the block can see.
pragma solidity ^0.8.20;

contract Lottery {
    address[] public players;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function pickWinner() external onlyOwner {
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))) % players.length; // expect: own-sol-random
        payable(players[index]).transfer(address(this).balance);
    }

    function coinFlip() external view returns (bool) {
        return uint256(blockhash(block.number - 1)) % 2 == 0; // expect: own-sol-random
    }
}
