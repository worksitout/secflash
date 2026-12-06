// SPDX-License-Identifier: MIT
// Careful sample for own-sol-overflow: checked before the subtraction, or a sum the caller
// doesn't choose for their own entry.
pragma solidity >=0.6.0 <0.7.0;

contract Token {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function transfer(address to, uint256 value) public returns (bool) {
        require(balances[msg.sender] >= value, "too much");
        balances[msg.sender] -= value;
        balances[to] += 1;
        return true;
    }

    function burn(uint256 value) public {
        if (value > balances[msg.sender]) revert();
        balances[msg.sender] -= value;
        totalSupply = totalSupply - value;
    }
}

contract Modern {
    function noop() public pure returns (uint256) {
        return 1;
    }
}
