// SPDX-License-Identifier: MIT
// Sample for own-sol-unchecked-call: must be caught on the marked lines. What send and call
// return is thrown away, or kept and never looked at.
pragma solidity ^0.8.20;

contract Payroll {
    address public owner;
    mapping(address => uint256) public owed;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function pay(address payable worker) external onlyOwner {
        uint256 amount = owed[worker];
        owed[worker] = 0;
        worker.send(amount); // expect: own-sol-unchecked-call
    }

    function notify(address hook, bytes calldata data) external onlyOwner {
        hook.call(data); // expect: own-sol-unchecked-call
    }

    function payBonus(address payable worker, uint256 amount) external onlyOwner {
        (bool sent, ) = worker.call{value: amount}(""); // expect: own-sol-unchecked-call
        emit Paid(worker);
    }

    event Paid(address worker);
}
