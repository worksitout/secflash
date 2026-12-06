// SPDX-License-Identifier: MIT
// Careful sample for own-sol-unchecked-call: every result is checked or handed on.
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
        require(worker.send(amount), "send failed");
    }

    function notify(address hook, bytes calldata data) external onlyOwner returns (bool) {
        (bool ok, ) = hook.call(data);
        if (!ok) {
            revert("hook failed");
        }
        return ok;
    }

    function relay(address target, bytes calldata data) external onlyOwner returns (bool, bytes memory) {
        return target.call(data);
    }

    function payout(address payable worker, uint256 amount) external onlyOwner {
        worker.transfer(amount);
    }
}
