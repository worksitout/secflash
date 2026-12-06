// SPDX-License-Identifier: MIT
// Sample for own-sol-reentrancy: must be caught on the marked lines. The payout goes out with a
// low-level call before the balance is written down, in the new and the old call syntax.
pragma solidity ^0.8.20;

contract TipJar {
    mapping(address => uint256) public balances;
    uint256 public totalPaid;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "too much");
        (bool ok, ) = msg.sender.call{value: amount}(""); // expect: own-sol-reentrancy
        require(ok, "failed");
        balances[msg.sender] -= amount;
        totalPaid += amount;
    }

    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = payable(msg.sender).call{ value: amount, gas: 50000 }(""); // expect: own-sol-reentrancy
        if (ok) {
            delete balances[msg.sender];
        }
    }
}

contract OldBank {
    mapping(address => uint) credit;

    function take(uint amount) public {
        if (credit[msg.sender] >= amount) {
            require(msg.sender.call.value(amount)()); // expect: own-sol-reentrancy
            credit[msg.sender] -= amount;
        }
    }
}
