// The same box changing the record through its pointer before paying; a game that only checks
// a deadline; fees taken off after the amount was held to what is there.
pragma solidity ^0.4.24;

contract SavingsBox {
    struct Saver { uint balance; uint unlockAt; }
    mapping(address => Saver) public savers;

    function withdraw(uint amount) public {
        var saver = savers[msg.sender];
        require(saver.balance >= amount && now > saver.unlockAt);
        saver.balance -= amount;
        require(msg.sender.call.value(amount)());
    }
}

contract Raffle {
    uint public endsAt;

    function enterRaffle() public payable {
        require(block.timestamp < endsAt);
    }
}

contract Pool {
    struct Fees { uint128 token0; uint128 token1; }
    Fees public fees;

    function collectFees(uint128 asked) external returns (uint128 amount) {
        amount = asked > fees.token0 ? fees.token0 : asked;
        fees.token0 -= amount;
    }
}
