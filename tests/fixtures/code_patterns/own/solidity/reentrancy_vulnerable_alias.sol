// A savings box that pays out through a local pointer to the saver's record, and changes the
// record only after the money has gone; and a dice game that works the block into its roll.
pragma solidity ^0.4.24;

contract SavingsBox {
    struct Saver { uint balance; uint unlockAt; }
    mapping(address => Saver) public savers;

    function withdraw(uint amount) public {
        var saver = savers[msg.sender];
        if (saver.balance >= amount && now > saver.unlockAt) {
            if (msg.sender.call.value(amount)()) {  // expect: own-sol-reentrancy
                saver.balance -= amount;
            }
        }
    }
}

contract Dice {
    uint private seed = 7;

    function roll(uint sides) public view returns (uint) {
        uint mixed = seed * block.number / sides;  // expect: own-sol-random
        return uint(blockhash(mixed)) / sides;  // expect: own-sol-random
    }
}
