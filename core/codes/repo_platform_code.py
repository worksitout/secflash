"""SF-SEC codes 770 to 774 (in the 700 "Code" subgroup) for holes that belong to one platform's
code: Solidity smart contracts (money sent before the contract's own records change, functions
anyone may call that move money or hand over the contract, low-level calls whose failure is
ignored, arithmetic that wraps around before Solidity 0.8) and Salesforce Apex (records read or
changed without the signed-in user's own access rules). The words are ours, written for someone
who doesn't write code.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_patterns
(own_solidity, own_apex).
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

S = ("code_scan",)
SOLIDITY = "https://docs.soliditylang.org/en/latest/"
SALESFORCE = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/"

REPO_PLATFORM_CODE: list[Code] = [
    Code(
        "SF-SEC-770",
        "Contract sends money before it updates its own records",
        ("code.pattern.reentrancy",),
        passed="No contract found sending money before updating its records",
        sources=S,
        preset=Preset(
            why="The contract pays out first and only then writes down that it paid. The "
            "address it pays can be another contract that calls back in before that write "
            "happens, and is paid again for the same balance (reentrancy). This is how "
            "contracts are drained in one transaction.",
            steps=(
                "Open the lines linked in the evidence.",
                "Change the balance or state first, then send the money (checks, effects, "
                "interactions).",
                "Add a reentrancy guard, such as OpenZeppelin's nonReentrant, to functions "
                "that send money.",
            ),
            snippet=Snippet(
                "Solidity",
                "balances[msg.sender] -= amount;\n"
                '(bool ok, ) = msg.sender.call{value: amount}("");\nrequire(ok);',
            ),
            false_alarm="The function has a reentrancy guard this scan didn't recognise, or "
            "the value written afterwards is not one a second call could misuse.",
            refs=(
                (
                    "Solidity docs: security considerations, reentrancy",
                    SOLIDITY + "security-considerations.html#reentrancy",
                ),
            ),
        ),
        owasp=("A06",),
        cwe=(841,),
    ),
    Code(
        "SF-SEC-771",
        "Contract function anyone can call moves money or takes control",
        ("code.pattern.contract_access",),
        passed="No contract functions found that anyone can call to move money or take control",
        sources=S,
        preset=Preset(
            why="A function anyone on the network can call changes the contract's owner, "
            "sends its money to an address of the caller's choosing, or destroys the "
            "contract, with no check of who is calling. A check on tx.origin is no check "
            "either: a contract the owner is tricked into calling passes it.",
            steps=(
                "Open the lines linked in the evidence.",
                "Limit the function to the owner or a role (OpenZeppelin's onlyOwner or "
                "AccessControl), or check msg.sender yourself.",
                "Use msg.sender, never tx.origin, to decide who is calling.",
            ),
            snippet=Snippet(
                "Solidity",
                "function setOwner(address next) external onlyOwner {\n    owner = next;\n}",
            ),
            false_alarm="The function is meant to be open to everyone, such as a public "
            "faucet, or the check sits in a modifier this scan didn't recognise.",
            refs=(
                (
                    "Solidity docs: tx.origin",
                    SOLIDITY + "security-considerations.html#tx-origin",
                ),
                owasp_cs("Authorization"),
            ),
        ),
        owasp=("A01",),
        cwe=(284,),
    ),
    Code(
        "SF-SEC-772",
        "Contract ignores whether a payment or call failed",
        ("code.pattern.unchecked_call",),
        passed="No contract found ignoring a failed payment or call",
        sources=S,
        preset=Preset(
            why="A low-level call or send returns false when it fails instead of stopping the "
            "transaction. Here that answer is thrown away, so the contract carries on as if "
            "the money arrived and its records no longer match what really happened.",
            steps=(
                "Open the lines linked in the evidence.",
                "Keep the result and stop when it is false: require(ok).",
                "For plain payments, consider letting people withdraw instead of pushing money "
                "to them.",
            ),
            snippet=Snippet(
                "Solidity",
                '(bool ok, ) = to.call{value: amount}("");\nrequire(ok, "payment failed");',
            ),
            false_alarm="Failing is fine for this call, and the code says so on purpose.",
            refs=(
                (
                    "Solidity docs: sending and receiving Ether",
                    SOLIDITY + "security-considerations.html#sending-and-receiving-ether",
                ),
            ),
        ),
        owasp=("A10",),
        cwe=(252,),
    ),
    Code(
        "SF-SEC-773",
        "Contract arithmetic can wrap around",
        ("code.pattern.overflow",),
        passed="No contract arithmetic found that can wrap around",
        sources=S,
        preset=Preset(
            why="Before Solidity 0.8, a number that goes past its largest value starts again "
            "at zero, and one that goes below zero becomes huge, without any error. A balance "
            "that should have stopped someone can instead hand them a fortune.",
            steps=(
                "Open the lines linked in the evidence.",
                "Move the contract to Solidity 0.8 or newer, which stops on overflow, or use "
                "SafeMath's add, sub and mul for every sum on money and counts.",
            ),
            snippet=Snippet(
                "Solidity",
                "pragma solidity ^0.8.20;\n// or, before 0.8:\nbalances[to] = "
                "balances[to].add(amount);",
            ),
            false_alarm="A check just before the line rules out going past the limit.",
            refs=(
                (
                    "Solidity docs: checked or unchecked arithmetic",
                    SOLIDITY + "control-structures.html#checked-or-unchecked-arithmetic",
                ),
            ),
        ),
        owasp=("A06",),
        cwe=(190,),
    ),
    Code(
        "SF-SEC-774",
        "Salesforce records read or changed without the user's access rules",
        ("code.pattern.sharing",),
        passed="No Salesforce code found skipping the user's access rules",
        sources=S,
        preset=Preset(
            why="Apex runs with full access unless the code asks for the user's own rules. "
            "Here a class that answers people's requests is marked without sharing, or reads "
            "and changes records without checking the user may see or edit those objects and "
            "fields. A user can then reach records and fields their profile hides from them.",
            steps=(
                "Open the lines linked in the evidence.",
                "Declare the class with sharing, or inherited sharing.",
                "Run queries WITH USER_MODE (or WITH SECURITY_ENFORCED), and pass records "
                "through Security.stripInaccessible before saving or returning them.",
            ),
            snippet=Snippet(
                "Apex",
                "public with sharing class AccountController {\n"
                "    @AuraEnabled\n    public static List<Account> mine() {\n"
                "        return [SELECT Id, Name FROM Account WITH USER_MODE];\n    }\n}",
            ),
            false_alarm="The class is meant to see every record, such as a system job, and "
            "nobody's request reaches it.",
            refs=(
                (
                    "Apex Developer Guide: using the with sharing, without sharing, and "
                    "inherited sharing keywords",
                    SALESFORCE + "apex_classes_keywords_sharing.htm",
                ),
                (
                    "Apex Developer Guide: enforcing object and field permissions",
                    SALESFORCE + "apex_classes_perms_enforcing.htm",
                ),
            ),
        ),
        owasp=("A01",),
        cwe=(862,),
    ),
]
