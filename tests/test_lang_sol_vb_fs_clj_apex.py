"""Tests for the code pattern scan's Solidity, VB.NET, F#, Clojure and Apex readers: each line rule
catches its vulnerable samples on the marked lines and stays quiet on its careful ones (the same
check tests/test_own_rules.py runs over every language, here for these alone), the files are read
and not named as unread, and the contract rules' codes and ratings. The Opengrep rules' samples
need the real binary (tests/test_opengrep_rules.py, scripts/check_opengrep_rules.py).
Uses: worker.jobs.code_patterns, core.codes. Used by: pytest.
"""

import re
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from core.scan_notes import LANG_NAMES
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import files, own, tools

SAMPLES = Path(__file__).parent / "fixtures" / "code_patterns" / "own"
EXPECT = re.compile(r"expect: ([\w-]+)")
REPO, SHA = "me/shop", "abc123def4567890"
FOLDERS = ("solidity", "vb", "fsharp", "apex")


def _rules(rel: str, text: str) -> list[tuple[str, int]]:
    return sorted((f.rule, f.line) for f in own.check_text(rel, text))


@pytest.mark.parametrize("folder", FOLDERS)
def test_each_rule_catches_its_samples_and_nothing_else(folder: str) -> None:
    rels = sorted(f"{folder}/{p.name}" for p in (SAMPLES / folder).iterdir())
    want = {
        (m, rel, n)
        for rel in rels
        for n, line in enumerate((SAMPLES / rel).read_text(encoding="utf-8").splitlines(), 1)
        for m in EXPECT.findall(line)
    }
    res = tools.run_own(SAMPLES, rels)
    got = {(h.rule, h.file, h.line) for h in res.hits}
    assert not res.unread
    assert got - want == set(), "flagged but not expected"
    assert want - got == set(), "expected but not flagged"


# --- Solidity ---------------------------------------------------------------------------------

BANK = """// SPDX-License-Identifier: MIT
pragma solidity ^0.6.12;

contract Bank {
  mapping(address => uint) public balances;
  mapping(address => uint) public userWithdrawing;

  function withdraw(uint _amount) public {
    require(balances[msg.sender] >= _amount, "Insufficient balance");
    userWithdrawing[msg.sender] = userWithdrawing[msg.sender] + 1;
    (bool result, ) = msg.sender.call{ value: _amount }("");
    require(result, "Withdrawal call failed");
    balances[msg.sender] -= _amount;
    userWithdrawing[msg.sender] = 0;
  }
}
"""


def test_contracts_are_read_and_not_named(tmp_path: Path) -> None:
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "Bank.sol").write_text(BANK, encoding="utf-8")
    assert files.language("Bank.sol") == "solidity" and LANG_NAMES["solidity"] == "Solidity"
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert cp.NOT_CHECKED not in out.scanners and out.stats["files"]["solidity"] == 1
    (finding,) = out.findings
    assert finding.check_id == "code.pattern.reentrancy" and finding.evidence["line"] == 11
    assert resolve(finding.check_id).code == "SF-SEC-770"
    assert finding.severity == Severity.medium


def test_a_payout_after_the_records_changed_is_not_reentrancy() -> None:
    fixed = BANK.replace(
        '    (bool result, ) = msg.sender.call{ value: _amount }("");\n'
        '    require(result, "Withdrawal call failed");\n'
        "    balances[msg.sender] -= _amount;\n",
        "    balances[msg.sender] -= _amount;\n"
        '    (bool result, ) = msg.sender.call{ value: _amount }("");\n'
        '    require(result, "Withdrawal call failed");\n',
    )
    assert _rules("contracts/Bank.sol", fixed) == []


def test_delegatecall_from_a_parameter_in_shipped_code_is_critical(tmp_path: Path) -> None:
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "Wallet.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Wallet {\n"
        "    function run(address m, bytes calldata d) external {\n"
        "        (bool ok, ) = m.delegatecall(d);\n        require(ok);\n    }\n}\n",
        encoding="utf-8",
    )
    (finding,) = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path).findings
    assert finding.check_id == "code.pattern.exec" and finding.severity == Severity.critical
    assert [s["line"] for s in finding.evidence["flows"][0]["steps"]] == [3, 4]


@pytest.mark.parametrize(
    "rel", ["test/Bank.t.sol", "contracts/mocks/Bank.sol", "lib/forge-std/Bank.sol", "Bank.s.sol"]
)
def test_contract_tests_mocks_and_libraries_are_left_alone(rel: str) -> None:
    assert _rules(rel, BANK) == []
    assert _rules("contracts/Bank.sol", BANK) == [("own-sol-reentrancy", 11)]


def test_contract_categories_have_their_own_codes() -> None:
    for category, code in {
        "reentrancy": "SF-SEC-770",
        "contract_access": "SF-SEC-771",
        "unchecked_call": "SF-SEC-772",
        "overflow": "SF-SEC-773",
    }.items():
        assert resolve(cp.PREFIX + category).code == code
    assert cp.TOOLS["sfrules"]["own-sol-random"].category == "random"


def test_strings_and_comments_hold_no_contract_code() -> None:
    quiet = (
        "pragma solidity ^0.8.0;\ncontract A {\n    function f() external {\n"
        "        // selfdestruct(payable(msg.sender));\n"
        '        string memory s = "tx.origin == o";\n    }\n}\n'
    )
    assert _rules("contracts/A.sol", quiet) == []
