"""SecFlash's own line rules for Solidity smart contracts: money sent with a low-level call before
the contract updates its own records (reentrancy), tx.origin deciding who may call, a call or
send whose failure is ignored, delegatecall to an address the caller hands in, selfdestruct or a
change of owner or a payment to an address the caller names in a function anyone can call, block
values (timestamp, blockhash) used as a random number, and arithmetic that wraps around in
contracts for Solidity before 0.8 that don't use SafeMath. A function counts as guarded when one
of its modifiers is named for access (onlyOwner, auth, onlyRole...) or is a modifier of the file
that checks msg.sender, or when its body checks msg.sender. Tests, mocks, scripts and installed
libraries are left alone. Written from the Solidity docs' security considerations (links beside
each rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text (close_of, split_top).
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import close_of, split_top

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(
    r"(?:^|/)(?:test|tests|mocks?|node_modules|scripts?)/|^lib/|\.t\.sol$|\.s\.sol$"
    r"|(?:^|/)Mock\w*\.sol$"
)
_CONTRACT = re.compile(r"\b(?:abstract\s+)?(?:contract|library)\s+(\w+)[^{;]*\{")
_FUNCTION = re.compile(
    r"\b(?:function\s+(?P<name>\w+)|(?P<special>constructor|receive|fallback)"
    r"|modifier\s+(?P<mod>\w+))\s*\("
)
# Words of a function's head that are not modifiers.
_KEYWORDS = frozenset(
    {
        *("public", "external", "internal", "private", "view", "pure", "payable"),
        *("nonpayable", "constant", "virtual", "override", "returns", "memory", "calldata"),
        "storage",
    }
)
_RETURNS = re.compile(r"\breturns\s*\(")
_IDENT = re.compile(r"[A-Za-z_]\w*")
# A modifier named for who may call (onlyOwner, auth, requiresAuth, onlyRole(...)), or the
# OpenZeppelin initializer guards.
_GUARD_MODIFIER = re.compile(
    r"(?i)^(?:only\w*|\w*auth\w*|\w*admin\w*|\w*owner\w*|restricted|isOwner|ownerOnly"
    r"|hasRole|\w*role\w*|initializer|reinitializer|onlyInitializing|whitelisted|governance)$"
)
# A check of the caller in the body (a tx.origin check is reported by own-sol-txorigin).
_BODY_GUARD = re.compile(
    r"\b(?:require|assert|if)\s*\([^;{]*(?:\bmsg\s*\.\s*sender\b|\b_msgSender\s*\(\s*\)"
    r"|\btx\s*\.\s*origin\b)"
    r"|\b(?:_check\w*|hasRole|_onlyOwner|_authorize\w*|isOwner|_requireOwner|_requireCallerIs\w*"
    r"|_requireAuth\w*|onlyOwner)\s*\(|\binitiali[sz]ed\b"
)
_REENTRANCY_GUARD = re.compile(
    r"(?i)\b(?:nonReentrant|noReentran\w*|reentrancyGuard|lock\w*"
    r"|mutex|guarded)\b"
)
# A write to a variable, a mapping entry or a struct field: a = , a[k] -= , a.f++ , delete a.
_WRITE = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*|\.\s*\w+\s*)*"
    r"(?P<op>[-+*/%|&^]?=(?!=)|\+\+|--)|\bdelete\s+(?P<deleted>[A-Za-z_]\w*)"
)
_STATE = re.compile(
    r"(?:^|(?<=[;}]))\s*(?:mapping\s*\([^;]*?\)|[A-Za-z_][\w.]*(?:\s+payable)?(?:\s*\[[^\]]*\])*)\s+"
    r"(?P<mods>(?:(?:public|private|internal|constant|immutable|override|transient)\s+)*)"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:=[^;]*)?;"
)
_NOT_STATE_START = re.compile(r"\s*(?:using|event|error|import|pragma|emit|return)\b")


@dataclass
class Fn:
    name: str
    kind: str  # function, constructor, receive, fallback or modifier
    head: str  # what stands between the parameters and the body
    params: dict[str, int] = field(default_factory=dict)  # name -> offset
    body: tuple[int, int] = (0, 0)
    contract: str = ""

    @property
    def mods(self) -> list[str]:
        head = self.head
        if m := _RETURNS.search(head):
            end = close_of(head, m.end() - 1)
            head = head[: m.start()] + head[end + 1 :] if end > 0 else head[: m.start()]
        return [w for w in _IDENT.findall(re.sub(r"\([^()]*\)", " ", head)) if w not in _KEYWORDS]

    @property
    def open_to_all(self) -> bool:
        """Anyone may call it: public or external, or no visibility at all (public before 0.5)."""
        if self.kind not in ("function", "fallback", "receive"):
            return False
        words = set(_IDENT.findall(self.head))
        return not words & {"internal", "private"}

    @property
    def changes_state(self) -> bool:
        return not set(_IDENT.findall(self.head)) & {"view", "pure", "constant"}


@dataclass
class Contracts:
    """What the rules need of one file: its functions, the names of its state variables (and of
    those that never change), and the modifiers that check the caller."""

    fns: list[Fn]
    state: set[str]
    fixed: set[str]
    guards: set[str]
    code: str  # the bare text with a call's {value: ...} options in brackets instead of braces


def _code(bare: str) -> str:
    """The text with each call's options ({value: x, gas: y}) turned into (...) of the same
    length, so braces only open and close blocks."""
    return re.sub(
        r"\{(\s*(?:value|gas|salt)\s*:[^{}]*)\}(?=\s*\()",
        lambda m: "(" + m.group(1) + ")",
        bare,
    )


def _head_end(code: str, start: int, stop: int) -> int:
    """The offset of the { or ; that ends a function's head, or -1."""
    depth = 0
    for i in range(start, stop):
        ch = code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch in "{;" and depth == 0:
            return i
    return -1


def _read(src: Source) -> Contracts:
    code = _code(src.bare)
    fns: list[Fn] = []
    state: set[str] = set()
    fixed: set[str] = set()
    for c in _CONTRACT.finditer(code):
        open_at = c.end() - 1
        end = close_of(code, open_at, len(code))
        if end < 0:
            continue
        top = list(code[open_at + 1 : end])  # the contract's own level, function bodies blanked
        pos = open_at + 1
        while m := _FUNCTION.search(code, pos, end):
            pos = m.end()
            close = close_of(code, m.end() - 1, len(code))
            if close < 0:
                continue
            stop = _head_end(code, close + 1, end)
            if stop < 0:
                continue
            kind = "modifier" if m.group("mod") else m.group("special") or "function"
            fn = Fn(m.group("name") or m.group("mod") or kind, kind, code[close + 1 : stop])
            fn.contract = c.group(1)
            for a, b in split_top(code, m.end(), close):
                names = _IDENT.findall(code[a:b])
                if len(names) >= 2:
                    at = a + code[a:b].rfind(names[-1])
                    fn.params[names[-1]] = at
            if code[stop] == "{":
                body_end = close_of(code, stop, len(code))
                if body_end < 0:
                    continue
                fn.body = (stop + 1, body_end)
                pos = body_end
                for i in range(m.start(), body_end + 1):
                    top[i - open_at - 1] = " " if top[i - open_at - 1] != "\n" else "\n"
            fns.append(fn)
        level = "".join(top)
        # Structs, enums and events have braces or brackets of their own: blank them too.
        level = re.sub(
            r"\b(?:struct|enum)\s+\w+\s*\{[^{}]*\}", lambda x: " " * len(x.group(0)), level
        )
        for s in _STATE.finditer(level):
            line_start = level[: s.start("name")].rsplit(";", 1)[-1].rsplit("}", 1)[-1]
            if _NOT_STATE_START.match(line_start):
                continue
            state.add(s.group("name"))
            if re.search(r"\b(?:constant|immutable)\b", s.group("mods")):
                fixed.add(s.group("name"))
    guards = {fn.name for fn in fns if fn.kind == "modifier" and _BODY_GUARD.search(code, *fn.body)}
    return Contracts(fns, state - fixed, fixed, guards, code)


def _guarded(con: Contracts, fn: Fn) -> bool:
    return any(_GUARD_MODIFIER.match(w) or w in con.guards for w in fn.mods) or bool(
        _BODY_GUARD.search(con.code, *fn.body)
    )


def _stmt_end(code: str, at: int, stop: int) -> int:
    depth = 0
    for i in range(at, stop):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif ch == ";" and depth == 0:
            return i
    return stop


def _stmt_start(code: str, at: int, floor: int) -> int:
    depth = 0
    for i in range(at - 1, floor - 1, -1):
        ch = code[i]
        if ch in ")]}":
            if ch == "}" and depth == 0:
                return i + 1
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return i + 1
            depth -= 1
        elif ch == ";" and depth == 0:
            return i + 1
    return floor


def _state_written(
    con: Contracts, a: int, b: int, aliases: frozenset[str] = frozenset()
) -> set[str]:
    """The state variables (or local storage pointers to them) written in code[a:b]."""
    names = (
        w.group("name") or w.group("deleted")
        for w in _WRITE.finditer(con.code, a, b)
        if not re.search(r"\b(?:var|storage)\s+$", con.code[max(a, w.start() - 12) : w.start()])
    )
    return {n for n in names if n in con.state or n in aliases}


# A local name for a state entry: `var acc = Acc[msg.sender];`, `Info storage i = infos[id];`
_STORAGE_ALIAS = re.compile(r"(?:\bvar|\bstorage)\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\b")


def _aliases(con: Contracts, a: int, b: int) -> frozenset[str]:
    return frozenset(
        m.group(1) for m in _STORAGE_ALIAS.finditer(con.code, a, b) if m.group(2) in con.state
    )


# --- money sent before the contract's records change ---------------------------------------------
# https://docs.soliditylang.org/en/latest/security-considerations.html#reentrancy ("make sure
# you don't call an external function until you have done all internal work").

_VALUE_CALL = re.compile(r"\.\s*call\s*\{[^{}]*\bvalue\s*:|\.\s*call\s*\.\s*value\s*\(")


def _reentrancy(src: Source, con: Contracts) -> Iterator[Found]:
    for fn in con.fns:
        if fn.kind == "modifier" or not fn.changes_state or _REENTRANCY_GUARD.search(fn.head):
            continue
        a, b = fn.body
        local = _aliases(con, a, b)
        for m in _VALUE_CALL.finditer(src.bare, a, b):
            end = _stmt_end(con.code, m.start(), b)
            # A record first changed only after the payout. One also changed before it (a
            # counter set back to 0 at the end) is tidying up after the work was done.
            if _state_written(con, end, b, local) - _state_written(con, a, m.start(), local):
                yield src.found("own-sol-reentrancy", m.start())


# --- tx.origin deciding who may call -------------------------------------------------------------
# https://docs.soliditylang.org/en/latest/security-considerations.html#tx-origin

_TX_ORIGIN = re.compile(r"\btx\s*\.\s*origin\b")
_CHECK = re.compile(r"\b(?:require|assert|if)\s*\(")
_SENDER_TOO = re.compile(
    r"tx\s*\.\s*origin\s*[!=]=\s*msg\s*\.\s*sender|msg\s*\.\s*sender\s*[!=]=\s*tx\s*\.\s*origin"
)
_COMPARED = re.compile(
    r"[!=]=\s*tx\s*\.\s*origin|tx\s*\.\s*origin\s*[!=]=|\[\s*tx\s*\.\s*origin\s*\]"
)


def _tx_origin(src: Source, con: Contracts) -> Iterator[Found]:
    for m in _TX_ORIGIN.finditer(src.bare):
        # The require, assert or if whose condition holds the value.
        checks = list(_CHECK.finditer(con.code, max(0, m.start() - 300), m.start()))
        ends = [(c, close_of(con.code, c.end() - 1)) for c in reversed(checks)]
        held = next(((c, e) for c, e in ends if e > m.start()), None)
        if held is None:
            continue
        cond = con.code[held[0].start() : held[1]]
        if _COMPARED.search(cond) and not _SENDER_TOO.search(cond):
            yield src.found("own-sol-txorigin", m.start())


# --- a call whose failure is ignored -------------------------------------------------------------
# https://docs.soliditylang.org/en/latest/security-considerations.html#sending-and-receiving-ether
# (send and the low-level calls return false instead of reverting).

_LOW_CALL = re.compile(r"\.\s*(?:call|send|delegatecall|staticcall)\b(?=\s*[({.])")
_KEPT = re.compile(r"\(\s*bool\s+(\w+)\s*,|\bbool\s+(\w+)\s*=|\(\s*bool\s+(\w+)\s*\)\s*=")


def _unchecked(src: Source, con: Contracts) -> Iterator[Found]:
    for fn in con.fns:
        a, b = fn.body
        for m in _LOW_CALL.finditer(src.bare, a, b):
            start = _stmt_start(con.code, m.start(), a)
            if start > a and con.code[start - 1] in "([":
                continue  # handed to require(...), if (...) or another call
            before = con.code[start : m.start()].strip()
            receiver = re.sub(r"\([^()]*\)|\[[^\[\]]*\]", "", before)
            if not re.search(r"=|\b(?:require|assert|if|return|while|emit)\b", receiver):
                yield src.found("own-sol-unchecked-call", m.start())
                continue
            kept = _KEPT.match(before)
            name = kept and next(g for g in kept.groups() if g)
            if name:
                end = _stmt_end(con.code, m.start(), b)
                if not re.search(rf"\b{re.escape(name)}\b", con.code[end:b]):
                    yield src.found("own-sol-unchecked-call", m.start())


# --- delegatecall to an address the caller hands in ----------------------------------------------
# https://docs.soliditylang.org/en/latest/introduction-to-smart-contracts.html#delegatecall-and-
# libraries (the code at the target runs with this contract's storage and balance).

_DELEGATE = re.compile(
    r"(?<![\w.])(?:address\s*\(\s*)?(?P<target>[A-Za-z_]\w*)\s*\)?\s*\.\s*delegatecall\b"
)


def _delegatecall(src: Source, con: Contracts) -> Iterator[Found]:
    for fn in con.fns:
        if not fn.open_to_all or _guarded(con, fn):
            continue
        for m in _DELEGATE.finditer(src.bare, *fn.body):
            if (at := fn.params.get(m.group("target"))) is not None:
                yield src.found("own-sol-delegatecall", m.start(), src.line(at))


# --- what anyone may call: selfdestruct, a new owner, a payment to an address they name ----------
# https://docs.soliditylang.org/en/latest/introduction-to-smart-contracts.html#deactivate-and-
# self-destruct and the docs' "Restricting Access" example (modifier onlyBy).

_SELFDESTRUCT = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_OWNER_NAME = re.compile(
    r"(?i)^_?(?:owner|admin|administrator|governance|governor|controller|operator|minter"
    r"|authority|ceo|manager|superuser|root)s?$"
)
# A payment: to.transfer(amount), to.send(amount), to.call{value: x}(""), and a token's
# transfer(to, amount).
_PAY = re.compile(
    r"(?<![\w.])(?:payable\s*\(\s*|address\s*\(\s*)*(?P<to>[A-Za-z_]\w*)\s*\)*\s*\.\s*"
    r"(?:transfer|send|call\s*\{[^{}]*\bvalue\s*:[^{}]*\}|call\s*\.\s*value)\s*\("
)
_TOKEN_PAY = re.compile(r"\.\s*(?:transfer|safeTransfer)\s*\(\s*(?P<to>[A-Za-z_]\w*)\s*,")


def _open(src: Source, con: Contracts) -> Iterator[Found]:
    for fn in con.fns:
        if not fn.open_to_all or not fn.changes_state or fn.name == fn.contract:
            continue  # a constructor written as a function named like the contract (before 0.5)
        if _guarded(con, fn):
            continue
        a, b = fn.body
        for m in _SELFDESTRUCT.finditer(src.bare, a, b):
            yield src.found("own-sol-selfdestruct", m.start())
        for w in _WRITE.finditer(con.code, a, b):
            name = w.group("name")
            if name in con.state and _OWNER_NAME.match(name) and w.group("op") == "=":
                yield src.found("own-sol-unprotected", w.start())
        for rx in (_PAY, _TOKEN_PAY):
            for m in rx.finditer(src.bare, a, b):
                at = fn.params.get(m.group("to"))
                end = _stmt_end(con.code, m.start(), b)
                sent = re.sub(r"\s", "", con.code[m.start() : end])
                if at is not None and "msg.value" not in sent:
                    yield src.found("own-sol-unprotected", m.start(), src.line(at))


# --- block values as a random number -------------------------------------------------------------
# https://docs.soliditylang.org/en/latest/units-and-global-variables.html#block-and-transaction-
# properties ("do not rely on block.timestamp or blockhash as a source of randomness").

_BLOCK_VALUE = re.compile(
    r"\bblock\s*\.\s*(?:timestamp|difficulty|prevrandao|number|coinbase)\b|\bblockhash\s*\(|\bnow\b"
)
_HASH = re.compile(r"\b(?:keccak256|sha3|sha256)\s*\(")
_CHANCE_WORDS = frozenset(
    {
        *("rand", "random", "randomness", "seed", "lucky", "winner", "winners", "lottery"),
        *("dice", "roll", "flip", "coinflip", "raffle", "jackpot", "guess", "pick", "draw"),
        *("spin", "chance", "gamble", "bet"),
    }
)
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_MIXED = re.compile(r"[*/+^]|\buint\d*\s*\(|\bbytes32\s*\(")  # worked into a number
_COMPARES = re.compile(r"[<>]|==|!=|\b(?:require|assert|if|while)\b")


def _chancy(text: str) -> bool:
    """Some name in the text is about chance (pickWinner, random_seed, roll), word by word, so
    withdraw and payroll are not."""
    return any(w.lower() in _CHANCE_WORDS for w in _WORD.findall(text))


def _random(src: Source, con: Contracts) -> Iterator[Found]:
    for fn in con.fns:
        a, b = fn.body
        named = _chancy(fn.name)
        for m in _HASH.finditer(src.bare, a, b):
            close = close_of(src.bare, m.end() - 1)
            if close < 0 or not _BLOCK_VALUE.search(src.bare, m.end(), close):
                continue
            s, e = _stmt_start(con.code, m.start(), a), _stmt_end(con.code, close, b)
            stmt = con.code[s:e]
            if named or "%" in stmt or _chancy(stmt):
                yield src.found("own-sol-random", m.start())
        for m in _BLOCK_VALUE.finditer(src.bare, a, b):
            end = close_of(src.bare, m.end() - 1) + 1 if m.group(0).endswith("(") else m.end()
            if not re.match(r"[\s)]*%", src.bare[end : end + 20]):
                # In a function about chance (random, roll...), a block value worked into a
                # number is the chance itself; a deadline check (require(now > end)) is not.
                stmt = src.window(src.line(m.start()), 0, 0)
                if named and _MIXED.search(stmt) and not _COMPARES.search(stmt):
                    yield src.found("own-sol-random", m.start())
                continue
            # A timestamp or block number % n also counts time (every n blocks): only when the
            # function or the statement is about chance.
            s, e = _stmt_start(con.code, m.start(), a), _stmt_end(con.code, end, b)
            chance = named or _chancy(con.code[s:e])
            if chance or re.search(r"blockhash|difficulty|prevrandao", m.group(0)):
                yield src.found("own-sol-random", m.start())


# --- arithmetic that wraps around before Solidity 0.8 --------------------------------------------
# https://docs.soliditylang.org/en/latest/080-breaking-changes.html ("arithmetic operations
# revert on underflow and overflow") and .../control-structures.html#checked-or-unchecked-arithmetic

_PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]+);")
_VERSION = re.compile(r"(\d+)\.(\d+)")
_SAFE_MATH = re.compile(r"\busing\s+SafeMath\b|\bSafeMath\s*\.")
# a * b where either may be what the caller handed in; uint256(a) * b too.
_PRODUCT = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\)?\s*\*\s*([A-Za-z_]\w*)\b(?!\s*\()")


def _old_compiler(bare: str) -> bool:
    """Every compiler the file's pragma allows is older than 0.8."""
    pragmas = _PRAGMA.findall(bare)
    if not pragmas:
        return False
    for spec in pragmas:
        versions = [(int(a), int(b)) for a, b in _VERSION.findall(spec)]
        open_ended = ">" in spec and "<" not in spec
        if not versions or open_ended or any(v >= (0, 8) for v in versions):
            return False
    return True


def _checked(code: str, a: int, at: int, name: str) -> bool:
    """A require, assert or if above the place, in the function, compares the name."""
    n = re.escape(name)
    compared = rf"(?:\b{n}\b[^;{{]*[<>]|[<>][^;{{]*\b{n}\b)"
    return bool(re.search(rf"\b(?:require|assert|if)\s*\([^;{{]*{compared}", code[a:at]))


def _clamped(con: Contracts, a: int, w: re.Match[str], rhs: str) -> bool:
    """What is taken off was first held to the entry itself:
    `amount = asked > fees.token0 ? fees.token0 : asked;` before `fees.token0 -= amount`."""
    entry = re.sub(r"\s", "", con.code[w.start() : w.start("op")])
    for n in set(_IDENT.findall(rhs)):
        for s in re.finditer(rf"\b{re.escape(n)}\s*=(?!=)([^;]*)", con.code[a : w.start()]):
            value = s.group(1)
            if "?" in value and re.search(r"[<>]", value) and entry in re.sub(r"\s", "", value):
                return True
    return False


def _overflow(src: Source, con: Contracts) -> Iterator[Found]:
    if not _old_compiler(src.bare) or _SAFE_MATH.search(src.bare):
        return
    for fn in con.fns:
        if not fn.changes_state or fn.kind in ("modifier", "constructor"):
            continue
        a, b = fn.body
        for w in _WRITE.finditer(con.code, a, b):
            name, op = w.group("name"), w.group("op")
            if name not in con.state or op not in ("-=", "+=", "*="):
                continue
            end = _stmt_end(con.code, w.end(), b)
            rhs = con.code[w.end() : end]
            given = [p for p in fn.params if re.search(rf"\b{re.escape(p)}\b", rhs)]
            if op == "-=" and (_checked(con.code, a, w.start(), name) or _clamped(con, a, w, rhs)):
                continue
            # A sum only overflows in practice when the caller picks what is added to their own
            # entry (a lock time pushed past the top); a token's sum is held down by its supply.
            own_entry = re.search(r"\[\s*msg\s*\.\s*sender\s*\]", con.code[w.start() : w.end()])
            if op == "+=" and (
                not given
                or not own_entry
                or any(_checked(con.code, a, w.start(), p) for p in given)
            ):
                continue
            yield src.found("own-sol-overflow", w.start())
        for m in _PRODUCT.finditer(con.code[a:b]):
            if {m.group(1), m.group(2)} & set(fn.params):
                yield src.found("own-sol-overflow", a + m.start())


_RULES = (_reentrancy, _tx_origin, _unchecked, _delegatecall, _open, _random, _overflow)


def _check(rule: Callable[[Source, Contracts], Iterator[Found]]) -> Check:
    """The rule, on the contracts' own code only, reading each file's contracts once."""

    def run(src: Source) -> Iterable[Found]:
        if _SKIPPED.search(src.rel):
            return ()
        con = getattr(src, "_solidity", None)
        if con is None:
            con = _read(src)
            src._solidity = con  # type: ignore[attr-defined]
        return islice(rule(src, con), MAX_PLACES)

    return run


MODULE = Module(
    checks={"solidity": tuple(_check(r) for r in _RULES)},
    words={"solidity": r"\b(?:contract|library)\b"},
)
