"""The rules for Solidity, VB.NET, F#, Clojure and Apex as the code pattern scan files them: our own
line rules (own_solidity.py, own_vbfs.py, own_apex.py) and the Opengrep rules that follow request
data through VB.NET, Clojure and Apex (infra/code-patterns/opengrep/vb-*, clj-*, apex-*.yaml).
Solidity has categories and codes of its own (SF-SEC-770 to 773, core/codes/repo_platform_code.py).
Severity for contracts: SecFlash has no level between medium and critical, and a pattern is medium
at most (rating.py raises only traced paths into SQL, a shell, code run or a template). So every
contract rule is medium, and delegatecall to an address a function's caller hands in, being code
run from outside with a traced path (parameter to call), rises to critical in shipped code. The
rest (money sent before the records change, functions anyone can call that pay out, change the
owner or destroy the contract) stay medium and are listed first in their file by the traced flow
a payment to a caller-named address keeps.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules, .rules_own.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM, INFO = Severity.medium, Severity.info

_VRF_FIX = (
    "On a blockchain every block value is known to the miner or validator and to any contract "
    "in the same block: take chance from a verifiable random source (Chainlink VRF) or a "
    "commit-and-reveal scheme instead."
)

SOL_OWN: dict[str, Rule] = {
    "own-sol-reentrancy": Rule(
        "reentrancy",
        MEDIUM,
        "Money sent with a low-level call before the contract's records change",
    ),
    "own-sol-txorigin": Rule(
        "contract_access",
        MEDIUM,
        "tx.origin used to decide who may call",
        "Compare msg.sender instead: tx.origin is the wallet that started the transaction, "
        "even when it went through someone else's contract.",
    ),
    "own-sol-unchecked-call": Rule(
        "unchecked_call", MEDIUM, "Low-level call or send whose failure is ignored"
    ),
    "own-sol-delegatecall": Rule(
        "exec",
        MEDIUM,
        "Contract runs the code at an address the caller hands in (delegatecall)",
        "Delegate only to an address the contract itself stores and only its owner can change; "
        "never to one a caller passes in.",
    ),
    "own-sol-selfdestruct": Rule(
        "contract_access", MEDIUM, "Anyone can destroy the contract (selfdestruct, no caller check)"
    ),
    "own-sol-unprotected": Rule(
        "contract_access",
        MEDIUM,
        "Function anyone can call changes the owner or pays an address the caller names",
    ),
    "own-sol-random": Rule(
        "random", MEDIUM, "Block values (timestamp, blockhash) used as a random number", _VRF_FIX
    ),
    "own-sol-overflow": Rule(
        "overflow", MEDIUM, "Sum on money or counts that can wrap around (before Solidity 0.8)"
    ),
}

_TLS = "Certificate check replaced by one that accepts any"
_LOADER = "Loader that can build any object (BinaryFormatter and its kin, TypeNameHandling)"
_PWHASH = "MD5 or SHA-1 used on a password"
_CIPHER = "DES, RC2 or Triple DES encryption, or ECB mode"

# VB.NET and F# (own_vbfs.py): the switches, as the C# rules have them (own-cs-*). Opengrep
# follows VB's request data (sf-vb-*); F#'s is followed by the line rules themselves.
NET_OWN: dict[str, Rule] = {
    **{
        f"own-{lang}-{kind}": rule
        for lang in ("vb", "fs")
        for kind, rule in {
            "tls-off": Rule("tls", MEDIUM, _TLS),
            "deserialize": Rule("exec", MEDIUM, _LOADER),
            "pwhash": Rule("crypto", MEDIUM, _PWHASH),
            "weak-cipher": Rule("crypto", MEDIUM, _CIPHER),
        }.items()
    },
}

# F#: Opengrep has no F# parser, so the line rules follow its request data themselves.
FS_OWN: dict[str, Rule] = {
    "own-fs-sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "own-fs-shell": Rule("shell", MEDIUM, "Request data followed into a command that is started"),
    "own-fs-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "own-fs-xss": Rule("xss", MEDIUM, "Request data followed into HTML sent without escaping"),
}

# Apex (own_apex.py): sharing and permission checks have their own code (SF-SEC-774); a key in
# the code files with the other passwords and keys (SF-SEC-709).
APEX_OWN: dict[str, Rule] = {
    "own-apex-sharing": Rule(
        "sharing", MEDIUM, "Class that answers requests runs without sharing and reads records"
    ),
    "own-apex-crud": Rule(
        "sharing",
        MEDIUM,
        "Records read or changed for a request with no object or field permission check",
    ),
    "own-apex-secret": Rule(
        "password",
        MEDIUM,
        "Key, token or password written into an Apex class",
        "Keep the endpoint and its key in a Named Credential, and replace the key: anyone who "
        "can read the code or the org's metadata has it.",
    ),
    "own-apex-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-apex-sql": Rule(
        "sql", MEDIUM, "Text a Visualforce page's form sets pasted into SOQL or SOSL"
    ),
    "own-apex-random": Rule(
        "random",
        MEDIUM,
        "Guessable number (Math.random, the clock) used to make a token, a password or a key",
        "In Apex, make it with Crypto.getRandomLong, Crypto.getRandomInteger or "
        "Crypto.generateAesKey.",
    ),
    "own-apex-log-secret": Rule(
        "other",
        MEDIUM,
        "Password, token or session id written to the debug log (System.debug)",
        "Leave secrets out of System.debug: debug logs are kept and read by admins and support. "
        "Log that the step ran, or a masked value.",
    ),
    # Visualforce pages and components (own_visualforce.py).
    "own-apex-vf-xss": Rule(
        "xss", MEDIUM, "Page parameter printed into a Visualforce page without escaping"
    ),
    "own-apex-vf-xss-value": Rule(
        "xss", INFO, "A controller's value printed into a Visualforce page without escaping"
    ),
    "own-apex-vf-csrf": Rule(
        "csrf",
        MEDIUM,
        "Page action changes records as soon as the page opens (a plain link can trigger it)",
        "Change records from a button the user presses (a form posts with Salesforce's CSRF "
        "token), not from the page's action attribute or its controller's constructor.",
    ),
}

MORE_OWN: dict[str, Rule] = {**SOL_OWN, **NET_OWN, **FS_OWN, **APEX_OWN}

# Opengrep flows, filed under the same categories as the older languages' (sf-rb-*), so a finding
# gets the same code, fix and confidence whatever the language.
_FLOWS: dict[str, Rule] = {
    "sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "code": Rule("exec", MEDIUM, "Request data followed into a call that runs it as code"),
    "path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "redirect": Rule("redirect", MEDIUM, "Request data followed into the address of a redirect"),
}
# VB.NET (ASP.NET MVC, Web API, Web Forms): SQL, commands, file paths, page output, redirects.
VB_FLOWS = ("sql", "shell", "path", "xss", "redirect")

# Clojure (Ring, Compojure): SQL, commands, code read or run from text, file paths, raw HTML,
# redirects.
CLJ_FLOWS = ("sql", "shell", "code", "path", "xss", "redirect")

MORE_FLOWS: dict[str, Rule] = {
    **{f"sf-vb-{flow}": _FLOWS[flow] for flow in VB_FLOWS},
    **{f"sf-clj-{flow}": _FLOWS[flow] for flow in CLJ_FLOWS},
    # Apex: SOQL and SOSL text, and the page a visitor is sent to.
    "sf-apex-sql": Rule(
        "sql", MEDIUM, "Request data followed into the text of a SOQL or SOSL query"
    ),
    "sf-apex-redirect": _FLOWS["redirect"],
}
