"""Whether a Tailscale policy file lets every device reach every port of every other device. Only
the plain allow-all forms count: an `acls` rule that accepts source "*" to destination "*:*", or a
`grants` rule from "*" to "*" with ip "*". Anything narrower, and a policy with neither section,
is not flagged. Pure: no network.

Syntax: https://tailscale.com/docs/reference/syntax/policy-file
Uses: the standard library. Used by: worker.jobs.cloud.tailscale.
"""

from typing import Any


def _has(values: Any, wanted: str) -> bool:
    return isinstance(values, list) and wanted in values


def _open_acl(rule: Any) -> bool:
    if not isinstance(rule, dict) or rule.get("action") != "accept":
        return False
    src = rule.get("src", rule.get("users"))
    dst = rule.get("dst", rule.get("ports"))
    return _has(src, "*") and _has(dst, "*:*")


def _open_grant(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    return _has(rule.get("src"), "*") and _has(rule.get("dst"), "*") and _has(rule.get("ip"), "*")


def allows_all(policy: Any) -> bool:
    if not isinstance(policy, dict):
        return False
    acls, grants = policy.get("acls"), policy.get("grants")
    open_acl = isinstance(acls, list) and any(_open_acl(r) for r in acls)
    return open_acl or (isinstance(grants, list) and any(_open_grant(r) for r in grants))
