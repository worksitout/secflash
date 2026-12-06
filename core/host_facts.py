"""Facts about a host, not issues: Nuclei's info-level "detect" templates (TLS version, SPF, MX, NS
and TXT records, DMARC, the certificate's issuer and names, the tech in use) report what is there,
not something to fix. They keep their code (SF-SEC-307, Nuclei template matched) and stay findings,
but the report shows them in one "What we saw about the host" row, they are left out of New / Came
back / Fixed and of the scores and open counts. Nuclei's http-missing-security-headers repeats our
own headers check, so it is left out the same way (and no longer run, see worker.jobs.security.
exposed). The rule uses only the check_id and severity, so the score, the counts and the report
always agree.

Uses: nothing. Used by: app.services (report_rows, reports, summary, tile_basis),
worker.jobs.security.exposed, tests.
"""

import re

NUCLEI = "nuclei."
# Nuclei templates that repeat one of our own checks.
DUPLICATES = frozenset({"nuclei.http-missing-security-headers"})
# Discovery templates whose names don't say "detect".
_FACT_IDS = frozenset(
    {
        "tls-version",
        "ssl-issuer",
        "ssl-dns-names",
        "dns-names",
        "tech-detect",
        "cname-service",
        "caa-fingerprint",
        "dns-waf-detect",
    }
)
_FACT_NAME = re.compile(r"(?:^|-)(?:detect|detection|fingerprint|fingerprinting|discovery)(?:-|$)")


def is_duplicate(check_id: str) -> bool:
    """A Nuclei result our own checks already report (left out of the report and the scores)."""
    return check_id in DUPLICATES


def is_host_fact(check_id: str, severity: str) -> bool:
    """An info-level Nuclei "detect" result: a fact about the host, not an issue."""
    if not check_id.startswith(NUCLEI) or severity != "info" or is_duplicate(check_id):
        return False
    template = check_id.removeprefix(NUCLEI)
    return template in _FACT_IDS or bool(_FACT_NAME.search(template))


def is_issue(check_id: str, severity: str) -> bool:
    """Counts as an issue: scored, counted, listed as new or fixed."""
    return not is_host_fact(check_id, severity) and not is_duplicate(check_id)
