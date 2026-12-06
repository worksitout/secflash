"""Nuclei results that only state a fact (tech detected, TLS version, DNS records) are data of the
check, not findings; anything with a real severity or another kind of template stays a finding.

Uses: worker.jobs.security.nuclei. Used by: `pytest`.
"""

import json

from worker.jobs.security.nuclei import parse_nuclei, split_facts


def _line(tid: str, severity: str, tags: list[str]) -> str:
    return json.dumps(
        {
            "template-id": tid,
            "matched-at": "https://x.example/",
            "info": {"name": tid, "severity": severity, "tags": tags},
            "extracted-results": ["TLSv1.3"],
        }
    )


def test_info_facts_go_to_data_and_the_rest_stays_a_finding() -> None:
    lines = [
        _line("tls-version", "info", ["ssl", "tls"]),
        _line("dns-records", "info", ["dns"]),
        _line("tech-detect", "info", ["tech"]),
        _line("weak-cipher", "low", ["ssl"]),  # low is a real notice: stays
        _line("git-config", "info", ["exposure"]),  # not a fact template: stays
        _line("exposed-panel", "medium", ["tech", "exposure"]),
    ]
    keep, facts = split_facts(parse_nuclei(lines))
    assert sorted(f.check_id for f in keep) == [
        "nuclei.exposed-panel",
        "nuclei.git-config",
        "nuclei.weak-cipher",
    ]
    assert sorted(f["template"] for f in facts) == ["dns-records", "tech-detect", "tls-version"]
    assert facts[0]["location"] == "https://x.example/"
