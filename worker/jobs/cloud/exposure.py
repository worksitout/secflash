"""Exposure checks the providers share: a load balancer that answers plain HTTP without sending
visitors to HTTPS, and a public IP that's kept but assigned to nothing. The caller passes each
check_id, so every provider keeps its own ids and codes.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (hetzner_exposure, digitalocean_exposure).
"""

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding


def plain_http(check_id: str, name: str, place: str, where: str) -> FindingIn:
    return finding(
        check_id,
        Severity.medium,
        f"Load balancer {name} answers plain HTTP",
        place,
        "It serves visitors over HTTP and doesn't send them on to HTTPS, so what they send and "
        "read can be seen or changed on the way.",
        f"Turn on the redirect from HTTP to HTTPS {where}.",
    )


def unused_ip(check_id: str, what: str, ip: str, place: str) -> FindingIn:
    return finding(
        check_id,
        Severity.info,
        f"{what} {ip} isn't assigned to anything",
        place,
        "It's still yours and still billed. DNS records or firewall rules that name it point "
        "at nothing, and at someone else's machine once you release it.",
        "Assign it, or release it after removing it from your DNS records and firewall rules.",
        {"ip": ip},
    )
