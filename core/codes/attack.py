"""The MITRE ATT&CK Enterprise techniques SecFlash names: the ones SF codes are labelled with
(`Code.attack`) and the ones on Monitoring's coverage map. Only the IDs and names we use are kept
here, not MITRE's 55 MB data file; core.codes.attack_check compares this table with that file. A
label says which technique a finding would serve or shows signs of; it is not proof of an attack.
Uses: nothing. Used by: core.codes (export, attack_check), app.services.detections, tests.

ATT&CK is a registered trademark of The MITRE Corporation. (c) The MITRE Corporation; used under
MITRE's ATT&CK terms of use (NOTICE.md has the notice).
"""

from dataclasses import dataclass

# The release every ID and name below was checked against (2026-11-10).
ATTACK_VERSION = "20.1"
ATTACK_TITLE = "MITRE ATT&CK"

TECHNIQUES: dict[str, str] = {
    "T1014": "Rootkit",
    "T1021": "Remote Services",
    "T1037.004": "RC Scripts",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1053": "Scheduled Task/Job",
    "T1053.003": "Cron",
    "T1053.006": "Systemd Timers",
    "T1068": "Exploitation for Privilege Escalation",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1078.003": "Local Accounts",
    "T1098": "Account Manipulation",
    "T1098.004": "SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1110.004": "Credential Stuffing",
    "T1133": "External Remote Services",
    "T1136.001": "Local Account",
    "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application",
    "T1195": "Supply Chain Compromise",
    "T1195.001": "Compromise Software Dependencies and Development Tools",
    "T1213.006": "Databases",
    "T1486": "Data Encrypted for Impact",
    "T1489": "Service Stop",
    "T1491.002": "External Defacement",
    "T1496.001": "Compute Hijacking",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1505.003": "Web Shell",
    "T1530": "Data from Cloud Storage",
    "T1543.002": "Systemd Service",
    "T1548.003": "Sudo and Sudo Caching",
    "T1552": "Unsecured Credentials",
    "T1552.001": "Credentials In Files",
    "T1554": "Compromise Host Software Binary",
    "T1556.003": "Pluggable Authentication Modules",
    "T1557": "Adversary-in-the-Middle",
    "T1567": "Exfiltration Over Web Service",
    "T1571": "Non-Standard Port",
    "T1574.006": "Dynamic Linker Hijacking",
    "T1578": "Modify Cloud Compute Infrastructure",
    "T1580": "Cloud Infrastructure Discovery",
    "T1583.001": "Domains",
    "T1584.001": "Domains",
    "T1595": "Active Scanning",
    "T1596": "Search Open Technical Databases",
    "T1600": "Weaken Encryption",
    "T1609": "Container Administration Command",
    "T1610": "Deploy Container",
    "T1611": "Escape to Host",
    "T1612": "Build Image on Host",
    "T1659": "Content Injection",
    "T1677": "Poisoned Pipeline Execution",
    "T1685": "Disable or Modify Tools",
    "T1686": "Disable or Modify System Firewall",
    "T1689": "Downgrade Attack",
    "T1690": "Prevent Command History Logging",
}


@dataclass(frozen=True)
class Technique:
    id: str  # "T1098.004"
    name: str  # "SSH Authorized Keys"

    @property
    def url(self) -> str:
        """Its page on attack.mitre.org: a sub-technique lives under its parent."""
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"

    @property
    def label(self) -> str:
        return f"{self.id} {self.name}"


def technique(tid: str) -> Technique | None:
    name = TECHNIQUES.get(tid)
    return Technique(tid, name) if name else None
