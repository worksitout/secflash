"""The repo scan's service catalogue: every service we can spot in a repo, in the order the page
shows them. The entries are in services_stack.py and services_tools.py.

Uses: core.repo_scan (services_stack, services_tools, signals). Used by: core.repo_scan.detect,
app.services.repo_scan, tests.
"""

from core.repo_scan.services_stack import STACK
from core.repo_scan.services_tools import TOOLS
from core.repo_scan.signals import CATEGORIES, Service, Signals

__all__ = ["CATEGORIES", "SERVICES", "Service", "Signals"]

SERVICES: tuple[Service, ...] = (*STACK, *TOOLS)
