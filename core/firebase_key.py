"""A Google service account key file, as pasted on the Firebase card: the three parts SecFlash
uses (project id, account address, private key), or a plain reason it can't be one. The project id
goes into request paths, so it has to look like one. Pure: no network. Messages never repeat any
part of the key.

Uses: the standard library. Used by: app.services.settings, worker.jobs.cloud.firebase.
"""

import json
import re
from dataclasses import dataclass

PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
ACCOUNT = re.compile(r"[a-z0-9-]+@[a-z0-9.-]+\.gserviceaccount\.com")
NOT_A_KEY = (
    "That isn't a service account key. Paste the whole JSON file Google gave you, from { to }."
)


class KeyInvalid(ValueError):
    """The pasted text isn't a usable service account key; the message says what to paste."""


@dataclass(frozen=True)
class ServiceAccount:
    project_id: str
    client_email: str
    private_key: str


def parse(text: str) -> ServiceAccount:
    try:
        key = json.loads(text)
    except ValueError as exc:
        raise KeyInvalid(NOT_A_KEY) from exc
    if not isinstance(key, dict) or key.get("type") != "service_account":
        raise KeyInvalid(NOT_A_KEY)
    project, email, private = (
        str(key.get(part) or "") for part in ("project_id", "client_email", "private_key")
    )
    if not PROJECT_ID.fullmatch(project) or not ACCOUNT.fullmatch(email) or not private:
        raise KeyInvalid(NOT_A_KEY)
    return ServiceAccount(project, email, private)
