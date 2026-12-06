"""Runs picklescan on a list of model files and prints one JSON line per file: the functions a
pickle in it would import when loaded, each with picklescan's verdict (innocuous, suspicious,
dangerous), and whether a file could not be read. picklescan reads the pickle's instructions
without running them; nothing in the files is loaded or run.
Uses: picklescan (its own venv, /opt/picklescan). Used by: worker/jobs/code_models.py
(/opt/picklescan/bin/python -I scan_models.py <list.json>).
"""

import json
import logging
import sys

from picklescan.scanner import scan_file_path

MAX_NAME = 120  # characters of a module or function name kept


def main(listing: str) -> None:
    logging.disable(logging.CRITICAL)  # picklescan logs each import it finds
    with open(listing, encoding="utf-8") as f:
        files = json.load(f)
    for path in files:
        try:
            result = scan_file_path(path)
            found = [
                [g.module[:MAX_NAME], g.name[:MAX_NAME], g.safety.value] for g in result.globals
            ]
            row = {"file": path, "globals": found, "error": bool(result.scan_err)}
        except Exception as exc:  # noqa: BLE001 (one unreadable file never stops the rest)
            row = {"file": path, "globals": [], "error": True, "why": type(exc).__name__}
        print(json.dumps(row), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
