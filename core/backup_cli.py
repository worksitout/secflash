"""Opens a .sfbk backup file for infra/backup/restore-file.sh. Standard input is the backup
password on the first line, then the file. `dump` writes the database dump to standard output
(exit 0 only when the whole file opened); `keys` lists the .env values saved in the file by name
and whether each is the one this container runs with, and prints the values only with --show.
A wrong password or a damaged file exits 2 with one plain line. Needs no database.

Uses: core.backup_format. Used by: infra/backup/restore-file.sh (run in the api container).
"""

import os
import sys

from core.backup_format import BackupError, open_backup

USAGE = "usage: python -m core.backup_cli dump | keys [--show]   (stdin: password line, then file)"


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("dump", "keys"):
        print(USAGE, file=sys.stderr)
        return 64
    src = sys.stdin.buffer
    password = src.readline().rstrip(b"\r\n").decode("utf-8", errors="replace")
    try:
        meta, dump = open_backup(src, password)
        if argv[0] == "dump":
            out = sys.stdout.buffer
            for piece in dump:
                out.write(piece)
            out.flush()
            return 0
        saved = meta.get("env")
        for name, value in sorted(saved.items() if isinstance(saved, dict) else []):
            same = os.environ.get(str(name), "") == str(value)
            print(f"{name}: {'same as this install' if same else 'DIFFERENT from this install'}")
            if "--show" in argv[1:]:
                print(f"{name}={value}")
        while src.read(1024 * 1024):  # so the sender isn't cut off mid-file
            pass
        return 0
    except BackupError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
