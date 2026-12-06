"""Entry point for `python -m oneshot`.

Uses: oneshot.cli. Used by: infra/docker/oneshot.Dockerfile (the image's entrypoint).
"""

import sys

from oneshot.cli import entry

sys.exit(entry())
