"""The api container installs no worker extras, so importing the api must not pull in a worker-only
package (psutil, playwright, locust...). A top-level `import psutil` reached through
worker.jobs.speed once crash-looped the api on startup while every test still passed.
Uses: subprocess, tomllib, pyproject.toml, app.main. Used by: pytest.
"""

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Import names of the worker extras where they differ from the package name.
IMPORT_NAMES = {
    "tree-sitter": "tree_sitter",
    "tree-sitter-javascript": "tree_sitter_javascript",
}


def _worker_only_modules() -> list[str]:
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    names = []
    for spec in deps["worker"]:
        name = spec.split("==")[0].split(">=")[0].split("[")[0].strip()
        names.append(IMPORT_NAMES.get(name, name.replace("-", "_")))
    return names


def test_api_imports_without_worker_extras() -> None:
    modules = _worker_only_modules()
    # A fresh interpreter, so modules the test session already imported don't hide anything.
    code = (
        "import sys\n"
        f"sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'api')!r}]\n"
        "import app.main  # noqa: F401\n"
        f"loaded = sorted(m for m in {modules!r} if m in sys.modules)\n"
        "print(','.join(loaded))\n"
    )
    out = subprocess.run(  # noqa: S603  # our own interpreter and code, no outside input
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, check=False
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == "", f"the api imports worker-only packages: {out.stdout.strip()}"
