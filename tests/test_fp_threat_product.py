"""An exploited-list product name ("Microsoft Windows", "Google Brotli") is matched against OS
packages and what was detected on the live site, never against a library from the repo's lockfile.

Uses: worker.jobs.threats.match. Used by: pytest.
"""

from worker.jobs.threats.inventory import APP_FRONTEND, APP_SBOM, OS, SERVER_PACKAGE
from worker.jobs.threats.match import Row, Stack


def _row(source: str, eco: str, name: str) -> Row:
    return Row(source, 1, eco, name, "1.0.0", "shipped")


def test_library_names_do_not_match_product_names() -> None:
    stack = Stack(
        [
            _row(APP_SBOM, "crates.io", "windows"),
            _row(APP_SBOM, "npm", "brotli"),
            _row(APP_SBOM, "PyPI", "brotli"),
            _row(SERVER_PACKAGE, "Debian:12", "libbrotli1"),
            _row(SERVER_PACKAGE, "Debian:12", "openssh-server"),
            _row(OS, OS, "debian"),
            _row(APP_FRONTEND, "npm", "jquery"),
        ]
    )
    assert stack.product("Windows") == []
    assert stack.product("Brotli") == []
    assert [r.name for r in stack.product("jQuery")] == ["jquery"]  # seen on the live site
    # Still found by package name, which is how advisories name them.
    assert [r.name for r in stack.named("npm", "brotli")] == ["brotli"]
    assert [r.name for r in stack.named("crates.io", "windows")] == ["windows"]
