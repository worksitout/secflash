"""Tests for reading a repo's YAML and big lockfiles inside the worker: the C loader is used when
PyYAML has it and gives what yaml.safe_load gives, a file nested thousands of levels deep is
refused as a YAML error with either loader (the C loader alone would take the process down), and
a pnpm-lock.yaml, poetry.lock or uv.lock over its size cap says nothing about dev-only packages.

Uses: worker.jobs (yaml_load, code_dev_only, code_dev_only_js, cloud_setup.compose).
Used by: pytest.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

from worker.jobs import code_dev_only, code_dev_only_js, yaml_load
from worker.jobs.cloud_setup import compose
from worker.jobs.code_dev_only import dev_packages

PNPM_LOCK = """lockfileVersion: '6.0'
packages:
  /express@4.18.0:
    dev: false
    resolution: {integrity: sha512-aa, tarball: 'https://r.example/e.tgz'}
  /vitest@1.3.1:
    dev: true
    engines: {node: '>=18'}
"""
POETRY_LOCK = """[[package]]
name = "flask"
version = "3.0.0"
category = "main"

[[package]]
name = "pytest"
version = "8.0.0"
category = "dev"
"""
DEEP = {
    "flow": "[" * 5000 + "]" * 5000,
    "unclosed flow": "{a: " * 5000,
    "sequences": "- " * 5000 + "x",
    "block": "".join(" " * i + "a:\n" for i in range(1000)),
}


@pytest.fixture(params=["c", "pure"])
def loader(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Both ways the file can be read: with libyaml, and on an install without it."""
    kind = str(request.param)
    if kind == "c" and yaml_load._C_LOADER is None:
        pytest.skip("PyYAML was built without libyaml")
    if kind == "pure":
        monkeypatch.setattr(yaml_load, "_C_LOADER", None)
    return kind


def test_it_reads_what_safe_load_reads(loader: str) -> None:
    for text in (PNPM_LOCK, "a: [1, 2.5, true, null, 2026-11-16]\nb: &x {c: d}\ne: *x\n", ""):
        assert yaml_load.safe_load(text) == yaml.safe_load(text)
    with pytest.raises(yaml.YAMLError):
        yaml_load.safe_load("a: [1, 2")
    with pytest.raises(yaml.YAMLError):
        yaml_load.safe_load("!!python/object/apply:os.system ['echo no']")  # still the safe loader


def test_the_c_loader_is_used_when_pyyaml_has_it(monkeypatch: pytest.MonkeyPatch) -> None:
    assert yaml_load._C_LOADER is getattr(yaml, "CSafeLoader", None)
    if yaml_load._C_LOADER is None:
        pytest.skip("PyYAML was built without libyaml")

    def slow(*a: Any, **kw: Any) -> Any:
        raise AssertionError("the pure-Python loader was used")

    monkeypatch.setattr(yaml, "safe_load", slow)
    assert yaml_load.safe_load(PNPM_LOCK)["packages"]["/vitest@1.3.1"]["dev"] is True


@pytest.mark.parametrize("shape", sorted(DEEP))
def test_a_file_nested_too_deep_is_refused_not_fatal(loader: str, shape: str) -> None:
    with pytest.raises(yaml.YAMLError):
        yaml_load.safe_load(DEEP[shape])
    assert compose.load(DEEP[shape]) is None


def test_a_deep_or_oversized_pnpm_lock_says_nothing(
    loader: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(PNPM_LOCK, encoding="utf-8")
    assert dev_packages(tmp_path) == {("npm", "vitest", "1.3.1")}
    lock.write_text(DEEP["flow"], encoding="utf-8")
    assert dev_packages(tmp_path) == set()
    lock.write_text(PNPM_LOCK, encoding="utf-8")
    assert code_dev_only_js.MAX_PNPM_BYTES <= 10_000_000
    monkeypatch.setattr(code_dev_only_js, "MAX_PNPM_BYTES", len(PNPM_LOCK) - 1)
    assert dev_packages(tmp_path) == set()


def test_an_oversized_toml_lock_says_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "poetry.lock").write_text(POETRY_LOCK, encoding="utf-8")
    assert dev_packages(tmp_path) == {("PyPI", "pytest", "8.0.0")}
    assert code_dev_only.MAX_TOML_BYTES <= 10_000_000
    monkeypatch.setattr(code_dev_only, "MAX_TOML_BYTES", len(POETRY_LOCK) - 1)
    assert dev_packages(tmp_path) == set()
