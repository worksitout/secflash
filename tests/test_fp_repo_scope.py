"""Test and fixture files are skipped by file name, and an app holding the old default exclude list
is upgraded by migrations 0064 and 0073 (an edited list is left alone).

Uses: core.repo_scope, migrations 0064 and 0073. Used by: `pytest`.
"""

import importlib.util
from pathlib import Path

from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns, path_in_scope

DEFAULTS = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)


def test_test_files_are_excluded_by_name() -> None:
    for p in ("src/a.test.ts", "src/b.spec.js", "src/__mocks__/x.js", "web/__fixtures__/k.json"):
        assert not path_in_scope(p, [], DEFAULTS), p
    assert path_in_scope("src/latest.ts", [], DEFAULTS)


def test_migration_upgrades_only_the_old_default() -> None:
    f = Path(__file__).parent.parent / "api/migrations/versions/0064_repo_exclude_test_files.py"
    spec = importlib.util.spec_from_file_location("mig0064", f)
    assert spec and spec.loader
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.upgraded(mig.OLD + "\n") == mig.NEW
    assert mig.upgraded("node_modules\nmine") == "node_modules\nmine"


def test_spec_and_fixture_folders_and_test_files_of_other_languages_are_excluded() -> None:
    for p in (
        "spec/models/user_spec.rb",
        "app/spec/keys.pem",
        "fixture/token.json",
        "lib/signer_spec.rb",
        "pkg/auth/login_test.go",
        "test_support/login_test.exs",
    ):
        assert not path_in_scope(p, [], DEFAULTS), p
    # Names that only look alike stay in.
    for p in ("src/inspect.rb", "src/specs.ts", "config/fixtures.yml", "src/contest.py"):
        assert path_in_scope(p, [], DEFAULTS), p


def test_migration_0073_brings_the_current_default_to_apps_on_the_last_one() -> None:
    f = Path(__file__).parent.parent / "api/migrations/versions/0073_repo_exclude_spec_files.py"
    spec = importlib.util.spec_from_file_location("mig0073", f)
    assert spec and spec.loader
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.upgraded(mig.OLD + "\n") == mig.NEW == DEFAULT_REPO_EXCLUDE
    assert mig.upgraded("node_modules\nmine") == "node_modules\nmine"
