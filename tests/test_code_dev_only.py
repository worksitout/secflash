"""Tests for reading which packages are development only, per lockfile format: Composer, Pipenv,
Poetry (three lockfile ages), uv, Bundler, Mix, yarn (classic and berry with workspaces), pnpm
(with the dev flag and lockfile 9), npm. A package a normal dependency also reaches is never dev
only, and the mark reaches the SBOM and the rating of a hole.
Uses: worker.jobs.code_dev_only, code_dev_only_js, code_licenses, code_deps, threats.inventory.
Used by: pytest.
"""

import json
from pathlib import Path

from core.findings import FindingIn, Severity
from worker.jobs import code_deps, code_dev_only, code_licenses
from worker.jobs.code_dev_only import dev_packages, gemfile_groups, mix_roots
from worker.jobs.threats import inventory


def _write(root: Path, files: dict[str, str | dict[str, object]]) -> None:
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        text = body if isinstance(body, str) else json.dumps(body)
        (root / rel).write_text(text, encoding="utf-8")


def _names(found: set[tuple[str, str, str]], ecosystem: str) -> set[str]:
    return {name for eco, name, _ in found if eco == ecosystem}


def test_composer_packages_dev(tmp_path: Path) -> None:
    lock = {
        "packages": [
            {"name": "acme/framework", "version": "v10.1.0"},
            {"name": "acme/both", "version": "2.0.0"},
        ],
        "packages-dev": [
            {"name": "Acme/Testing", "version": "v3.0.0"},
            {"name": "acme/both", "version": "2.0.0"},
        ],
    }
    _write(tmp_path, {"composer.lock": lock})
    assert dev_packages(tmp_path) == {("Packagist", "acme/testing", "v3.0.0")}


def test_pipfile_lock_develop(tmp_path: Path) -> None:
    lock = {
        "_meta": {"hash": {"sha256": "x"}},
        "default": {"requests": {"version": "==2.31.0"}, "six": {"version": "==1.16.0"}},
        "develop": {"pytest": {"version": "==8.0.0"}, "six": {"version": "==1.16.0"}},
    }
    _write(tmp_path, {"Pipfile.lock": lock})
    assert dev_packages(tmp_path) == {("PyPI", "pytest", "8.0.0")}


POETRY = """
[[package]]
name = "requests"
version = "2.31.0"
{requests}
[package.dependencies]
urllib3 = ">=1.21"

[[package]]
name = "urllib3"
version = "2.0.0"
{urllib3}

[[package]]
name = "pytest"
version = "8.0.0"
{pytest}
[package.dependencies]
pluggy = ">=1.0"
urllib3 = "*"

[[package]]
name = "Pluggy"
version = "1.4.0"
{pluggy}
"""
PYPROJECT = """
[tool.poetry.dependencies]
python = "^3.12"
requests = "^2.31"

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
"""
DEV_PY = {("PyPI", "pytest", "8.0.0"), ("PyPI", "pluggy", "1.4.0")}


def test_poetry_lock_of_each_age(tmp_path: Path) -> None:
    def lock(main: str, dev: str) -> str:
        return POETRY.format(requests=main, urllib3=main, pytest=dev, pluggy=dev)

    # Before 1.5: a category per package. Poetry 2: the groups per package.
    for main, dev in (
        ('category = "main"', 'category = "dev"'),
        ('groups = ["main", "dev"]', 'groups = ["dev"]'),
    ):
        _write(tmp_path, {"poetry.lock": lock(main, dev)})
        assert dev_packages(tmp_path) == DEV_PY
    # Between the two the lockfile is silent: pyproject.toml names the groups.
    _write(tmp_path, {"poetry.lock": lock("", ""), "pyproject.toml": PYPROJECT})
    assert dev_packages(tmp_path) == DEV_PY
    # Without the manifest nothing can be said.
    (tmp_path / "pyproject.toml").unlink()
    assert dev_packages(tmp_path) == set()


UV = """
version = 1

[[package]]
name = "shop"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[package.optional-dependencies]
pretty = [{ name = "rich" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "rich" }]

[[package]]
name = "requests"
version = "2.31.0"
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.0"

[[package]]
name = "rich"
version = "13.0.0"

[[package]]
name = "pytest"
version = "8.0.0"
dependencies = [{ name = "pluggy" }, { name = "urllib3" }]

[[package]]
name = "pluggy"
version = "1.4.0"
"""


def test_uv_lock_dev_groups(tmp_path: Path) -> None:
    _write(tmp_path, {"uv.lock": UV})
    # rich is also an extra of the project and urllib3 a dependency of requests: both ship.
    assert dev_packages(tmp_path) == DEV_PY


GEMFILE = """
source "https://rubygems.org"
ruby "3.3.0"

gem "rails", "~> 7.0"
gem "pg"  # the database

group :development, :test do
  gem "rspec-rails"
  gem "debug", platforms: %i[mri]
end

group :test do
  gem "capybara"
end

group :production do
  gem "lograge"
end

gem "rubocop", require: false, group: :development
gem "bootsnap", groups: [:development, :production]
"""
GEMFILE_LOCK = """
GEM
  remote: https://rubygems.org/
  specs:
    activesupport (7.0.0)
    bootsnap (1.18.0)
    capybara (3.39.0)
      nokogiri (~> 1.11)
      xpath (~> 3.2)
    debug (1.9.0)
    lograge (0.14.0)
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    parser (3.3.0)
    pg (1.5.0)
    racc (1.7.0)
    rails (7.0.0)
      activesupport (= 7.0.0)
      nokogiri (>= 1.6)
    rspec-core (3.12.0)
    rspec-rails (6.0.0)
      activesupport (>= 6.1)
      rspec-core (~> 3.12)
    rubocop (1.60.0)
      parser (>= 3.3)
    xpath (3.2.0)
      nokogiri (~> 1.8)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  bootsnap
  capybara
  rails (~> 7.0)

BUNDLED WITH
   2.5.0
"""


def test_gemfile_groups(tmp_path: Path) -> None:
    groups = gemfile_groups(GEMFILE)
    assert groups is not None
    assert groups["rails"] == set() and groups["rspec-rails"] == {"development", "test"}
    assert groups["rubocop"] == {"development"} and groups["lograge"] == {"production"}
    assert groups["bootsnap"] == {"development", "production"}
    _write(tmp_path, {"Gemfile": GEMFILE, "Gemfile.lock": GEMFILE_LOCK})
    found = dev_packages(tmp_path)
    assert _names(found, "RubyGems") == {
        "rspec-rails",
        "rspec-core",
        "debug",
        "capybara",
        "xpath",
        "rubocop",
        "parser",
    }
    # nokogiri (a platform build) comes in through rails too: it ships.
    assert ("RubyGems", "xpath", "3.2.0") in found


def test_a_gemfile_that_cannot_be_followed_says_nothing(tmp_path: Path) -> None:
    assert gemfile_groups('group :test do\n  gem "capybara"\n') is None
    assert gemfile_groups('gem "pg"\nend\n') is None
    _write(tmp_path, {"Gemfile": "group :test do\n", "Gemfile.lock": GEMFILE_LOCK})
    assert dev_packages(tmp_path) == set()
    (tmp_path / "Gemfile").unlink()
    assert dev_packages(tmp_path) == set()


GEM_PROJECT_GEMFILE = """
source "https://rubygems.org"
gemspec

group :development, :test do
  gem "rack-test"
  gem "rubocop"
end
"""
GEM_PROJECT_LOCK = """PATH
  remote: .
  specs:
    shopgem (0.1.0)
      rack (>= 2.0)

GEM
  remote: https://rubygems.org/
  specs:
    parser (3.3.0)
    rack (3.0.0)
    rack-test (2.1.0)
      rack (>= 1.3)
    rubocop (1.60.0)
      parser (>= 3.3)

PLATFORMS
  ruby

DEPENDENCIES
  rack-test
  rubocop
  shopgem!

BUNDLED WITH
   2.5.0
"""


def test_a_gem_projects_own_runtime_dependencies_ship(tmp_path: Path) -> None:
    """`gemspec` in the Gemfile: what the gem itself needs is in the lock's PATH section, not
    in a `gem` line. rack is reached from there and from a test gem, so it ships."""
    _write(tmp_path, {"Gemfile": GEM_PROJECT_GEMFILE, "Gemfile.lock": GEM_PROJECT_LOCK})
    assert _names(dev_packages(tmp_path), "RubyGems") == {"rack-test", "rubocop", "parser"}
    # A lock with no PATH section for it: there is no telling, so nothing is dev only.
    lock = GEM_PROJECT_LOCK.replace("PATH\n", "GEM\n", 1)
    _write(tmp_path, {"Gemfile.lock": lock})
    assert dev_packages(tmp_path) == set()


MIX_EXS = """
defmodule Shop.MixProject do
  defp deps do
    [
      {:phoenix, "~> 1.7"},
      {:jason, "~> 1.4"},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:ex_machina, "~> 2.7", only: :test},
      {:ex_doc, "~> 0.31", only: :docs}
    ]
  end
end
"""


def _mix_entry(key: str, hex_name: str, version: str, *deps: str) -> str:
    needs = ", ".join(
        f'{{:{d}, "~> 1.0", [hex: :{d}, repo: "hexpm", optional: false]}}' for d in deps
    )
    return f'  "{key}": {{:hex, :{hex_name}, "{version}", "aa", [:mix], [{needs}], "hexpm", "bb"}},'


MIX_LOCK = "\n".join(
    [
        "%{",
        _mix_entry("bunt", "bunt", "1.0.0"),
        _mix_entry("chatterbox", "ts_chatterbox", "0.15.1"),
        _mix_entry("credo", "credo", "1.7.5", "bunt", "jason", "chatterbox"),
        _mix_entry("ex_doc", "ex_doc", "0.31.0"),
        _mix_entry("ex_machina", "ex_machina", "2.7.0"),
        _mix_entry("jason", "jason", "1.4.1"),
        _mix_entry("phoenix", "phoenix", "1.7.11", "plug", "jason"),
        _mix_entry("plug", "plug", "1.15.3"),
        "}",
        "",
    ]
)


def test_mix_only_dev_and_test(tmp_path: Path) -> None:
    assert mix_roots(MIX_EXS) == (["phoenix", "jason", "ex_doc"], ["credo", "ex_machina"])
    _write(tmp_path, {"mix.exs": MIX_EXS, "mix.lock": MIX_LOCK})
    # A package is known by its lock name and by its registry name; jason ships with phoenix.
    assert _names(dev_packages(tmp_path), "Hex") == {
        "credo",
        "bunt",
        "ex_machina",
        "chatterbox",
        "ts_chatterbox",
    }


YARN_V1 = """# yarn lockfile v1


body-parser@^1.20.0:
  version "1.20.2"
  resolved "https://registry.example/body-parser-1.20.2.tgz#aa"

express@^4.0.0:
  version "4.18.0"
  resolved "https://registry.example/express-4.18.0.tgz#aa"
  dependencies:
    body-parser "^1.20.0"
    "@acme/shared" "^1.0.0"

jest-cli@^29.0.0:
  version "29.7.0"
  dependencies:
    "@acme/shared" "^1.0.0"

jest@^29.0.0:
  version "29.7.0"
  dependencies:
    jest-cli "^29.0.0"

"@acme/shared@^1.0.0", "@acme/shared@^1.0.2":
  version "1.0.5"
"""


def test_yarn_classic(tmp_path: Path) -> None:
    manifest = {
        "dependencies": {"express": "^4.0.0"},
        "devDependencies": {"jest": "^29.0.0", "@acme/shared": "^1.0.2"},
    }
    _write(tmp_path, {"package.json": manifest, "yarn.lock": YARN_V1})
    # @acme/shared is a devDependency and a dependency of express: it ships.
    assert dev_packages(tmp_path) == {("npm", "jest", "29.7.0"), ("npm", "jest-cli", "29.7.0")}


YARN_BERRY = """# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10

"@acme/ui@workspace:*, @acme/ui@workspace:packages/ui":
  version: 0.0.0-use.local
  resolution: "@acme/ui@workspace:packages/ui"
  dependencies:
    clsx: "npm:^2.0.0"
    vitest: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"@acme/web@workspace:packages/web":
  version: 0.0.0-use.local
  resolution: "@acme/web@workspace:packages/web"
  dependencies:
    "@acme/ui": "workspace:*"
    react: "npm:^18.0.0"
    styled: "npm:^1.0.0"
    vitest: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"chai@npm:^4.0.0":
  version: 4.4.1
  resolution: "chai@npm:4.4.1"
  checksum: 10/aa
  languageName: node
  linkType: hard

"clsx@npm:^2.0.0":
  version: 2.1.0
  resolution: "clsx@npm:2.1.0"
  languageName: node
  linkType: hard

"loose-envify@npm:^1.1.0":
  version: 1.4.0
  resolution: "loose-envify@npm:1.4.0"
  bin:
    loose-envify: cli.js
  languageName: node
  linkType: hard

"prettier@npm:^3.0.0":
  version: 3.2.5
  resolution: "prettier@npm:3.2.5"
  languageName: node
  linkType: hard

"react@npm:^18.0.0":
  version: 18.2.0
  resolution: "react@npm:18.2.0"
  dependencies:
    loose-envify: "npm:^1.1.0"
  languageName: node
  linkType: hard

"string-width-cjs@npm:string-width@^4.2.0":
  version: 4.2.3
  resolution: "string-width@npm:4.2.3"
  languageName: node
  linkType: hard

"styled@npm:^1.0.0":
  version: 1.0.0
  resolution: "styled@npm:1.0.0"
  peerDependencies:
    prettier: "*"
    typescript: "*"
  peerDependenciesMeta:
    prettier:
      optional: true
  languageName: node
  linkType: hard

"typescript@npm:^5.0.0":
  version: 5.4.2
  resolution: "typescript@npm:5.4.2"
  languageName: node
  linkType: hard

"vitest@npm:^1.0.0":
  version: 1.3.1
  resolution: "vitest@npm:1.3.1"
  dependencies:
    chai: "npm:^4.0.0"
    string-width-cjs: "npm:string-width@^4.2.0"
  languageName: node
  linkType: hard
"""


def test_yarn_berry_with_workspaces(tmp_path: Path) -> None:
    files: dict[str, str | dict[str, object]] = {
        "yarn.lock": YARN_BERRY,
        "package.json": {
            "workspaces": ["packages/*"],
            "devDependencies": {"typescript": "^5.0.0", "prettier": "^3.0.0"},
        },
        "packages/web/package.json": {
            "name": "@acme/web",
            "dependencies": {"react": "^18.0.0", "styled": "^1.0.0", "@acme/ui": "workspace:*"},
            "devDependencies": {"vitest": "^1.0.0"},
        },
        "packages/ui/package.json": {
            "name": "@acme/ui",
            "dependencies": {"clsx": "^2.0.0"},
            "devDependencies": {"vitest": "^1.0.0"},
        },
    }
    _write(tmp_path, files)
    found = dev_packages(tmp_path)
    # The workspaces' own lock entries list vitest beside their normal dependencies; only the
    # package.json files say it is a devDependency. typescript is a peer of styled, which
    # ships; prettier is a peer it can do without.
    assert found == {
        ("npm", "vitest", "1.3.1"),
        ("npm", "chai", "4.4.1"),
        ("npm", "prettier", "3.2.5"),
        ("npm", "string-width-cjs", "4.2.3"),  # the name it is installed under
        ("npm", "string-width", "4.2.3"),  # and the package it is
    }


def test_pnpm_with_the_dev_flag(tmp_path: Path) -> None:
    lock = """lockfileVersion: '6.0'
packages:
  /express@4.18.0:
    dev: false
  /@acme/tool@1.2.0(react@18.2.0):
    dev: true
  /vitest/1.3.1_react@18.2.0:
    dev: true
"""
    _write(tmp_path, {"pnpm-lock.yaml": lock})
    assert dev_packages(tmp_path) == {("npm", "@acme/tool", "1.2.0"), ("npm", "vitest", "1.3.1")}


def test_pnpm_lockfile_9(tmp_path: Path) -> None:
    lock = """lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      prettier:
        specifier: ^3.0.0
        version: 3.2.5
  packages/web:
    dependencies:
      '@acme/ui':
        specifier: workspace:*
        version: link:../ui
      react-dom:
        specifier: ^18.0.0
        version: 18.2.0(react@18.2.0)
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.3.1
      react:
        specifier: ^18.0.0
        version: 18.2.0
packages:
  chai@4.4.1:
    resolution: {integrity: sha512-aa}
  prettier@3.2.5:
    resolution: {integrity: sha512-aa}
  react-dom@18.2.0:
    resolution: {integrity: sha512-aa}
  react@18.2.0:
    resolution: {integrity: sha512-aa}
  vitest@1.3.1:
    resolution: {integrity: sha512-aa}
snapshots:
  chai@4.4.1: {}
  prettier@3.2.5: {}
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
  react@18.2.0: {}
  vitest@1.3.1:
    dependencies:
      chai: 4.4.1
"""
    _write(tmp_path, {"pnpm-lock.yaml": lock})
    assert dev_packages(tmp_path) == {
        ("npm", "prettier", "3.2.5"),
        ("npm", "vitest", "1.3.1"),
        ("npm", "chai", "4.4.1"),
    }


def test_shipped_in_one_lockfile_wins_over_dev_in_another(tmp_path: Path) -> None:
    def composer(part: str) -> dict[str, object]:
        return {part: [{"name": "acme/both", "version": "1.0.0"}]}

    lock = {"packages": {"node_modules/jest": {"version": "29.0.0", "dev": True}}}
    files: dict[str, str | dict[str, object]] = {
        "tools/composer.lock": composer("packages-dev"),
        "package-lock.json": lock,
        "broken/composer.lock": "{not json",
        "broken/uv.lock": "[[package",
    }
    _write(tmp_path, files)
    assert dev_packages(tmp_path) == {
        ("Packagist", "acme/both", "1.0.0"),
        ("npm", "jest", "29.0.0"),
    }
    _write(tmp_path, {"api/composer.lock": composer("packages")})
    assert dev_packages(tmp_path) == {("npm", "jest", "29.0.0")}


def test_the_mark_reaches_the_sbom_and_the_rating_of_a_hole(tmp_path: Path) -> None:
    lock = {
        "packages": [{"name": "acme/framework", "version": "v10.1.0"}],
        "packages-dev": [{"name": "acme/testing", "version": "v3.0.0"}],
    }
    _write(tmp_path, {"composer.lock": lock})
    components = [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:composer/{n}@{v}"}
        for n, v in (("acme/framework", "v10.1.0"), ("acme/testing", "v3.0.0"))
    ]
    raw = json.dumps({"bomFormat": "CycloneDX", "components": components})
    doc = code_licenses.sbom_doc(raw, "me/shop", "/repo", [], dev_packages(tmp_path))
    exposure = {i.name: i.exposure for i in inventory.items_from_sbom(doc)}
    assert exposure == {"acme/framework": "shipped", "acme/testing": "dev"}
    assert code_dev_only.key_of_purl("pkg:composer/Acme/Testing@v3.0.0") in dev_packages(tmp_path)

    def hole(name: str, version: str) -> FindingIn:
        return FindingIn(
            check_id="code.dependency",
            category="code",  # type: ignore[arg-type]
            severity=Severity.critical,
            title="x",
            evidence={"package": name, "version": version, "ecosystem": "Packagist"},
        )

    found = [hole("acme/framework", "v10.1.0"), hole("acme/testing", "v3.0.0")]
    ranked = code_deps.rank_by_exposure(found, inventory.dev_keys(doc), set(), inventory.norm_name)
    assert [f.severity for f in ranked] == [Severity.critical, Severity.medium]
    assert ranked[1].evidence["dev_only"] is True
