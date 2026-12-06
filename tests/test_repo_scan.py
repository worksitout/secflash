"""Tests for what the repo scan reads and finds, without a database: which paths it opens, what each
small fake repo in tests/fixtures/repo_scan is found to use, that no env value or file content can
come out, that odd or hostile files are harmless, and that the catalogue and suggestions hold their
promises (every service detectable, free options first, no tracking links, no severity).

Uses: core.repo_scan, worker.jobs.repo_scan, worker.jobs.cloud. Used by: pytest.
"""

import json
import os
import re
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlparse

import pytest

from core.repo_scan.catalogue import CATEGORIES, SERVICES, Signals
from core.repo_scan.detect import detect, needs_content, wanted
from core.repo_scan.gaps import GAPS
from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns
from worker.jobs import repo_scan
from worker.jobs.cloud import PROVIDERS

FIX = Path(__file__).parent / "fixtures" / "repo_scan"
SECRET = "not-a-real-secret-value"


def scan_fixture(name: str) -> dict:
    return detect(repo_scan.read_files(FIX / name, [], []))


def ids(found: dict) -> set[str]:
    return {s["id"] for s in found["services"]}


def seen_in(found: dict, service: str) -> list[str]:
    return next(s["seen_in"] for s in found["services"] if s["id"] == service)


# --- which files ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "package.json",
        "apps/web/package.json",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements/prod.txt",
        "pyproject.toml",
        "go.mod",
        "vercel.json",
        "netlify.toml",
        "wrangler.toml",
        "wrangler.jsonc",
        "Dockerfile",
        "docker/api.Dockerfile",
        "Dockerfile.prod",
        "docker-compose.yml",
        "docker-compose.prod.yaml",
        "compose.yaml",
        ".github/workflows/ci.yml",
        ".github/workflows/deploy.yaml",
        ".github/dependabot.yml",
        "renovate.json",
        "supabase/config.toml",
        "supabase/migrations/001_init.sql",
        "firebase.json",
        "fly.toml",
        "render.yaml",
        "infra/main.tf",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.local.example",
        "env.example",
        "sample.env",
    ],
)
def test_reads_the_listed_files(path: str) -> None:
    assert wanted(path), path


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.local",
        ".env.production",
        ".env.development.local",
        "apps/web/.env",
        "src/index.ts",
        "src/lib/supabase/client.ts",
        "main.py",
        "README.md",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "secrets.yml",
        "terraform.tfstate",
        "terraform.tfvars",
        ".github/CODEOWNERS",
        ".github/workflows/README.md",
    ],
)
def test_leaves_everything_else_alone(path: str) -> None:
    assert not wanted(path), path


@pytest.mark.parametrize(
    "path", ["vercel.json", "fly.toml", "render.yaml", "firebase.json", "supabase/config.toml"]
)
def test_files_that_count_by_name_are_never_opened(path: str) -> None:
    assert wanted(path) and not needs_content(path)


def test_reader_opens_only_files_it_needs(tmp_path: Path) -> None:
    (tmp_path / "vercel.json").write_text('{"token": "x"}')
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / ".env").write_text("A=1")
    (tmp_path / "index.js").write_text("x")
    assert repo_scan.read_files(tmp_path, [], []) == {"package.json": "{}", "vercel.json": ""}


# --- the fake repos ---------------------------------------------------------------------------


def test_next_saas() -> None:
    found = scan_fixture("next_saas")
    assert ids(found) == {"supabase", "stripe", "vercel", "posthog", "resend"}
    assert set(seen_in(found, "vercel")) == {"package.json", "vercel.json"}
    assert "supabase/config.toml" in seen_in(found, "supabase")
    # A package, a workflow and a category each close a suggestion. The rest stay open.
    assert set(found["covered"]) == {"rate_limiting", "ci_security"}


def test_next_saas_ignores_the_real_env_file() -> None:
    found = scan_fixture("next_saas")
    assert "datadog" not in ids(found)
    assert not any(".env.production" in p for s in found["services"] for p in s["seen_in"])


def test_python_api() -> None:
    found = scan_fixture("python_api")
    assert ids(found) == {
        "anthropic",
        "aws",
        "fly",
        "postgres",
        "redis",
        "sendgrid",
        "sentry",
        "stripe",
    }
    assert set(found["covered"]) == {"error_tracking", "backups", "uptime", "dependency_updates"}


def test_go_service() -> None:
    found = scan_fixture("go_service")
    assert ids(found) == {
        "aws",
        "cloudflare",
        "hetzner",
        "redis",
        "render",
        "s3",
        "sentry",
        "stripe",
    }
    assert "datadog" not in ids(found)  # only an indirect dependency
    assert set(found["covered"]) == {"error_tracking", "waf_cdn", "rate_limiting", "backups"}


def test_a_bare_repo_finds_nothing_and_covers_nothing() -> None:
    assert scan_fixture("bare") == {"services": [], "covered": [], "files_read": 0}


# --- nothing leaves but ids and paths ---------------------------------------------------------


def test_no_value_or_content_comes_out() -> None:
    for name in ("next_saas", "python_api", "go_service"):
        stored = json.dumps(scan_fixture(name))
        assert SECRET not in stored
        assert "not-a-real" not in stored
        assert "INTERNAL_ONLY_NAME" not in stored  # a name we don't list isn't kept either


def test_only_catalogue_ids_and_paths_are_stored() -> None:
    known = {s.id for s in SERVICES}
    found = scan_fixture("next_saas")
    assert set(found) == {"services", "covered", "files_read"}
    for s in found["services"]:
        assert set(s) == {"id", "seen_in"} and s["id"] in known


def test_env_names_are_read_up_to_the_equals_sign() -> None:
    found = detect({".env.example": "NOTE=STRIPE_SECRET_KEY=abc\nX=SENTRY_DSN=1\n"})
    assert found["services"] == []


def test_public_prefixes_are_stripped_before_matching() -> None:
    found = detect({".env.example": "VITE_SUPABASE_URL=\nREACT_APP_SENTRY_DSN=\n"})
    assert ids(found) == {"supabase", "sentry"}


# --- odd and hostile repos --------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,text",
    [
        ("package.json", "{not json"),
        ("package.json", "[1, 2]"),
        ("package.json", '{"dependencies": ["stripe"]}'),
        ("pyproject.toml", "= broken ["),
        ("pyproject.toml", '[project]\ndependencies = "stripe"\n'),
        ("go.mod", "\x00\x01\x02"),
        ("infra/main.tf", "resource"),
        ("docker-compose.yml", "image:"),
        (".env.example", "=\n\n==="),
        ("requirements.txt", "[[[\n-e .\n"),
    ],
)
def test_broken_files_find_nothing_and_never_raise(path: str, text: str) -> None:
    assert detect({path: text})["services"] == []


def test_very_deep_json_is_just_a_broken_file() -> None:
    assert detect({"package.json": "[" * 200_000})["services"] == []


def test_a_symlink_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"dependencies": {"stripe": "1"}}')
    repo = tmp_path / "repo"
    repo.mkdir()
    try:
        os.symlink(outside, repo / "package.json")
        os.symlink(tmp_path, repo / "loop")
    except OSError:
        pytest.skip("this system can't make symlinks")
    assert repo_scan.read_files(repo, [], []) == {}


def test_a_huge_file_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(" " * (repo_scan.MAX_FILE_BYTES + 1))
    assert repo_scan.read_files(tmp_path, [], []) == {}


def test_the_number_of_files_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_scan, "MAX_FILES", 2)
    for name in ("a", "b", "c"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "package.json").write_text("{}")
    assert len(repo_scan.read_files(tmp_path, [], [])) == 2


def test_a_path_postgres_cant_store_is_dropped(tmp_path: Path) -> None:
    assert repo_scan.storable("apps/web/package.json")
    assert not repo_scan.storable("apps/\udc80/package.json")


def test_installed_and_git_folders_are_skipped(tmp_path: Path) -> None:
    for folder in ("node_modules/stripe", ".git", "vendor/x"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "package.json").write_text('{"dependencies": {"stripe": "1"}}')
    assert repo_scan.read_files(tmp_path, [], []) == {}


def test_the_apps_repo_scope_applies(tmp_path: Path) -> None:
    (tmp_path / "tests" / "app").mkdir(parents=True)
    (tmp_path / "tests" / "app" / "package.json").write_text('{"dependencies": {"stripe": "1"}}')
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package.json").write_text("{}")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "package.json").write_text("{}")
    exclude = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)
    assert set(repo_scan.read_files(tmp_path, ["web"], exclude)) == {"web/package.json"}
    assert set(repo_scan.read_files(tmp_path, [], exclude)) == {
        "web/package.json",
        "other/package.json",
    }


def test_scan_says_what_it_found(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"stripe": "1"}}')
    data, note = repo_scan.scan(tmp_path, [], [])
    assert data is not None and note == "ran: 1 service found"
    assert [s["id"] for s in data["services"]] == ["stripe"]


def test_scan_never_fails_the_code_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object) -> dict[str, str]:
        raise OSError("disk gone")

    monkeypatch.setattr(repo_scan, "read_files", boom)
    data, note = repo_scan.scan(tmp_path, [], [])
    assert data is None and note.startswith("failed: disk gone")


# --- matching ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "files,service",
    [
        ({"package.json": '{"devDependencies": {"wrangler": "3"}}'}, "cloudflare"),
        ({"package.json": '{"dependencies": {"@sentry/nextjs": "8"}}'}, "sentry"),
        ({"package.json": '{"optionalDependencies": {"stripe": "1"}}'}, "stripe"),
        ({"requirements.txt": "Sentry_SDK==2\n"}, "sentry"),
        ({"pyproject.toml": '[dependency-groups]\ndev = ["boto3"]\n'}, "aws"),
        ({"go.mod": "require github.com/stripe/stripe-go/v79 v79.0.0\n"}, "stripe"),
        ({"Dockerfile": "FROM postgres:16 AS db\n"}, "postgres"),
        ({"compose.yaml": 'services:\n  a:\n    image: "redis:7"\n'}, "redis"),
        ({"docker-compose.yml": "  x:\n    image: postgres:${V:-16}\n"}, "postgres"),
        (
            {".github/workflows/d.yml": "steps:\n  - uses: superfly/flyctl-actions/setup@v1\n"},
            "fly",
        ),
        ({"x.tf": 'resource "aws_cloudfront_distribution" "a" {}\n'}, "cloudfront"),
        ({"x.tf": 'data "hcloud_server" "a" {}\n'}, "hetzner"),
        ({"x.tf": 'provider "digitalocean" {}\n'}, "digitalocean"),
    ],
)
def test_each_kind_of_signal(files: dict[str, str], service: str) -> None:
    assert service in ids(detect(files))


def test_a_lookalike_name_doesnt_match() -> None:
    found = detect(
        {
            "package.json": '{"dependencies": {"stripe-mock": "1", "redis-parser": "1"}}',
            "go.mod": "require github.com/stripe/stripe-gopher v1.0.0\n",
            "x.tf": 'resource "awsome_thing" "a" {}\n',
            ".env.example": "REDIS_URLS_TEXT=\n",
        }
    )
    assert found["services"] == []


def test_seen_in_is_short_and_shallowest_first() -> None:
    files = {f"apps/a{i}/x/package.json": '{"dependencies": {"stripe": "1"}}' for i in range(9)}
    files["package.json"] = '{"dependencies": {"stripe": "1"}}'
    paths = seen_in(detect(files), "stripe")
    assert len(paths) == 3 and paths[0] == "package.json"


def test_same_input_same_output() -> None:
    assert scan_fixture("python_api") == scan_fixture("python_api")


# --- the catalogue ----------------------------------------------------------------------------


def test_catalogue_is_about_forty_services_with_unique_ids() -> None:
    assert len(SERVICES) >= 40
    assert len({s.id for s in SERVICES}) == len(SERVICES)
    assert len({s.name for s in SERVICES}) == len(SERVICES)


def test_every_category_has_a_service_and_every_service_a_category() -> None:
    assert {s.category for s in SERVICES} == set(CATEGORIES)


def test_every_service_can_be_detected_and_has_its_docs() -> None:
    for s in SERVICES:
        assert any(asdict(s.signals).values()), s.id
        assert urlparse(s.docs).scheme == "https", s.id


def test_every_integration_is_one_we_check() -> None:
    linked = {s.integration for s in SERVICES if s.integration}
    assert linked == {name for name, info in PROVIDERS.items() if info.hosting}


def test_catalogue_file_patterns_are_all_read() -> None:
    for s in [*SERVICES, *GAPS]:
        signals: Signals = s.signals if hasattr(s, "signals") else s.found_by
        for pattern in signals.files:
            assert wanted(pattern.replace("*", "x")), pattern


# --- the suggestions --------------------------------------------------------------------------


def test_the_seven_suggestions() -> None:
    assert [g.id for g in GAPS] == [
        "error_tracking",
        "waf_cdn",
        "rate_limiting",
        "backups",
        "uptime",
        "dependency_updates",
        "ci_security",
    ]


def test_suggestions_never_claim_absence() -> None:
    for g in GAPS:
        assert g.title.startswith("We didn't find "), g.id
        assert g.title.endswith("in this repo."), g.id


def test_free_or_open_options_come_first() -> None:
    for g in GAPS:
        free = [o.free for o in g.options]
        assert free[0], g.id
        assert free == sorted(free, reverse=True), g.id


def test_no_option_carries_a_tracking_or_affiliate_link() -> None:
    for g in GAPS:
        for o in g.options:
            url = urlparse(o.url)
            assert url.scheme == "https" and not url.query and not url.fragment, o.url


def test_the_demo_uses_the_real_words() -> None:
    demo = (FIX.parents[2] / "web/src/demo/fixtures/repo-scan.ts").read_text(encoding="utf-8")
    flat = re.sub(r"\s+", " ", demo)
    gaps = {g.id: g for g in GAPS}
    shown = re.findall(r"id: '(\w+)', title: \"([^\"]+)\"", flat)
    assert len(shown) == 5
    for gap_id, title in shown:
        assert gaps[gap_id].title == title
        assert gaps[gap_id].why in flat
        assert all(o.url in flat and o.note in flat for o in gaps[gap_id].options)


def test_a_suggestion_has_no_severity() -> None:
    for g in GAPS:
        assert "severity" not in json.dumps(asdict(g))
