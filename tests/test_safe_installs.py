"""Tests for `secflash safe` and the install-command reader, against a fake SecFlash (httpx
MockTransport; no network, no database, nothing installed): reading install commands in many
forms (npm, pnpm, yarn, bun, npx, pip with -r files, uv, poetry, pipx; scoped names, extras,
versions, paths and URLs skipped), a bare npm install against package.json in the last commit,
and `secflash safe` (allow runs the real command, block exits 20, ask asks y/N or exits 21 with
no terminal, --i-know overrides, SecFlash unreachable runs it with a warning unless
SECFLASH_STRICT=1, long lists in calls of 25). The hook, setup and login are in
tests/test_install_hooks.py.
Uses: httpx, secflash_cli, tests.cli_fakes. Used by: pytest.
"""

import io
import json
from pathlib import Path

import pytest

from secflash_cli import safe
from secflash_cli.install_parse import Pkg, parse
from tests.cli_fakes import ENV, MADE_UP, NEW, TOKEN, FakeSecFlash


def no_git(_: Path) -> str | None:
    return None


@pytest.mark.parametrize(
    ("command", "eco", "pkgs", "skipped"),
    [
        ("npm i x@1.2.3", "npm", [("x", "1.2.3")], []),
        (
            "npm install -D @types/node@^20 react",
            "npm",
            [("@types/node", None), ("react", None)],
            [],
        ),
        (
            "npm install --save-dev --registry https://r.example left-pad",
            "npm",
            [("left-pad", None)],
            [],
        ),
        ("npm add alias@npm:real-pkg@1.0.0", "npm", [("real-pkg", "1.0.0")], []),
        (
            "npm install ./lib https://x.example/a.tgz user/repo git+https://g/x.git",
            "npm",
            [],
            ["./lib", "https://x.example/a.tgz", "user/repo", "git+https://g/x.git"],
        ),
        ("pnpm add -D vitest@2.1.0", "npm", [("vitest", "2.1.0")], []),
        ("pnpm --filter web add zod", "npm", [("zod", None)], []),
        (
            "yarn add lodash@4.17.21 @scope/pkg",
            "npm",
            [("lodash", "4.17.21"), ("@scope/pkg", None)],
            [],
        ),
        ("yarn global add serve", "npm", [("serve", None)], []),
        ("bun add hono", "npm", [("hono", None)], []),
        ("npx -y create-next-app@15.0.0 my-app", "npm", [("create-next-app", "15.0.0")], []),
        ("npx --package=cowsay -- cowsay hi", "npm", [("cowsay", None)], []),
        ("npm exec -- prettier --write .", "npm", [("prettier", None)], []),
        ("pnpm dlx degit user/repo", "npm", [("degit", None)], []),
        (
            "pip install requests==2.31.0 'flask[async]>=2' numpy",
            "PyPI",
            [("requests", "2.31.0"), ("flask", None), ("numpy", None)],
            [],
        ),
        (
            "pip3 install -U -i https://p.example/simple Django==5.0.1",
            "PyPI",
            [("Django", "5.0.1")],
            [],
        ),
        ("python -m pip install black", "PyPI", [("black", None)], []),
        (
            "pip install -e . ./dist/x-1.0-py3-none-any.whl",
            "PyPI",
            [],
            ["./dist/x-1.0-py3-none-any.whl"],
        ),
        (
            "uv add httpx 'fastapi[standard]==0.115.0' --optional web",
            "PyPI",
            [("httpx", None), ("fastapi", "0.115.0")],
            [],
        ),
        ("uv pip install pydantic>=2", "PyPI", [("pydantic", None)], []),
        ("uv tool install ruff", "PyPI", [("ruff", None)], []),
        ("uvx --from httpie http", "PyPI", [("httpie", None)], []),
        (
            "poetry add pendulum@^2.0 requests@2.31.0 --group dev",
            "PyPI",
            [("pendulum", None), ("requests", "2.31.0")],
            [],
        ),
        ("pipx install black", "PyPI", [("black", None)], []),
        ("pipx inject myapp rich", "PyPI", [("rich", None)], []),
    ],
)
def test_install_commands_are_read(
    command: str, eco: str, pkgs: list[tuple[str, str | None]], skipped: list[str]
) -> None:
    import shlex

    found = parse(shlex.split(command), Path("."), no_git)
    assert found is not None, command
    assert found.ecosystem == eco
    assert [(p.name, p.version) for p in found.packages] == pkgs
    assert found.skipped == skipped


@pytest.mark.parametrize(
    "command",
    [
        "npm run build",
        "npm test",
        "npm ci",
        "git status",
        "pip list",
        "uv sync",
        "poetry install",
        "pnpm exec vitest",
        "npm --version",
        "ls -la",
    ],
)
def test_other_commands_install_nothing(command: str) -> None:
    assert parse(command.split(), Path("."), no_git) is None


def test_requirements_files_are_read_with_nested_files(tmp_path: Path) -> None:
    (tmp_path / "base.txt").write_text("certifi==2026.1.1\n", encoding="utf-8")
    (tmp_path / "req.txt").write_text(
        "# tools\n-r base.txt\nrequests==2.31.0  # pinned\n-e ./local\n--index-url https://x\n"
        "pydantic[email]>=2 ; python_version > '3.9'\nhttps://x.example/pkg.whl\n"
        "flask \\\n  ==3.0.0\n",
        encoding="utf-8",
    )
    found = parse(["pip", "install", "-r", "req.txt", "rich"], tmp_path, no_git)
    assert found is not None
    assert found.packages == [
        Pkg("certifi", "2026.1.1"),
        Pkg("requests", "2.31.0"),
        Pkg("pydantic", None),
        Pkg("flask", "3.0.0"),
        Pkg("rich", None),
    ]
    missing = parse(["pip", "install", "-r", "nope.txt"], tmp_path, no_git)
    assert missing is not None and "couldn't be read" in missing.notes[0]


def test_a_bare_install_checks_what_changed_since_the_last_commit(tmp_path: Path) -> None:
    before = {"dependencies": {"react": "^18.0.0", "lodash": "4.17.21"}}
    now = {
        "dependencies": {"react": "^18.0.0", "lodash": "4.17.20", "axois": "1.0.0"},
        "devDependencies": {"local": "file:../local", "vitest": "^2"},
    }
    (tmp_path / "package.json").write_text(json.dumps(now), encoding="utf-8")
    found = parse(["npm", "install"], tmp_path, lambda _: json.dumps(before))
    assert found is not None
    assert found.packages == [Pkg("lodash", "4.17.20"), Pkg("axois", "1.0.0"), Pkg("vitest")]
    assert found.skipped == ["local@file:../local"]
    # No git: nothing is checked, and it says so.
    plain = parse(["yarn"], tmp_path, no_git)
    assert plain is not None and plain.packages == [] and "No git" in plain.notes[0]
    # A package.json new since the last commit: everything in it is new.
    fresh = parse(["pnpm", "install"], tmp_path, lambda _: "")
    assert fresh is not None and len(fresh.packages) == 4


class Ran:
    def __init__(self, code: int = 0) -> None:
        self.argv: list[list[str]] = []
        self.code = code

    def __call__(self, argv: list[str]) -> int:
        self.argv.append(argv)
        return self.code


def safe_run(
    fake: FakeSecFlash,
    *argv: str,
    env: dict[str, str] | None = None,
    tty: bool = False,
    answer: str = "n",
    cwd: Path | None = None,
) -> tuple[int, str, Ran]:
    out = io.StringIO()
    ran = Ran()
    code = safe.run_safe(
        list(argv),
        ENV if env is None else env,
        io=safe.Io(out=out, isatty=lambda: tty, ask=lambda _: answer),
        http=fake.http(),
        runner=ran,
        cwd=cwd or Path("."),
    )
    return code, out.getvalue(), ran


def test_safe_runs_an_allowed_install_and_passes_its_exit_code() -> None:
    fake = FakeSecFlash()
    code, text, ran = safe_run(fake, "npm", "install", "react@18.3.1")
    assert code == 0 and ran.argv == [["npm", "install", "react@18.3.1"]]
    assert fake.calls == [
        {"ecosystem": "npm", "packages": [{"name": "react", "version": "18.3.1"}]}
    ]
    assert "nothing found" in text


def test_safe_blocks_and_i_know_overrides() -> None:
    fake = FakeSecFlash({"reakt": MADE_UP})
    code, text, ran = safe_run(fake, "npm", "i", "reakt")
    assert code == safe.BLOCKED and ran.argv == []
    assert "looks made up" in text and "--i-know" in text
    code, _, ran = safe_run(fake, "--i-know", "npm", "i", "reakt")
    assert code == 0 and ran.argv == [["npm", "i", "reakt"]]


def test_safe_asks_in_a_terminal_and_stops_without_one() -> None:
    fake = FakeSecFlash({"fresh-thing": NEW})
    code, _, ran = safe_run(fake, "pnpm", "add", "fresh-thing", tty=True, answer="y")
    assert code == 0 and ran.argv
    code, text, ran = safe_run(fake, "pnpm", "add", "fresh-thing", tty=True, answer="")
    assert code == safe.NOT_CONFIRMED and not ran.argv and "Not installed" in text
    code, text, ran = safe_run(fake, "pnpm", "add", "fresh-thing", tty=False)
    assert code == safe.NOT_CONFIRMED and not ran.argv and "No terminal" in text


def test_safe_runs_other_commands_unchecked() -> None:
    fake = FakeSecFlash()
    code, text, ran = safe_run(fake, "npm", "run", "build")
    assert code == 0 and ran.argv == [["npm", "run", "build"]] and not fake.calls and not text


def test_safe_fails_open_unless_strict(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    fake.status = 503
    code, text, ran = safe_run(fake, "pip", "install", "requests")
    assert code == 0 and ran.argv and "without the check" in text
    code, text, ran = safe_run(
        fake, "pip", "install", "requests", env=ENV | {"SECFLASH_STRICT": "1"}
    )
    assert code == safe.STRICT_STOP and not ran.argv
    # Not logged in at all: the same, and it says how to set it up.
    alone = {"APPDATA": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path), "HOME": str(tmp_path)}
    code, text, ran = safe_run(fake, "pip", "install", "requests", env=alone)
    assert code == 0 and ran.argv and "secflash login" in text
    assert TOKEN not in text


def test_safe_splits_long_lists_into_calls_of_25(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    names = [f"pkg{i}" for i in range(30)]
    code, _, _ = safe_run(fake, "pip", "install", *names)
    assert code == 0 and [len(c["packages"]) for c in fake.calls] == [25, 5]
