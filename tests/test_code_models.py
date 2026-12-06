"""Tests for the model file check of the code scan (picklescan): which files are opened, the
answers turned into issues, and a real picklescan run on pickles written here byte by byte
(never loaded) when picklescan's Python is named in SECFLASH_PICKLESCAN_PYTHON (skipped
otherwise; the worker image has it in /opt/picklescan).

Uses: worker.jobs.code_models, core.codes. Used by: pytest.
"""

import json
import pickle
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from core.codes import resolve
from worker.jobs import code_models as cm

REPO, SHA = "acme/ml", "0123456789abcdef"
# Protocol 2 pickles, written as bytes: a GLOBAL then REDUCE. Loading would call the function.
RUNS_COMMAND = b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00lsq\x01\x85q\x02Rq\x03."
UNKNOWN_CLASS = b"\x80\x02csklearn.linear_model\nLogisticRegression\nq\x00)Rq\x01."


def npy(descr: str, shape: str, data: bytes) -> bytes:
    """A .npy file written by hand (format 1.0): magic, header, then the array's bytes (for an
    object array, the pickle numpy would load)."""
    header = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': {shape}, }}"
    pad = 64 - (10 + len(header) + 1) % 64
    text = (header + " " * pad + "\n").encode("latin-1")
    return b"\x93NUMPY\x01\x00" + len(text).to_bytes(2, "little") + text + data


REQUIREMENTS = Path(__file__).parents[1] / "infra" / "model-scan" / "requirements.txt"


def test_numpy_is_pinned_for_npy_files() -> None:
    """picklescan needs numpy to read .npy and .npz files; without it each one is 'not read'."""
    text = REQUIREMENTS.read_text(encoding="utf-8")
    pins = {line.split("==")[0] for line in text.splitlines() if "==" in line}
    assert pins == {"picklescan", "numpy"}
    assert text.count("--hash=sha256:") >= 4  # a wheel and the sdist for each


def _repo(root: Path) -> Path:
    (root / "models").mkdir(parents=True)
    (root / "models" / "evil.pkl").write_bytes(RUNS_COMMAND)
    (root / "models" / "clf.joblib").write_bytes(UNKNOWN_CLASS)
    (root / "models" / "plain.pkl").write_bytes(pickle.dumps([1.0, 2.0], protocol=2))
    with zipfile.ZipFile(root / "models" / "net.pt", "w") as z:  # PyTorch's zip layout
        z.writestr("net/data.pkl", RUNS_COMMAND)
    (root / "firmware.bin").write_bytes(b"\x7fELF not a model")  # .bin that isn't one
    (root / "data.dat").write_bytes(UNKNOWN_CLASS)  # a .dat that starts like a pickle
    (root / "README.md").write_text("models", encoding="utf-8")
    return root


def test_codes() -> None:
    assert resolve("code.model.dangerous").code == "SF-SEC-775"
    assert resolve("code.model.unknown").code == "SF-SEC-776"


def test_find_files_sniffs_ambiguous_endings(tmp_path: Path) -> None:
    files, left = cm.find_files(_repo(tmp_path / "repo"), [], [])
    assert files == [
        "data.dat",
        "models/clf.joblib",
        "models/evil.pkl",
        "models/net.pt",
        "models/plain.pkl",
    ]
    assert left == set()


def test_to_findings() -> None:
    rows = {
        "models/evil.pkl": {"globals": [["os", "system", "dangerous"]], "error": False},
        "models/clf.joblib": {
            "globals": [["sklearn.linear_model", "LogisticRegression", "suspicious"]],
            "error": False,
        },
        "models/plain.pkl": {"globals": [["collections", "OrderedDict", "innocuous"]]},
    }
    out = {f.evidence["file"]: f for f in cm.to_findings(rows, REPO, SHA)}
    assert set(out) == {"models/evil.pkl", "models/clf.joblib"}
    evil = out["models/evil.pkl"]
    assert evil.check_id == "code.model.dangerous" and evil.severity == "critical"
    assert evil.evidence["imports"] == ["os.system"] and "os.system" in evil.summary
    assert evil.location == f"{REPO}/models/evil.pkl#model"
    clf = out["models/clf.joblib"]
    assert clf.check_id == "code.model.unknown" and clf.severity == "info"


def _fake(seen: list[dict[str, Any]], rows: list[dict[str, Any]]) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append({"cmd": cmd, **kwargs})
        out = "\n".join(json.dumps(r) for r in rows)
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    return run


def test_scan_with_a_fake_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path / "repo")
    py = tmp_path / "python"
    py.write_text("", encoding="utf-8")
    monkeypatch.setenv("SECFLASH_PICKLESCAN_PYTHON", str(py))
    rows = [
        {"file": str(root / "models/evil.pkl"), "globals": [["os", "system", "dangerous"]]},
        {"file": str(root / "models/net.pt"), "globals": [], "error": True},
    ]
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(cm.subprocess, "run", _fake(seen, rows))
    work = tmp_path / "work"
    work.mkdir()
    got = cm.scan(root, REPO, SHA, [], [], work)
    cmd = seen[0]["cmd"]
    assert cmd[cmd.index(str(py)) + 1] == "-I"  # isolated: no repo folder on the import path
    assert set(seen[0]["env"]) == {"PATH", "HOME"}
    assert [f.check_id for f in got.findings] == ["code.model.dangerous"]
    # net.pt couldn't be read, and three files got no answer: their old issues stay open.
    assert got.unread == {"models/net.pt", "data.dat", "models/clf.joblib", "models/plain.pkl"}
    assert got.keep_open("code.model.dangerous", {"file": "models/net.pt"})
    assert not got.keep_open("code.model.dangerous", {"file": "models/evil.pkl"})


def test_not_installed_keeps_issues(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cm, "python", lambda: None)
    got = cm.scan(_repo(tmp_path / "repo"), REPO, SHA, [], [], tmp_path)
    assert got.status == "not installed" and got.keep_open("code.model.unknown", {})


def test_no_model_files(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    got = cm.scan(tmp_path / "repo", REPO, SHA, [], [], tmp_path)
    assert got.ran and got.status == "no model files"


@pytest.mark.skipif(cm.python() is None, reason="picklescan's Python is not installed here")
def test_real_picklescan(tmp_path: Path) -> None:
    root = _repo(tmp_path / "repo")
    work = tmp_path / "work"
    work.mkdir()
    got = cm.scan(root, REPO, SHA, [], [], work)
    out = {f.evidence["file"]: f for f in got.findings}
    assert got.ran and got.unread == set()
    assert out["models/evil.pkl"].check_id == "code.model.dangerous"
    assert out["models/net.pt"].check_id == "code.model.dangerous"  # inside the zip
    assert out["models/clf.joblib"].check_id == "code.model.unknown"
    assert "models/plain.pkl" not in out
    assert got.status == "ran: 5 files, 4 found"


@pytest.mark.skipif(cm.python() is None, reason="picklescan's Python is not installed here")
def test_real_picklescan_reads_npy_and_npz(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "evil.npy").write_bytes(npy("|O", "(1,)", RUNS_COMMAND))
    (root / "plain.npy").write_bytes(npy("<f8", "(2,)", b"\x00" * 16))
    with zipfile.ZipFile(root / "arrays.npz", "w") as z:
        z.writestr("w.npy", npy("|O", "(1,)", RUNS_COMMAND))
        z.writestr("b.npy", npy("<f8", "(2,)", b"\x00" * 16))
    work = tmp_path / "work"
    work.mkdir()
    got = cm.scan(root, REPO, SHA, [], [], work)
    out = {f.evidence["file"]: f.check_id for f in got.findings}
    assert got.unread == set()  # numpy is there: no "not read"
    assert out == {"evil.npy": "code.model.dangerous", "arrays.npz": "code.model.dangerous"}
