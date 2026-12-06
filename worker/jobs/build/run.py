"""The build check: reads a mobile build file the owner uploaded (an Android APK or an iOS IPA).
The file is unpacked by worker.jobs.uploads and deleted at once; the build is never installed
or run. What is read: the platform's own settings (worker.jobs.build.apk, .ipa), then
a readable tree of its text and strings (worker.jobs.build.readable), which gets the key rules
and the address look-up (worker.jobs.build.finds) and the same text readers the code scan runs
on a repo (worker.jobs.code_text.read): the one seam through which a new repo rule also reaches
builds. An Android build's compiled Java code is first turned back into source by jadx
(worker.jobs.build.decompile; inside this heavy job, under its own caps): the app's own classes
join the readable tree and get the Android source rules, and places in them are named by class
and method. Without Java or jadx that step is skipped and the result says so. Backends found
(Supabase, Firebase) are listed in the result; nothing is scanned from here. The unpacked and
readable trees and the decompiled source are deleted in the `finally`.

An app can have an Android and an iOS build: each finding's location starts with "apk/" or
"ipa/", and a build only closes issues of its own platform.
Uses: worker.jobs.uploads.session, worker.jobs.build (apk, decompile, ipa, finds, readable,
signing), worker.jobs (code_text, code_upload.without_links, save), core.uploads.
Used by: worker.jobs (handlers), tests/test_build_check.py.
"""

import shutil
from pathlib import Path

from core.findings import FindingIn
from core.uploads import APK, BUILD_KINDS, LABEL
from worker.jobs import code_text
from worker.jobs.base import JobContext
from worker.jobs.build import apk, decompile, finds, ipa, signing
from worker.jobs.build.readable import Readable
from worker.jobs.code_upload import without_links
from worker.jobs.save import save
from worker.jobs.uploads import session

SOURCE = "build_check"
NOTE = (
    "The build was unpacked and read as files: never installed, run or decompiled. What the "
    "app does while it runs, and code that only exists as compiled instructions, is not seen."
)
NOTE_SOURCE = (
    "The build was unpacked and read as files, and its compiled Java code was turned back into "
    "source and read. It was never installed or run. Issues in that code are named by class "
    "and method."
)


def _signers(path: Path) -> list[str]:
    try:
        return signing.from_signing_block(path)
    except Exception:  # noqa: BLE001 (an odd signing block: the JAR signature may still say)
        return []


def _placed(findings: list[FindingIn], kind: str) -> list[FindingIn]:
    """Locations name the platform, so an APK's issues and an IPA's never close each other."""
    out = []
    for f in findings:
        rest = f.location.split("/", 1)[1] if "/" in f.location else f.location
        evidence = without_links(f.evidence, f"https://github.com/{kind}/")
        out.append(f.model_copy(update={"location": f"{kind}/{rest}", "evidence": evidence}))
    return out


def run_build_check(ctx: JobContext) -> None:
    work = session.work_dir()
    try:
        taken = session.take(ctx, work / "build", BUILD_KINDS, single_top=False, peek=_signers)
        kind = taken.upload.kind
        tree = Readable(root=work / "readable")
        tree.root.mkdir()
        ref = f"upload-{taken.upload.sha256[:12]}"
        source = decompile.Decompiled()
        if kind == APK:
            got = apk.read(taken.tree.root, taken.peeked or [], tree)
            package = str(got.facts.get("package") or "")
            source = decompile.run(taken.tree.root, work / "jadx", tree, package, ref)
        else:
            got = ipa.read(taken.tree.root, tree)
        found = finds.scan(tree)
        # The readers see what was found so far, so a key isn't reported a second time.
        so_far = [*got.findings, *found.findings, *source.findings]
        text = code_text.read(tree.root, kind, ref, [], [], so_far)
        # While the tree is still there: the method a line is in is read from the source.
        named = source.name_places([*so_far, *text.findings])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    findings = _placed(named, kind)
    scanners = {**found.scanners, **text.scanners}
    if kind == APK:
        scanners[decompile.NAME] = source.status
    save(
        ctx,
        SOURCE,
        findings,
        {
            "kind": kind,
            "label": LABEL[kind],
            "note": NOTE_SOURCE if source.files else NOTE,
            "facts": got.facts,
            # Listed so the owner can add one as the app's backend; never scanned from here.
            "backends": found.backends,
            "read": {**found.stats, "left_out": tree.left_out},
            "scanners": scanners,
            # Android only: how much of the compiled code came back as source (counts only).
            **({"source": source.record()} if kind == APK else {}),
            "upload": {
                "id": taken.upload.id,
                "sha256": taken.upload.sha256,
                "files": taken.tree.files,
                "bytes": taken.tree.bytes,
                "left_out": taken.tree.notes(),
            },
        },
        unchecked_checks=[*got.unchecked, *found.unchecked],
        keep_open=lambda f: (
            not f.location.startswith(f"{kind}/")
            or text.keep_open(f.check_id, f.evidence)
            or source.keep_open(f.evidence)
        ),
    )
    session.done(ctx, taken.upload)
