"""SF-SEC-780 (in the 700 "Code" subgroup): a JavaScript library copied into the repo as a file,
in a version with published security holes. The live site's own check for the same libraries is
SF-SEC-403; this one reads the repo, where no package list names a copied file. The words are ours.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_libs.
"""

from core.codes.model import Code, Preset
from core.codes.stack_examples import owasp_cs

PREFIX = "code.jslib."

# Its pass comes from a scan that recognised a copied library and found its version fine
# (worker.jobs.code_libs), not from `passed` here: a repo with no copied library passed nothing.
REPO_LIBS: list[Code] = [
    Code(
        "SF-SEC-780",
        "Copied JavaScript library with known holes",
        (PREFIX,),
        sources=("code_scan",),
        # One row per library under it, like the live site's SF-SEC-403.
        catch_all=True,
        preset=Preset(
            why="Someone saved a copy of a JavaScript library (jQuery, Bootstrap and the like) "
            "as a file in the repo instead of installing it as a package. The copy is an old "
            "version with published security holes. Nothing updates a copied file, and the "
            "tools that warn about outdated packages can't see it, so it stays as it is until "
            "someone replaces it by hand.",
            steps=(
                "Open the file named in the evidence and check which pages load it.",
                "If nothing loads it any more, delete it.",
                "Otherwise replace it with the fixed version named in the evidence, or install "
                "the library as a package (npm install name@latest) so updates are tracked.",
                "Open the pages that use it and check they still work, then scan again.",
            ),
            false_alarm="The file is kept only as a sample or for a test and no page loads it.",
            refs=(owasp_cs("Vulnerable_Dependency_Management"),),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
]
