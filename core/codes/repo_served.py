"""SF-SEC codes 793 and 794 for two code pattern categories about what the app serves: a folder's
file list shown to visitors, and uploads kept under the name the browser sent with no check of
their type. The words are ours, written for someone who doesn't write code. First used by the
line rules in worker.jobs.code_patterns.own_exposure.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_patterns.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

S = ("code_scan",)

REPO_SERVED: list[Code] = [
    Code(
        "SF-SEC-793",
        "Folder contents listed to visitors",
        ("code.pattern.listing",),
        passed="No folder whose file list is shown to visitors found in the code",
        sources=S,
        preset=Preset(
            why="The server shows a list of every file in a folder to anyone who opens its "
            "address. Visitors can then find and download files nobody linked to, such as "
            "backups, logs, keys or old copies of the code.",
            steps=(
                "Open the lines linked in the evidence.",
                "Remove the file list and serve only the files meant to be public.",
                "Move private files out of the folder the server serves.",
            ),
            snippet=Snippet(
                "JavaScript",
                'app.use("/downloads", express.static("downloads")) // files, no list',
            ),
            false_alarm="The folder only ever holds files meant for everyone, such as public "
            "downloads.",
            refs=(
                (
                    "CWE-548: Exposure of Information Through Directory Listing",
                    "https://cwe.mitre.org/data/definitions/548.html",
                ),
            ),
        ),
        owasp=("A02",),
        cwe=(548,),
    ),
    Code(
        "SF-SEC-794",
        "Uploads stored without a check of their type",
        ("code.pattern.upload",),
        passed="No uploads stored under their own name without a type check found in the code",
        sources=S,
        preset=Preset(
            why="Files people upload are saved under the name their browser sent, and nothing "
            "checks what kind of file they are. Someone can upload a script instead of a "
            "picture. If the folder is served, opening its address runs the script or shows it "
            "to other visitors as a page of your site.",
            steps=(
                "Open the lines linked in the evidence.",
                "Check the file's ending against a short list (jpg, png, pdf) and refuse the rest.",
                "Save it under a name the app makes, in a folder the web server does not run or "
                "serve as pages.",
            ),
            snippet=Snippet(
                "Python",
                "ext = os.path.splitext(upload.filename)[1].lower()\n"
                'if ext not in {".jpg", ".png"}:\n'
                "    abort(400)\n"
                "upload.save(os.path.join(UPLOADS, uuid.uuid4().hex + ext))",
            ),
            false_alarm="The folder is never served, and the app only reads the files back as "
            "data.",
            refs=(owasp_cs("File_Upload"),),
        ),
        owasp=("A06",),
        cwe=(434,),
    ),
]
