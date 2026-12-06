"""What a matched value sits inside, read from the file's text around its line: the example of an
API description (an `example` or `examples` field of an OpenAPI or Swagger document, or of an
@ApiProperty-style decorator in code) and the env block of a CI workflow or action file. Text
only: brackets are followed outwards for JSON and code, indentation for YAML. Nothing is run.
Uses: re. Used by: worker.jobs.secret_triage.
"""

import re

MAX_BACK = 400  # lines read back from the match
MAX_LEVELS = 12  # brackets or parents followed outwards
_DATA_FILE = re.compile(r"(?i)\.(?:json|ya?ml)$")
_API_DOC = re.compile(r"""(?m)^[ \t{]*["']?(?:openapi|swagger)["']?[ \t]*:""")
API_DOC_HEAD = 4000  # an API description names its format at the top
_EXAMPLE = re.compile(r"""(?i)(?:^|[^\w])examples?["']?\s*[:=]\s*$""")
_EXAMPLE_KEY = re.compile(r"""(?i)^-?\s*["']?examples?["']?\s*:""")
# Decorators that describe an API field: NestJS @ApiProperty and friends, Java's @Schema.
_API_DECORATOR = re.compile(r"@(?:Api\w*|Schema|ExampleObject)\b")
_BEFORE_VALUE = " \t:=`'\"([{<"
_CI_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.(?:github|gitea|forgejo)/(?:workflows|actions)/.+\.ya?ml|\.gitlab-ci\.ya?ml"
    r"|\.circleci/config\.ya?ml|azure-pipelines[\w.-]*\.ya?ml|bitbucket-pipelines\.ya?ml"
    r"|\.drone\.ya?ml|\.woodpecker(?:/.+)?\.ya?ml)$"
)
_ENV_KEY = re.compile(r"""^-?\s*["']?(?:env|environment|variables)["']?\s*:""")


def _find(lines: list[str], line: int, key: str) -> tuple[int, int] | None:
    """(index of the line, column) where the key starts, at the match's line or just below."""
    for i in range(max(line - 1, 0), min(line + 5, len(lines))):
        col = lines[i].find(key)
        if col >= 0:
            return i, col
    return None


def _openers(lines: list[str], at: int, col: int) -> list[str]:
    """The text before each bracket still open at that place, nearest first."""
    out: list[str] = []
    closed = 0
    for i in range(at, max(at - MAX_BACK, -1), -1):
        row = lines[i][:col] if i == at else lines[i]
        for j in range(len(row) - 1, -1, -1):
            if row[j] in ")]}":
                closed += 1
            elif row[j] in "([{":
                if closed:
                    closed -= 1
                else:
                    out.append(row[:j])
        if len(out) >= MAX_LEVELS:
            break
    return out


def _parents(lines: list[str], at: int) -> list[str]:
    """The YAML lines the one at `at` sits under, nearest first: each is indented less."""
    indent = len(lines[at]) - len(lines[at].lstrip(" "))
    out: list[str] = []
    for i in range(at - 1, max(at - MAX_BACK, -1), -1):
        row = lines[i]
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        depth = len(row) - len(row.lstrip(" "))
        if depth < indent:
            out.append(row.strip())
            indent = depth
        if indent == 0 or len(out) >= MAX_LEVELS:
            break
    return out


def api_example(file: str, text: str, line: int, key: str) -> bool:
    """Whether the key is an example value of an API description: under `example` or `examples`
    in an OpenAPI or Swagger document, or in an @ApiProperty-style decorator's example."""
    if not text or line < 1:
        return False
    lines = text.splitlines()
    found = _find(lines, line, key)
    if found is None:
        return False
    at, col = found
    before = lines[at][:col]
    # What the value is called on its own line, then what each open bracket is called.
    openers = [before.rstrip(_BEFORE_VALUE) + ":", *_openers(lines, at, col)]
    if _DATA_FILE.search(file):
        if not _API_DOC.search(text[:API_DOC_HEAD]):
            return False
        return any(_EXAMPLE.search(o) for o in openers) or any(
            _EXAMPLE_KEY.match(p) for p in _parents(lines, at)
        )
    # In code: the example has to be inside a decorator that describes an API field.
    for n, opener in enumerate(openers):
        if _EXAMPLE.search(opener):
            return any(_API_DECORATOR.search(o) for o in (before, *openers[n:]))
    return False


def ci_env(file: str, text: str, line: int, key: str) -> bool:
    """Whether the key is a value in the env block of a CI workflow or action file."""
    if not _CI_FILE.search(file) or not text or line < 1:
        return False
    lines = text.splitlines()
    found = _find(lines, line, key)
    return found is not None and any(_ENV_KEY.match(p) for p in _parents(lines, found[0]))
