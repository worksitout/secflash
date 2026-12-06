"""Shapes of the Inventory API's Routes and AI tabs and of a package's health score: route
coverage (routes in the code against what the scans reached and the OpenAPI file), the AI bill of
materials, and OpenSSF Scorecard's answer for one package's repo.

Uses: pydantic. Used by: app.schemas.inventory, app.routes.inventory, app.routes.scan_options.
"""

from pydantic import BaseModel


class PackageHealthOut(BaseModel):
    # scored; not_scored (Scorecard has no score for the repo); no_repo (the registry lists no
    # repo); unlisted (the registry doesn't know the name: a private package).
    state: str
    # 0 to 10, one decimal; None unless scored.
    score: float | None = None
    # Scorecard's checks, each 0 to 10, or None when it couldn't tell (no releases to sign...).
    signed_releases: int | None = None
    code_review: int | None = None
    maintained: int | None = None
    branch_protection: int | None = None
    # The few words shown beside the score: "Reviewed, signed releases".
    note: str = ""
    repo: str = ""


class RouteParams(BaseModel):
    # path, query, body, header or cookie.
    where: str
    names: str


class RouteRow(BaseModel):
    method: str
    path: str
    params: list[RouteParams]
    # Empty for a route only the OpenAPI file lists.
    file: str
    line: int
    # reached, not_reached, answered_404, or "" when no live scan ran.
    state: str
    # Why it wasn't reached, as the table words it.
    reason: str
    # The role the code asks for, when it names one.
    needs: str
    # listed, missing, only, or "" when the repo has no OpenAPI file.
    openapi: str
    in_code: bool


class RoutePart(BaseModel):
    part: str
    reached: int
    total: int


class RouteReason(BaseModel):
    key: str
    count: int
    title: str
    line: str


class RouteCoverage(BaseModel):
    # False until a code scan read the routes with Noir.
    read: bool
    repo: str
    commit: str
    code_at: str
    routes: int
    reached: int
    not_reached: int
    params: int
    # The OpenAPI file's name ("openapi.json"); empty when the repo has none.
    openapi: str
    openapi_files: list[str]
    not_in_openapi: int
    only_in_openapi: int
    parts: list[RoutePart]
    parts_left_out: int
    reasons: list[RouteReason]
    rows: list[RouteRow]
    # Noir found more routes than are kept.
    capped: bool
    # Whether any live scan ran, and when the newest one was saved.
    scanned: bool
    scanned_at: str
    # Some routes need a login and the app has no test login.
    needs_login: bool


class AiPackage(BaseModel):
    label: str
    maker: str
    package: str
    version: str
    files: int
    file: str
    agents: list[str] = []
    new: bool = False


class AiModel(BaseModel):
    name: str
    maker: str
    use: str
    file: str
    line: int
    # Set from the environment when the app starts (process.env.X).
    env: bool
    new: bool = False


class AiTool(BaseModel):
    name: str
    what: str
    tags: list[str]
    file: str
    line: int
    new: bool = False


class AiMcpServer(BaseModel):
    name: str
    package: str
    version: str
    file: str
    new: bool = False


class AiInventory(BaseModel):
    # False until a code scan read the repo for AI.
    read: bool
    repo: str
    commit: str
    code_at: str
    # Items the code scan before the newest one didn't list (0 when there was none to compare).
    new: int
    compared: bool
    sdks: list[AiPackage]
    models: list[AiModel]
    frameworks: list[AiPackage]
    tools: list[AiTool]
    mcp: list[AiMcpServer]
