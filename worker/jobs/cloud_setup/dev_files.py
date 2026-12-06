"""Which compose files and Dockerfiles of a repo are for local development or tests only, and
why: the path says so, the file's own first comment says so, a compose file away from the repo
root holds only helper services (database, cache, mail catcher...) and builds nothing, a mail
catcher is among its services, it builds only development Dockerfiles, or a Dockerfile is built
only by development compose files. A file named for production is never one. Text only.
Uses: core.repo_scope, .compose, .dockerfile. Used by: worker.jobs.cloud_setup, tests.
"""

import posixpath
import re
from typing import Any

from core.repo_scope import DEV_FILE_PATTERNS, path_in_scope
from worker.jobs.cloud_setup import compose, dockerfile

PATH = "its path"
SAYS_SO = "its own comment"
HELPERS = "only helper services, away from the repo root"
MAIL = "a mail catcher among its services"
BUILDS_DEV = "it builds only a development Dockerfile"
BUILT_BY_DEV = "only a development compose file builds it"
HEAD_LINES = 15
_SPLIT = re.compile(r"[._\-\s]+")
_DEV_WORDS = frozenset(
    {
        "dev",
        "devel",
        "development",
        "devcontainer",
        "localdev",
        "local",
        "test",
        "tests",
        "testing",
        "e2e",
        "worktree",
    }
)
_SHIP_WORDS = frozenset({"prod", "production", "staging", "release"})
# Folders a helper-only compose file may still run in production from.
_DEPLOY_WORDS = frozenset(
    {"deploy", "deployment", "deployments", "infra", "infrastructure", "ops", "devops", "hosting"}
    | {"server", "selfhost", "selfhosted", "stack", "docker", "compose"}
)
_SAYS_SO = re.compile(
    r"(?i)\b(?:development|dev)(?:\s+(?:purposes?|use|environments?))?\s+only\b"
    r"|\bonly\s+(?:meant\s+|intended\s+)?for\s+(?:local\s+)?(?:development|dev|testing)\b"
    r"|\b(?:intended|meant|designed)\s+for\s+(?:local\s+)?(?:development|dev|testing)\b"
    r"|\bfor\s+local\s+(?:development|dev|testing)\b"
    r"|\bfor\s+(?:development|testing)\s+(?:purposes?|use|environments?)\b"
    r"|\bfor\s+testing\s+only\b"
    r"|\bnot\s+(?:\w+\s+)?for\s+(?:use\s+in\s+)?production\b"
    r"|\b(?:do\s+not|don't|never)\s+use\s+(?:\w+\s+)?in\s+production\b"
)
# "For local development, use docker-compose.dev.yml instead" points at another file.
_POINTS_AWAY = re.compile(r"(?i)\binstead\b|\bsee\b")
MAIL_CATCHERS = frozenset(
    {"mailhog", "mailpit", "maildev", "mailcatcher", "smtp4dev", "inbucket", "greenmail"}
)
# Stock images an app is run against on a developer's machine: databases, caches, queues,
# search, object-store emulators and their admin pages.
HELPER_IMAGES = MAIL_CATCHERS | frozenset(
    {
        "postgres",
        "postgresql",
        "postgis",
        "pgvector",
        "timescaledb",
        "mysql",
        "mysql-server",
        "mariadb",
        "mongo",
        "mongodb",
        "mongodb-community-server",
        "redis",
        "redis-stack",
        "redis-stack-server",
        "valkey",
        "keydb",
        "dragonfly",
        "memcached",
        "elasticsearch",
        "opensearch",
        "meilisearch",
        "typesense",
        "qdrant",
        "rabbitmq",
        "kafka",
        "cp-kafka",
        "zookeeper",
        "cp-zookeeper",
        "redpanda",
        "nats",
        "minio",
        "localstack",
        "azurite",
        "fake-gcs-server",
        "dynamodb-local",
        "clickhouse",
        "clickhouse-server",
        "cockroach",
        "couchdb",
        "cassandra",
        "neo4j",
        "influxdb",
        "adminer",
        "pgadmin4",
        "phpmyadmin",
        "mongo-express",
        "redis-commander",
        "redisinsight",
    }
)


def _words(segment: str) -> set[str]:
    return {w for w in _SPLIT.split(segment.lower()) if w}


def named_for_production(rel: str) -> bool:
    """A folder or file name says production (docker-compose.prod.yml, staging/Dockerfile)."""
    return any(_words(part) & _SHIP_WORDS for part in rel.split("/"))


def by_path(rel: str) -> bool:
    """A folder or the file's own name says development or tests: dev/, .devcontainer/,
    db-testing/, compose.dev.yaml, Dockerfile.local, app-dev.dockerfile. dev-ops/ is not one."""
    for part in rel.replace("\\", "/").strip("/").split("/"):
        words = _words(part)
        if words & _DEV_WORDS and "ops" not in words:
            return True
    return False


def says_so(text: str) -> bool:
    """A comment in the file's first lines says it is for development or tests only."""
    for line in text.splitlines()[:HEAD_LINES]:
        line = line.strip()
        if line.startswith("#") and _SAYS_SO.search(line) and not _POINTS_AWAY.search(line):
            return True
    return False


def _image(service: dict[str, Any]) -> str:
    """The bare name of a service's image: "docker.io/axllent/mailpit:v1" is mailpit."""
    image = service.get("image")
    if not isinstance(image, str) or "$" in image:
        return ""
    return dockerfile.split_ref(image)[0].rsplit("/", 1)[-1].lower()


def build_targets(rel: str, services: dict[str, Any]) -> list[str]:
    """The Dockerfiles a compose file builds, repo-relative; "" for one that can't be placed
    (a variable in the path, or a folder outside the repo)."""
    base = posixpath.dirname(rel)
    out = []
    for service in services.values():
        build = service.get("build")
        if isinstance(build, str):
            context, file = build, "Dockerfile"
        elif isinstance(build, dict):
            context = str(build.get("context") or ".")
            file = str(build.get("dockerfile") or "Dockerfile")
        else:
            continue
        path = posixpath.normpath(posixpath.join(base, context, file))
        out.append("" if "$" in path or path.startswith(("..", "/")) else path)
    return out


def _compose_own(rel: str, services: dict[str, Any]) -> str:
    images = [_image(s) for s in services.values()]
    if any(i in MAIL_CATCHERS for i in images):
        return MAIL
    folders = rel.split("/")[:-1]
    deployed = any(_words(part) & _DEPLOY_WORDS for part in folders)
    builds = any("build" in s for s in services.values())
    helpers = bool(images) and all(i in HELPER_IMAGES for i in images)
    if folders and helpers and not deployed and not builds:
        return HELPERS
    return ""


def _dev_target(path: str, own: dict[str, str]) -> bool:
    if not path or named_for_production(path):
        return False
    return path in own or by_path(path) or not path_in_scope(path, [], list(DEV_FILE_PATTERNS))


def find(texts: dict[str, str]) -> dict[str, str]:
    """The development files among a repo's compose files and Dockerfiles (path to text), each
    with why it is one."""
    own: dict[str, str] = {}
    composes: dict[str, dict[str, Any]] = {}
    for rel, text in texts.items():
        is_compose = compose.is_compose(rel)
        if not is_compose and not dockerfile.is_dockerfile(rel):
            continue
        services = (compose.load(text) or {}) if is_compose else {}
        if is_compose:
            composes[rel] = services
        if named_for_production(rel):
            continue
        why = PATH if by_path(rel) else SAYS_SO if says_so(text) else _compose_own(rel, services)
        if why:
            own[rel] = why
    out = dict(own)
    for rel, services in composes.items():
        targets = build_targets(rel, services)
        if rel in out or named_for_production(rel) or not targets:
            continue
        if all(_dev_target(t, own) for t in targets):
            out[rel] = BUILDS_DEV
    for rel in texts:
        if rel in out or not dockerfile.is_dockerfile(rel) or named_for_production(rel):
            continue
        builders = [c for c, services in composes.items() if rel in build_targets(c, services)]
        if builders and all(c in out for c in builders):
            out[rel] = BUILT_BY_DEV
    return out
