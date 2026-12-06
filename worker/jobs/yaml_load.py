"""YAML from a repo's files, read with libyaml's C loader when PyYAML has it (its wheels do) and
the pure-Python loader otherwise: the same safe constructor, several times faster. The C loader
builds the document by recursion on the C stack and takes the whole process down on a file
nested thousands of levels deep, so the nesting is counted first from the parser's events (a
loop, no recursion) and a file deeper than MAX_DEPTH is refused as a yaml.YAMLError.
Uses: yaml. Used by: worker.jobs.code_dev_only_js (pnpm-lock.yaml), worker.jobs.cloud_setup
(compose, hosting).
"""

from typing import Any

import yaml

MAX_DEPTH = 100  # a pnpm lockfile nests 6 deep, a compose file about 10
_C_LOADER: Any = getattr(yaml, "CSafeLoader", None)
_OPENS = (yaml.MappingStartEvent, yaml.SequenceStartEvent)
_CLOSES = (yaml.MappingEndEvent, yaml.SequenceEndEvent)


class TooDeep(yaml.YAMLError):
    def __str__(self) -> str:
        return f"nested more than {MAX_DEPTH} levels deep"


def safe_load(text: str) -> Any:
    """What yaml.safe_load gives. Raises yaml.YAMLError for a file that isn't YAML, and for one
    nested too deep to read safely (TooDeep), with either loader."""
    if _C_LOADER is None:
        try:
            return yaml.safe_load(text)
        except RecursionError as exc:
            raise TooDeep from exc
    depth = 0
    for event in yaml.parse(text, Loader=_C_LOADER):
        if isinstance(event, _OPENS):
            depth += 1
            if depth > MAX_DEPTH:
                raise TooDeep
        elif isinstance(event, _CLOSES):
            depth -= 1
    return yaml.load(text, Loader=_C_LOADER)  # noqa: S506 (CSafeLoader: the safe constructor)
