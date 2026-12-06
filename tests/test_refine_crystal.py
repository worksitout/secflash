"""Tests for refine_crystal: an Opengrep Crystal XSS hit stays only on the value a Kemal route sends
(the statement its block ends with, or a line that shows HTML), not on an earlier statement.
Uses: worker.jobs.code_patterns.refine_crystal, .refine. Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.refine_crystal import not_answer
from worker.jobs.code_patterns.tools import Hit

ROUTES = """get "/log" do |env|
  Log.info { env.params.query["q"] }
  "logged"
end

get "/echo" do |env|
  env.params.query["q"]
end

get "/branch" do |env|
  if env.params.query["a"]?
    env.params.query["a"]
  else
    "none"
  end
end

get "/html" do |env|
  q = env.params.query["q"]
  html = "<p>#{q}</p>"
  html
end
"""


def _hit(line: int, rule: str = "sf-cr-xss") -> Hit:
    return Hit("opengrep", rule, "src/app.cr", line)


def test_only_the_value_a_route_sends_stays(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.cr").write_text(ROUTES, encoding="utf-8")
    texts: dict[str, list[str]] = {}
    assert not_answer(tmp_path, _hit(2), texts)  # a log line, then "logged" is sent
    assert not not_answer(tmp_path, _hit(7), texts)  # the block's last value
    assert not not_answer(tmp_path, _hit(12), texts)  # the last value of a branch
    assert not not_answer(tmp_path, _hit(20), texts)  # the line itself shows HTML
    assert not not_answer(tmp_path, _hit(2, "sf-cr-sql"), texts)  # other rules are not looked at
    kept = refine(tmp_path, [_hit(2), _hit(7), _hit(2, "sf-cr-sql")])
    assert [(h.rule, h.line) for h in kept] == [("sf-cr-xss", 7), ("sf-cr-sql", 2)]


def test_a_file_that_cannot_be_read_keeps_the_hit(tmp_path: Path) -> None:
    assert not not_answer(tmp_path, _hit(3), {})
