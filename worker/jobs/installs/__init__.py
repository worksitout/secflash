"""Safe installs: the checks a package name gets before it is installed, by a person or a coding
agent. names: the popular-names lists and the look-alike matcher; facts: what npm and PyPI list
for a name (exists, dates, downloads, install scripts); verdict: the rules that turn the facts
and the check_package answer into Allow, Ask or Block, each warning with one plain reason.
Uses: nothing here. Used by: app.mcptools.install_checks, scripts/install_measure.py, tests.
"""
