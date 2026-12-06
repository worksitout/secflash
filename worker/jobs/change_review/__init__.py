"""The pull request review: what one change added. diff.py reads the change with git, packages.py
compares the old and new package lists, steps.py runs the code scan's own tools on the change,
text.py writes the words for GitHub, publish.py sends them, run.py is the job.

Uses: nothing here. Used by: worker.main.
"""
