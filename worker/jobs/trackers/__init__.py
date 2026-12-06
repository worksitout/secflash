"""The issue trackers the findings sync can write to, besides GitHub: Linear, Jira Cloud,
Plane and Asana. The sync loop itself is in worker.jobs.github_issues.

Uses: nothing (the parts are imported by name). Used by: worker.jobs.github_issues,
app.services.integrations, app.services.github.
"""
