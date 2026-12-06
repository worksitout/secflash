"""SecFlash worker: takes jobs from the Postgres queue and runs the checks.

Uses: app.models, app.services, core. Used by: `python -m worker` in the worker container.
"""
