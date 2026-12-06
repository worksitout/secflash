"""Threat matching, one module per job: the inventory (inventory), reading OSV (osv), how serious a
record is (severity), comparing with the inventory (match), KEV and EPSS (intel), the alert (notify)
and the hourly job (run). Uses: the modules here.
Used by: worker.main, worker.light, worker.jobs (code_scan, js_checks, server.audit).
"""
