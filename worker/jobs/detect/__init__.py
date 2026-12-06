"""Detection: what changed on the box since the last look of the host watch (accounts, SSH keys,
sudoers, cron, systemd, PAM, ld.so.preload, listening ports). compare.py decides what counts as a
change, rules.py names it, alerts.py groups the alerts, run.py is the job.

Uses: nothing here. Used by: worker.main, worker.light.
"""
