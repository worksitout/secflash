"""The hourly drift check: what changed on an app since the last look (DNS, certificate, security
headers, scripts). read.py reads, compare.py decides what counts as a change, run.py is the job.

Uses: nothing here. Used by: worker.main, worker.light.
"""
