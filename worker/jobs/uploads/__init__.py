"""Reading uploaded files in the worker: the safe unpacker (unpack) and a job's one-time use of
its upload (session). Uses: core.uploads, app.services.uploads. Used by: worker.jobs
(code_upload, build), worker.housekeeping.
"""
