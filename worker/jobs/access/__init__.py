"""The logged-in visit with an app's two test accounts: sign in as each, read the app's pages
(GET only, deny-list on), then ask for account A's own addresses as account B and with no
session. Answers are compared in memory; only fingerprints, sizes and kinds of data are stored.
Uses: its own modules. Used by: worker.jobs (kind "access_check").
"""
