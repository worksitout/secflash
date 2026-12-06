"""DMARC aggregate reports: read from the app's report mailbox (imap), unpacked and parsed safely
(parse), sending addresses named (names), stored and turned into issues (run, findings).
Uses: see the modules. Used by: worker.main, worker.light, app.services.dmarc.
"""
