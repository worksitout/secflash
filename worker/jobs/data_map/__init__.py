"""The visitor data map: which script sends which kind of visitor data to which company, and how
we know (proven with a known value, or seen and decoded). Only kinds of data are kept, never a
value or a request body.
Uses: its own modules. Used by: worker.jobs.page_visit, worker.jobs.consent_visit.
"""
