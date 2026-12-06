// Fixture for the code pattern scan: a repo's own ESLint config. SecFlash must never load (run)
// it. Used by: tests/test_code_patterns.py (if loaded, the ESLint run fails with this error).
throw new Error('the scanned repo config was loaded')
