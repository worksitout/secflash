# Fixture for the code pattern scan (not real code): a test file, outside the default repo scope.
# Uses: nothing. Used by: tests/test_code_patterns.py (must not be reported).
def calc_case():
    assert eval("1 + 1") == 2
