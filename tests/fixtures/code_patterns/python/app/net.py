# Fixture for the code pattern scan (not real code): weak hashing and TLS checks turned off.
# Uses: hashlib, ssl, requests. Used by: tests/test_code_patterns.py.
import hashlib
import ssl

import requests


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def cache_key(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()  # fine: says it isn't security


def fetch(url: str):
    ctx = ssl._create_unverified_context()
    return requests.get(url, verify=False, timeout=5), ctx
