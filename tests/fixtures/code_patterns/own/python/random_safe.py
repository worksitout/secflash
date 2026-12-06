"""Careful counterpart of random_vulnerable.py: secrets for the secrets, random for the rest, and
the clock only where a time is wanted."""
import hashlib
import random
import secrets
import time
from datetime import datetime


def send_code(user):
    otp = f"{secrets.randbelow(10**6):06d}"
    user.reset_token = secrets.token_urlsafe(32)
    delay = random.uniform(0.5, 1.5)
    colour = random.choice(["red", "blue"])
    return otp, delay, colour


def reset_link(email):
    token = hashlib.sha256(f"{secrets.token_hex(16)}:{datetime.now()}".encode()).hexdigest()
    token_created = datetime.now()
    reset_expires = time.time() + 3600
    etag = hashlib.md5(f"{email}:{datetime.now()}".encode()).hexdigest()
    return token, token_created, reset_expires, etag
