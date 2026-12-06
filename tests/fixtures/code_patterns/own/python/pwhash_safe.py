"""Careful version: a password hasher for passwords, MD5 only for a cache key."""
import hashlib

from argon2 import PasswordHasher

hasher = PasswordHasher()


def store(user, password):
    user.password_hash = hasher.hash(password)


def cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()


def reset_link_id(password_reset_token):
    return hashlib.sha1(password_reset_token.encode()).hexdigest()


def session_id(user):
    """The id a login session is kept under: it changes when the password does."""
    mix = "{},{}".format(user.email, user.password_hash)
    return hashlib.md5(mix.encode(), usedforsecurity=False).hexdigest()


def etag(user):
    return hashlib.sha1(user.password_hash.encode()).hexdigest()
