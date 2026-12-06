"""Sample for own-py-pwhash: a password hashed with MD5 or SHA-1."""
import hashlib


def store(user, password):
    user.password_hash = hashlib.md5(password.encode()).hexdigest()  # expect: own-py-pwhash


def check(user, pwd):
    return hashlib.sha1(pwd.encode()).hexdigest() == user.digest  # expect: own-py-pwhash


def legacy(user, raw):
    user.passwd = hashlib.new("md5", raw).hexdigest()  # expect: own-py-pwhash
