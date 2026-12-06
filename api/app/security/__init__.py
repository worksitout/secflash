"""The app's own security: passwords, two-factor, sessions, rate limits, encryption.

Uses: argon2-cffi, pyotp, cryptography. Used by: app.routes.auth, app.services.settings.
"""
