"""Tables for accounts: users, login sessions, failed-login tracking, invites, and for "Sign in
with your provider" the linked provider accounts and the unfinished provider sign-ins.

Uses: app.db. Used by: app.security, app.routes (auth, users, oidc), app.services.oidc.
Session, invite and sign-in tokens are stored only as SHA-256 hashes.
"""

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text)
    # TOTP secret, encrypted with the install's secret key.
    totp_secret_enc: Mapped[str] = mapped_column(Text)
    # The last two-factor time step used, so the same code can't log in twice.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # argon2 hashes of the unused one-time recovery codes.
    recovery_code_hashes: Mapped[list[str]] = mapped_column(JSON, default=list)
    # The role: True is Admin, False is Member (app.services.roles has what each may do).
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    # What teammates call them (optional, set under Account). Issues name people by this, never by
    # email; without one they show as "User <id>".
    name: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # The project the dashboard opens on for this person (app.routes.projects: pin, unpin).
    # use_alter: projects point back at users (deleted_by), so this key is added after both exist.
    pinned_project_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "projects.id", ondelete="SET NULL", use_alter=True, name="fk_users_pinned_project"
        ),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # False until the two-factor code is checked. Such a session can only finish login.
    mfa_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # The address it was last used from, the browser it was made in (shown as browser and OS in
    # Settings → Account → Sessions) and when it was last used (updated at most once a minute).
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(512), default="")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # How the person got past the first step: "password" or "oidc" (their provider). Two-factor
    # is still needed either way; a full session keeps the method of the step before it.
    login_method: Mapped[str] = mapped_column(String(16), default="password")


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    success: Mapped[bool] = mapped_column(Boolean)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class Invite(Base):
    __tablename__ = "invites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # None: the first admin's link, made by the hosting service before anyone has an account.
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The role the new account gets: admin or member.
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)


class UserIdentity(Base):
    """A provider account (OpenID Connect issuer + subject) linked by a logged-in person from
    Settings -> Account. Only linked accounts sign in; nothing is matched by email."""

    __tablename__ = "user_identities"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_user_identities_issuer_subject"),
        UniqueConstraint("user_id", "issuer", name="uq_user_identities_user_issuer"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    issuer: Mapped[str] = mapped_column(String(512))
    subject: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OidcLogin(Base):
    """One trip to the provider, from Start to its callback: the state (hashed), the nonce, the
    PKCE verifier (encrypted) and a hash of the browser cookie it belongs to. Five minutes, one
    use: the callback deletes the row before anything else."""

    __tablename__ = "oidc_logins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    state_hash: Mapped[str] = mapped_column(String(64), unique=True)
    browser_hash: Mapped[str] = mapped_column(String(64))
    nonce: Mapped[str] = mapped_column(String(128))
    verifier_enc: Mapped[str] = mapped_column(Text)
    # "login" (sign in) or "link" (a logged-in person links their provider account).
    purpose: Mapped[str] = mapped_column(String(8))
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    # The page to go back to after the login (a path on this site), e.g. the MCP consent page.
    next_path: Mapped[str] = mapped_column(String(2048), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
