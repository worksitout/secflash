"""The two test accounts an app can have for the logged-in visit (slot "a" and "b"): how each one
signs in. Passwords, cookies and Authorization values sit together in secret_enc, encrypted with
the install's key; nothing else in the row is a secret.
Uses: app.db. Used by: app.services.test_accounts, app.routes.test_accounts.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class AppTestAccount(Base):
    __tablename__ = "app_test_accounts"
    __table_args__ = (UniqueConstraint("app_id", "slot", name="uq_app_test_accounts_slot"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    slot: Mapped[str] = mapped_column(String(1))  # "a" or "b"
    # "form": a login page with a name and a password. "session": a cookie or an Authorization
    # value the owner pasted.
    method: Mapped[str] = mapped_column(String(8), default="form")
    login_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # The account's email or user ID, when the login name isn't it: what marks an answer as
    # this account's own.
    identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # CSS selectors for the form's fields, each empty when found by itself.
    user_selector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    pass_selector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    submit_selector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # The app's API when it lives on another origin: asked again in the cross-account check,
    # and where a pasted Authorization value also goes.
    api_origin: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    # Encrypted JSON: {"password"} or {"cookie", "authorization"}. Never returned, never logged.
    secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )
