"""Shapes for first-run setup, login with two-factor, invites, the current user and Settings →
Account (password, email and two-factor changes).

Uses: pydantic. Used by: app.routes.auth, app.routes.account.
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class SetupState(BaseModel):
    needs_setup: bool


class TotpStartRequest(BaseModel):
    email: str = Field(default="", max_length=320)


class TotpStart(BaseModel):
    """A new two-factor secret to scan, plus a sealed copy the client sends back."""

    secret: str
    otpauth_uri: str
    sealed: str


class SetupRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    sealed: str
    code: str = Field(min_length=6, max_length=8)


class RecoveryCodes(BaseModel):
    recovery_codes: list[str]


class NewRecoveryCodesRequest(BaseModel):
    """Proof it's really you before new recovery codes: the current password or a current
    authenticator code (a recovery code doesn't count)."""

    password: str = Field(default="", max_length=1024)
    code: str = Field(default="", max_length=32, description="A current authenticator code")


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)


class LoginStep(BaseModel):
    """After the password: two-factor is always the next step."""

    next: str = "two_factor"


class TwoFactorRequest(BaseModel):
    code: str = Field(min_length=6, max_length=32, description="Authenticator or recovery code")


class ResetPasswordRequest(BaseModel):
    """Forgotten-password reset with a saved recovery code (no email server needed)."""

    email: EmailStr
    recovery_code: str = Field(min_length=6, max_length=32)
    new_password: str = Field(min_length=12, max_length=256)


class AcceptInvite(SetupRequest):
    token: str


class InviteCreate(BaseModel):
    """The role the invited person gets: Member unless is_admin."""

    is_admin: bool = False


class InviteOut(BaseModel):
    link: str
    expires_at: datetime


class RoleUpdate(BaseModel):
    """True: Admin. False: Member."""

    is_admin: bool


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    name: str | None = None
    is_admin: bool
    created_at: datetime


class NameChange(BaseModel):
    """Settings → Account: what teammates call you on issues (blank clears it)."""

    name: str = Field(max_length=60)


class PasswordChange(BaseModel):
    """Settings → Account: the current password, then the new one."""

    current_password: str = Field(max_length=1024)
    new_password: str = Field(min_length=12, max_length=256)


class EmailMethod(BaseModel):
    """How a new email is confirmed: "link" (a link sent to it, when email is set up in
    Integrations) or "code" (a current authenticator code)."""

    method: str


class EmailChange(BaseModel):
    new_email: EmailStr
    password: str = Field(max_length=1024)
    # Only when the method is "code": a current authenticator code.
    code: str = Field(default="", max_length=32)


class EmailChangeOut(BaseModel):
    # "changed" (done now) or "link_sent" (open the link in the new inbox while logged in).
    status: str
    email: str


class EmailConfirm(BaseModel):
    token: str = Field(max_length=4096)


class TwoFactorMoveStart(BaseModel):
    """Proof before moving two-factor to a new phone: the password and a current code."""

    password: str = Field(max_length=1024)
    code: str = Field(min_length=6, max_length=32)


class TwoFactorMoveConfirm(BaseModel):
    """The sealed new secret from the start step and a code from the new app."""

    sealed: str = Field(max_length=4096)
    code: str = Field(min_length=6, max_length=32)
