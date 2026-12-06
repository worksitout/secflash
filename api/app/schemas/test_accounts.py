"""Shapes of an app's two test accounts for the logged-in visit. Secrets are write-only: the
answer says whether each is set, never what it is.
Uses: pydantic. Used by: app.routes.test_accounts.
"""

from typing import Literal

from pydantic import BaseModel, Field


class TestAccountIn(BaseModel):
    method: Literal["form", "session"] = "form"
    login_url: str | None = Field(default=None, max_length=2048)
    username: str | None = Field(default=None, max_length=255)
    password: str | None = Field(
        default=None, max_length=8192, description="Write-only; kept when left out"
    )
    identifier: str | None = Field(
        default=None, max_length=255, description="The account's email or user ID"
    )
    user_selector: str | None = Field(default=None, max_length=300)
    pass_selector: str | None = Field(default=None, max_length=300)
    submit_selector: str | None = Field(default=None, max_length=300)
    cookie: str | None = Field(
        default=None, max_length=8192, description="Write-only; kept when left out"
    )
    authorization: str | None = Field(
        default=None, max_length=8192, description="Write-only; kept when left out"
    )
    api_origin: str | None = Field(
        default=None, max_length=2048, description="The app's API, when it is on another origin"
    )


class TestAccountOut(BaseModel):
    slot: str
    method: str
    login_url: str | None = None
    username: str | None = None
    identifier: str | None = None
    user_selector: str | None = None
    pass_selector: str | None = None
    submit_selector: str | None = None
    api_origin: str | None = None
    password_set: bool = False
    cookie_set: bool = False
    authorization_set: bool = False
    ready: bool = False


class TestAccountsOut(BaseModel):
    a: TestAccountOut | None = None
    b: TestAccountOut | None = None
    # Both can sign in: full reports then include the logged-in visit.
    ready: bool = False
