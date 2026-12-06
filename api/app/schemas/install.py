"""Shape of what the dashboard asks about the install itself.

Uses: pydantic. Used by: app.routes.install.
"""

from pydantic import BaseModel


class InstallOut(BaseModel):
    # One customer's box of the hosted version (core.cloud_mode).
    hosted: bool
