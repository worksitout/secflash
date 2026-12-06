"""Settings, Advanced: the deep image scans switch, the key checks switch and the package health
switch (admins only). Reading and setting them; the code scan asks app.services.scan_options when
it runs, so a change applies from the next scan. The package health lookup (an outside service,
off until switched on) runs on the light worker once a day (app.services.package_health).
Uses: app.services (scan_options, package_health), app.deps. Used by: app.main.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import User
from app.services import package_health, scan_options

router = APIRouter(prefix="/api/settings", tags=["settings"])


class ImageScans(BaseModel):
    # Libraries, keys and settings inside base images are read, not only system packages.
    deep: bool


class KeyChecks(BaseModel):
    # A key found in code is sent to the service that issued it, to ask whether it still works.
    live: bool


class PackageHealthSwitch(BaseModel):
    # Each dependency's repo is looked up on OpenSSF Scorecard once a day.
    on: bool


class PackageHealthState(BaseModel):
    on: bool
    # When it last looked up scores (ISO time), empty when never.
    last_at: str
    # Packages with a score.
    packages: int


@router.get("/image-scans", response_model=ImageScans)
def read_image_scans(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> ImageScans:
    return ImageScans(deep=scan_options.deep_image_scans(db))


@router.put("/image-scans", response_model=ImageScans)
def set_image_scans(
    body: ImageScans, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> ImageScans:
    scan_options.set_deep_image_scans(db, body.deep, user)
    db.commit()
    return ImageScans(deep=scan_options.deep_image_scans(db))


@router.get("/key-checks", response_model=KeyChecks)
def read_key_checks(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> KeyChecks:
    return KeyChecks(live=scan_options.key_checks(db))


@router.put("/key-checks", response_model=KeyChecks)
def set_key_checks(
    body: KeyChecks, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> KeyChecks:
    scan_options.set_key_checks(db, body.live, user)
    db.commit()
    return KeyChecks(live=scan_options.key_checks(db))


@router.get("/package-health", response_model=PackageHealthState)
def read_package_health(
    db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> PackageHealthState:
    return PackageHealthState(**package_health.status(db))


@router.put("/package-health", response_model=PackageHealthState)
def set_package_health(
    body: PackageHealthSwitch, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> PackageHealthState:
    package_health.set_on(db, body.on, user)
    db.commit()
    return PackageHealthState(**package_health.status(db))
