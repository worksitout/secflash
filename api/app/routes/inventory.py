"""The Inventory page's answers: an app's short lists, its dependencies and its attack surface
map, a server's packages. Any logged-in user may read them. Nothing here starts work; the scans,
the threat sync and the daily newest-version check fill these tables.

Uses: app.schemas (inventory, inventory_extras, surface_map), app.services (inventory,
inventory_ai, inventory_data_map, inventory_lists, inventory_routes, surface_map), app.routes
(apps, servers).
Used by: app.main.
"""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User
from app.routes.apps import get_app
from app.routes.servers import get_server_or_404
from app.schemas.inventory import DataMap, InventoryLists, PackagePage
from app.schemas.inventory_extras import AiInventory, RouteCoverage
from app.schemas.surface_map import SurfaceMap
from app.services import (
    inventory,
    inventory_ai,
    inventory_data_map,
    inventory_lists,
    inventory_routes,
    surface_map,
)

router = APIRouter(tags=["inventory"])
Filter = Literal["all", "threat", "outdated", "dev", "low_health"]
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0)]


@router.get("/api/apps/{app_id}/inventory", response_model=InventoryLists)
def app_inventory(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return inventory_lists.lists(db, get_app(db, app_id))


@router.get("/api/apps/{app_id}/inventory/data-map", response_model=DataMap)
def app_data_map(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    """The visitor data map: which script sends which kind of data to which company."""
    return inventory_data_map.data_map(db, get_app(db, app_id))


@router.get("/api/apps/{app_id}/inventory/routes", response_model=RouteCoverage)
def app_routes(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    """Routes in the code against what the scans reached and the repo's OpenAPI file."""
    return inventory_routes.build(db, get_app(db, app_id))


@router.get("/api/apps/{app_id}/inventory/ai", response_model=AiInventory)
def app_ai(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    """The AI SDKs, models, agent frameworks, agent tools and MCP servers in the repo."""
    return inventory_ai.build(db, get_app(db, app_id))


@router.get("/api/apps/{app_id}/inventory/surface-map", response_model=SurfaceMap)
def app_surface_map(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return surface_map.build(db, get_app(db, app_id))


@router.get("/api/apps/{app_id}/inventory/dependencies", response_model=PackagePage)
def app_dependencies(
    app_id: int,
    q: str = "",
    filter: Filter = "all",  # noqa: A002 (the query parameter's name)
    limit: Limit = 50,
    offset: Offset = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    return inventory.dependencies(db, app, q=q, chosen=filter, limit=limit, offset=offset)


@router.get("/api/servers/{server_id}/inventory/packages", response_model=PackagePage)
def server_packages(
    server_id: int,
    q: str = "",
    filter: Filter = "all",  # noqa: A002 (the query parameter's name)
    limit: Limit = 50,
    offset: Offset = 0,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    server = get_server_or_404(db, server_id)
    return inventory.server_packages(db, server, q=q, chosen=filter, limit=limit, offset=offset)
