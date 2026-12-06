"""Sample for sf-py-sql (FastAPI, SQLAlchemy): must be caught on the marked lines."""
from fastapi import APIRouter, Query, Request
from pydantic import BaseModel
from sqlalchemy import text

from .db import session

router = APIRouter()


class Item(BaseModel):
    name: str


@router.get("/items")
def items(q: str = Query(None)):
    return session.execute(text("SELECT * FROM item WHERE name = '" + q + "'")).all()  # expect: sf-py-sql


@router.get("/items/{slug}")
async def one(slug: str):
    return session.execute(text(f"SELECT * FROM item WHERE slug = '{slug}'")).first()  # expect: sf-py-sql


@router.post("/items")
async def add(item: Item):
    session.execute(text(f"INSERT INTO item VALUES ('{item.name}')"))  # expect: sf-py-sql
    return {}


@router.post("/raw")
async def raw(request: Request):
    body = await request.json()
    session.execute(text(f"SELECT * FROM item WHERE name = '{body['name']}'"))  # expect: sf-py-sql
    return {}
