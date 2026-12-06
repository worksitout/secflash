"""Sample for sf-py-sql: must stay quiet."""
from fastapi import APIRouter, Depends
from sqlalchemy import text

from .db import get_session

router = APIRouter()


@router.get("/items")
def items(q: str, session=Depends(get_session)):
    return session.execute(text("SELECT * FROM item WHERE name = :q"), {"q": q}).all()


@router.get("/items/{item_id}")
async def one(item_id: int, session=Depends(get_session)):
    return session.execute(text(f"SELECT * FROM item WHERE id = {item_id}")).first()
