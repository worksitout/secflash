from fastapi import APIRouter, Depends, Request
from openai import OpenAI
from slowapi import Limiter
from slowapi.util import get_remote_address

from .auth import get_current_user

router = APIRouter()
client = OpenAI()
limiter = Limiter(key_func=get_remote_address)


@router.post("/ask")
async def ask(body: dict, user=Depends(get_current_user)):
    out = client.chat.completions.create(
        model="gpt-4o-mini", messages=[{"role": "user", "content": body["q"]}]
    )
    return out


@router.post("/login")
@limiter.limit("5/minute")
async def login(request: Request, form: dict):
    user = find_user(form["email"])
    if not user or not verify(form["password"], user.hash):
        return {"error": "no"}
    return {"token": make_token(user)}
