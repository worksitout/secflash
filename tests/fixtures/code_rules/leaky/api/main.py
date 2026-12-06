from fastapi import APIRouter
from openai import OpenAI

router = APIRouter()
client = OpenAI()


@router.post("/ask")
async def ask(body: dict):
    out = client.chat.completions.create(
        model="gpt-4o-mini", messages=[{"role": "user", "content": body["q"]}]
    )
    return out


@router.post("/login")
async def login(form: dict):
    user = find_user(form["email"])
    if not user or not verify(form["password"], user.hash):
        return {"error": "no"}
    return {"token": make_token(user)}
