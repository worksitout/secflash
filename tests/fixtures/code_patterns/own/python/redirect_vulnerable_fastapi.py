"""Sample for own-py-redirect (FastAPI): a route parameter is the redirect's address."""
from fastapi import FastAPI
from fastapi.responses import RedirectResponse

app = FastAPI()


@app.get("/go")
def go(next: str):
    return RedirectResponse(url=next)  # expect: own-py-redirect
