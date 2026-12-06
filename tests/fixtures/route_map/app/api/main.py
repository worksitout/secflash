# Fixture: a FastAPI service beside the Express one, for the route coverage tests. Never run.
from fastapi import FastAPI

app = FastAPI()


@app.get("/v1/coupons/{code}")
def coupon(code: str, include_expired: bool = False):
    return {"code": code, "include_expired": include_expired}
