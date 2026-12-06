"""Sample for sf-py-ssrf (Flask, Django, FastAPI): must be caught on the marked lines."""
from urllib.request import urlopen

import httpx
import requests
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/preview")
def preview():
    return str(requests.get(request.args["url"]).status_code)  # expect: sf-py-ssrf


def hook(request):
    target = request.POST.get("webhook")
    urlopen(target)  # expect: sf-py-ssrf


@api.get("/proxy")
async def proxy(url: str):
    async with httpx.AsyncClient() as client:
        return (await client.get(url)).text  # expect: sf-py-ssrf


@api.get("/host")
def by_host(host: str):
    return requests.get(f"http://{host}/status").text  # expect: sf-py-ssrf
