"""Sample for sf-py-shell (Flask, Django, FastAPI): must be caught on the marked lines."""
import asyncio
import os
import subprocess

from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    os.system("ping -c 1 " + host)  # expect: sf-py-shell
    return "ok"


def convert(request):
    name = request.GET["name"]
    subprocess.run(f"convert {name} out.png", shell=True)  # expect: sf-py-shell


@api.get("/dig")
async def dig(host: str):
    await asyncio.create_subprocess_shell("dig " + host)  # expect: sf-py-shell
    return {}
