"""Careful version: each value is turned into text or a number first."""
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
users = MongoClient().shop.users


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    name = str(data["name"])
    user = users.find_one({"name": name, "active": True})
    return {"ok": user is not None}


@app.route("/older")
def older():
    age = int(request.args["age"])
    return list(users.find({"age": {"$gt": age}}))


@app.route("/by-city")
def by_city():
    # A query string value is always text: it can't hold an operator.
    return list(users.find({"city": request.args["city"]}))
