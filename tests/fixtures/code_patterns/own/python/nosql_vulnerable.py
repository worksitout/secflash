"""Sample for own-py-nosql: JSON from the request goes into a MongoDB query as it came."""
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
users = MongoClient().shop.users


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    user = users.find_one({"name": data["name"], "password": data["password"]})  # expect: own-py-nosql
    return {"ok": user is not None}


@app.route("/search", methods=["POST"])
def search():
    return list(users.find(request.json))  # expect: own-py-nosql


@app.route("/older")
def older():
    age = request.args["age"]
    return list(users.find({"$where": "this.age > " + age}))  # expect: own-py-nosql
