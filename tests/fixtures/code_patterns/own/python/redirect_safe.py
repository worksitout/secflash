"""Careful version: only the app's own addresses, or a checked one."""
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    return redirect(url_for("home"))


@app.route("/orders")
def order():
    return redirect("/orders/" + request.args["id"])


@app.route("/find")
def find():
    target = url_for("search")
    words = request.args.get("q") or None
    if words:
        target += "?q=%s" % words
    return redirect(target)


@app.route("/go")
def go():
    kept = {}
    kept["next"] = request.args["next"]
    kept["home"] = "/"
    return redirect(kept["home"])


PAGES = {"/", "/orders", "/account"}


@app.route("/page")
def page():
    target = request.args.get("to")
    if target not in PAGES:
        target = "/"
    return redirect(target)


@app.route("/kind")
def kind():
    target = request.args.get("to")
    if not target:
        target = "/"
        return redirect(target)
    return redirect(url_for("home"))


def after_login(request):
    target = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        target = "/"
    return HttpResponseRedirect(target)


@app.route("/orders/open")
def open_order():
    return redirect(f"{app.config['BASE_URL']}/orders/{request.args['id']}")


@app.route("/shop")
def shop():
    return redirect(settings.SHOP_URL + "/items/" + request.args["item"])
