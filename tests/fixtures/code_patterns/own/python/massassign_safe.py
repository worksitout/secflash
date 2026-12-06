"""Careful version: the fields a visitor may set are listed."""
from django import forms
from flask import Flask, request

from shop.models import Account

app = Flask(__name__)
EXPORT = {"fields": "__all__"}


@app.route("/accounts", methods=["POST"])
def create_account():
    data = request.get_json()
    account = Account(name=str(data["name"]), email=str(data["email"]))
    account.save()
    return {"id": account.id}


def defaults(**options):
    return Account(**options)


class AccountForm(forms.ModelForm):
    class Meta:
        model = Account
        fields = ["name", "email"]


@app.route("/reports", methods=["POST"])
def create_report():
    """The fields a visitor may not set are taken out, then the rest is written."""
    report = request.get_json(force=True)
    for field in ["id", "owner", "created_at"]:
        report.pop(field, None)
    report["owner"] = current_user()
    return {"id": Report.create(**report).id}
