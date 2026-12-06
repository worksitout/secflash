"""Sample for the own-py-massassign rules: every field of a record is the visitor's to set."""
from django import forms
from flask import Flask, request
from rest_framework import serializers

from shop.models import Account, Profile

app = Flask(__name__)


@app.route("/accounts", methods=["POST"])
def create_account():
    account = Account(**request.get_json())  # expect: own-py-massassign
    account.save()
    return {"id": account.id}


@app.route("/profile", methods=["POST"])
def update_profile():
    profile = Profile.query.get(1)
    for field, value in request.json.items():  # expect: own-py-massassign
        setattr(profile, field, value)
    return {"ok": True}


class AccountForm(forms.ModelForm):
    class Meta:
        model = Account
        fields = "__all__"  # expect: own-py-allfields


class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = "__all__"  # expect: own-py-allfields
