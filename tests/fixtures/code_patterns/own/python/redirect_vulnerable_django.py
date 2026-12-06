"""Sample for own-py-redirect (Django): the visitor picks where the redirect goes."""
from django.http import HttpResponseRedirect
from django.shortcuts import redirect


def after_login(request):
    return HttpResponseRedirect(request.GET.get("next", "/"))  # expect: own-py-redirect


def leave(request):
    where = request.POST["where"]
    return redirect(where)  # expect: own-py-redirect
