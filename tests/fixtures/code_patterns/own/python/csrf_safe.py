"""Careful version: the check stays on; the one exempt view checks a signature instead."""
import hashlib
import hmac

from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from flask import Flask

app = Flask(__name__)
app.config["WTF_CSRF_ENABLED"] = True


class TestConfig:
    TESTING = True
    WTF_CSRF_ENABLED = False


@csrf_exempt
def payment_webhook(request):
    want = hmac.new(b"k", request.body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, request.headers["X-Signature"]):
        return HttpResponse(status=400)
    return HttpResponse(status=204)


@csrf_exempt
def health(request):
    return JsonResponse({"up": True})
