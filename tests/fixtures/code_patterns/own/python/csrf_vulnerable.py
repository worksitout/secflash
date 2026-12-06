"""Sample for the own-py-csrf rules: the cross-site request check taken off."""
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from flask import Flask

from shop.models import Address

app = Flask(__name__)
app.config["WTF_CSRF_ENABLED"] = False  # expect: own-py-csrf-off


@csrf_exempt  # expect: own-py-csrf-exempt
def change_address(request):
    address = Address.objects.get(user=request.user)
    address.street = request.POST["street"]
    address.save()
    return JsonResponse({"ok": True})
