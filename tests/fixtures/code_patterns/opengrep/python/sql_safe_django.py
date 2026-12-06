"""Sample for sf-py-sql: must stay quiet."""
from django.db import connection
from django.http import JsonResponse

from .models import Item


def search(request):
    term = request.GET.get("q")
    rows = Item.objects.raw("SELECT * FROM item WHERE name = %s", [term])
    return JsonResponse({"n": len(list(rows)), "m": Item.objects.filter(name=term).count()})


def by_id(request, pk):
    with connection.cursor() as cur:
        cur.execute(f"SELECT * FROM item WHERE id = {pk}")
    return JsonResponse({})
