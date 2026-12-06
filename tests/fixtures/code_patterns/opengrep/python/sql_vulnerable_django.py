"""Sample for sf-py-sql (Django): must be caught on the marked lines."""
from django.db import connection
from django.db.models.expressions import RawSQL
from django.http import JsonResponse

from .models import Item


def search(request):
    term = request.GET.get("q")
    rows = Item.objects.raw("SELECT * FROM item WHERE name = '%s'" % term)  # expect: sf-py-sql
    return JsonResponse({"n": len(list(rows))})


def by_slug(request, slug):
    with connection.cursor() as cur:
        cur.execute(f"SELECT * FROM item WHERE slug = '{slug}'")  # expect: sf-py-sql
    return JsonResponse({})


def ordered(request):
    field = request.POST["sort"]
    rows = Item.objects.annotate(v=RawSQL("SELECT " + field, []))  # expect: sf-py-sql
    return JsonResponse({"n": rows.count()})
