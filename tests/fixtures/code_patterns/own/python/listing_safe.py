"""Careful counterpart of listing_vulnerable.py: the files are served, the folder is not listed."""
from django.urls import re_path
from django.views.static import serve

urlpatterns = [
    re_path(r"^media/(?P<path>.*)$", serve, {"document_root": "media", "show_indexes": False}),
]
