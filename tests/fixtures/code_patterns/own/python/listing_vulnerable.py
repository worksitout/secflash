"""Sample for own-py-listing (Django): the media folders served with their file lists."""
from django.urls import re_path
from django.views.static import serve

MEDIA = {"document_root": "media", "show_indexes": True}  # expect: own-py-listing
FILES = dict(document_root="files", show_indexes=True)  # expect: own-py-listing

urlpatterns = [
    re_path(r"^media/(?P<path>.*)$", serve, MEDIA),
    re_path(r"^files/(?P<path>.*)$", serve, FILES),
]
