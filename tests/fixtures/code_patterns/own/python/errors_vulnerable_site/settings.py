"""Sample for own-py-errors (Django settings): the developer error page left on."""
import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = True  # expect: own-py-errors
ALLOWED_HOSTS = ["shop.example.com"]
