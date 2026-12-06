"""Sample for own-py-csrf-off: Django settings with the CSRF middleware taken out."""
SECRET_KEY = "from-the-environment-in-real-life"
MIDDLEWARE = [  # expect: own-py-csrf-off
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    # "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
