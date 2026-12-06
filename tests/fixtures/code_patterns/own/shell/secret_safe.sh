#!/bin/sh
# Settings for the deploy, read from the environment or files at run time.
export STRIPE_SECRET_KEY="${STRIPE_SECRET_KEY:?set it first}"
API_TOKEN=$(cat /run/secrets/api_token)
DB_PASSWORD_FILE=/run/secrets/db_password
TOKEN_URL=https://auth.example.com/token
SECRET_NAME=shop-prod
DB_PASSWORD=changeme
GITHUB_TOKEN="$CI_GITHUB_TOKEN"
PASS=3
API_TOKEN_EXPIRATION="30 minutes"
enable_token_param="&enable_token=yes"
