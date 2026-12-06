# Image for the SecFlash API (FastAPI under uvicorn). Runs migrations on start.
# Base images pinned by digest (`docker buildx imagetools inspect <image>:<tag>` to bump).
# Uses: pyproject.toml, uv.lock, core/, api/. Used by: docker-compose*.yml (api service).
# python:3.12.15-slim (the 3.12-slim tag on 2026-10-17)
FROM python:3.12.15-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
# uv 0.8.24 (the 0.8 tag on 2026-10-17)
COPY --from=ghcr.io/astral-sh/uv:0.8.24@sha256:1d31be550ff927957472b2a491dc3de1ea9b5c2d319a9cea5b6a48021e2990a6 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY alembic.ini ./
COPY core ./core
COPY api ./api
COPY worker ./worker
RUN uv sync --frozen --no-dev
RUN useradd --system --uid 10001 secflash
# Uploaded files to scan: the api writes them, the worker (another user) reads and deletes
# them. A new volume mounted here takes this folder's mode.
RUN mkdir -p /var/lib/secflash-uploads && chmod 0777 /var/lib/secflash-uploads
# Backup files: the worker writes them, the api lists, serves and deletes them.
RUN mkdir -p /var/lib/secflash-backups && chmod 0777 /var/lib/secflash-backups
USER secflash
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --app-dir api --proxy-headers --forwarded-allow-ips='*'"]
