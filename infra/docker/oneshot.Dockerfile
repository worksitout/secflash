# Image for the one-shot scan: `docker run --rm ghcr.io/worksitout/secflash-oneshot https://example.com`.
# Look-only checks of one site, no database, no account, no Chromium, Nuclei or ZAP.
# Build from the repo root: `docker build -f infra/docker/oneshot.Dockerfile -t secflash-oneshot .`
# Base images pinned by digest (`docker buildx imagetools inspect <image>:<tag>` to bump);
# Python packages come from uv.lock, without the worker extra.
# Uses: pyproject.toml, uv.lock, core/, api/app/, worker/, oneshot/. Used by: people trying SecFlash.
# python:3.12.15-slim (the 3.12-slim tag on 2026-10-17)
FROM python:3.12.15-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
# uv 0.8.24 (the 0.8 tag on 2026-10-17)
COPY --from=ghcr.io/astral-sh/uv:0.8.24@sha256:1d31be550ff927957472b2a491dc3de1ea9b5c2d319a9cea5b6a48021e2990a6 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY core ./core
COPY api/app ./api/app
COPY worker ./worker
COPY oneshot ./oneshot
RUN uv sync --frozen --no-dev && rm /usr/local/bin/uv
# The SSRF guard's dev-only local switch is never set here; oneshot.cli.entry stops the run if
# someone passes it with `docker run -e`, and SECFLASH_PRODUCTION=1 makes the settings refuse it too.
ENV SECFLASH_PRODUCTION=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 secflash
USER secflash
# An empty folder to run from; mount one here to get a report file (--output).
WORKDIR /work
# -P keeps the working folder off Python's import path, so a mounted folder can't replace code.
ENTRYPOINT ["python", "-P", "-m", "oneshot"]
CMD ["--help"]
