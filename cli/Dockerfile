# Image for secflash-cli: `docker run --rm -e SECFLASH_TOKEN ghcr.io/worksitout/secflash-cli scan ...`
# Build from this folder: `docker build -t ghcr.io/worksitout/secflash-cli cli/`. Base image pinned
# by digest; httpx and its dependencies by version (the ones in the root uv.lock).
# Uses: cli/pyproject.toml, cli/secflash_cli/. Used by: people running the CLI without Python.
# python:3.12.15-slim (the 3.12-slim tag on 2026-10-17)
FROM python:3.12.15-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
WORKDIR /src
COPY pyproject.toml ./
COPY secflash_cli ./secflash_cli
RUN pip install --no-cache-dir "httpx==0.28.1" "httpcore==1.0.9" "h11==0.16.0" \
        "anyio==4.15.1" "idna==3.20" "certifi==2026.7.22" \
    && pip install --no-cache-dir --no-deps . \
    && rm -rf /src
RUN useradd --system --uid 10001 secflash
USER secflash
WORKDIR /work
ENTRYPOINT ["secflash-cli"]
CMD ["--help"]
