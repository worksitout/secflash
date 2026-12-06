# zap-control: the only service with the Docker socket. Runs the ZAP container for one plan and
# removes it, so the worker never touches the socket. Tiny: Python + the Docker SDK.
# Base image pinned by digest; the Docker SDK by version.
# Uses: infra/zap-control/control.py. Used by: docker-compose.yml (zap-control service).
# python:3.12.15-slim (the 3.12-slim tag on 2026-10-17)
FROM python:3.12.15-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
RUN pip install --no-cache-dir "docker==7.1.0"
COPY infra/zap-control/control.py /app/control.py
WORKDIR /app
# Runs as root because it needs the Docker socket; it only ever runs the fixed ZAP image.
CMD ["python", "control.py"]
