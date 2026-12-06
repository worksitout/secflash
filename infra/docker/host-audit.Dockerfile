# host-audit: runs Lynis, AIDE, the posture file reads and the malware watch's file reads against
# the server SecFlash runs on (host root mounted read-only at /host). No Docker socket, no network
# tools: it only answers the worker's token-gated POST /run, /files/list and /files/pack.
# Base image pinned by digest; Lynis and AIDE come from Debian's signed apt repository.
# Uses: infra/host-audit/control.py, posture.py, files.py, aide.conf. Used by: docker-compose.yml.
# debian:bookworm-20261005-slim (the bookworm-slim tag on 2026-10-17)
FROM debian:bookworm-20261005-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 lynis aide \
 && rm -rf /var/lib/apt/lists/*
COPY infra/host-audit/control.py infra/host-audit/posture.py infra/host-audit/inventory.py \
     infra/host-audit/containers.py infra/host-audit/accounts.py infra/host-audit/hostfiles.py \
     infra/host-audit/watch.py infra/host-audit/events.py infra/host-audit/logread.py \
     infra/host-audit/logins.py infra/host-audit/logwatch.py infra/host-audit/procs.py \
     infra/host-audit/traffic.py infra/host-audit/updates.py infra/host-audit/files.py /app/
COPY infra/host-audit/aide.conf /etc/secflash/aide.conf
WORKDIR /app
# Runs as root: reading /etc/shadow's permissions, sshd_config and /root/.ssh needs it, and chroot
# needs CAP_SYS_CHROOT. The host root stays read-only; scratch files go to a tmpfs.
CMD ["python3", "control.py"]
