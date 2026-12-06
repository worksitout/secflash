# Image for the SecFlash worker: runs queued checks. Has Playwright's Chromium, Nuclei, a pinned
# nuclei-templates release, git + the code scanners (OSV-Scanner, Betterleaks, gitleaks, Trivy, Bandit,
# ESLint, gosec, Opengrep, zizmor, poutine, picklescan, YARA-X, OWASP Noir), tlsx, Google's CSP
# Evaluator and the browsers' HTTPS-only list, jadx on a Java runtime for uploaded Android builds,
# and pg_dump for backup files. The base images are pinned by digest and every download is checked
# against the publisher's SHA-256.
# Uses: pyproject.toml, core/, api/, worker/, infra/. Used by: docker-compose*.yml (worker
# service). Never mounts the Docker socket.
#
# Bumping a version: change the ARG and its SHA256 together, both from the release's own checksum
# file (for example nuclei_<v>_checksums.txt, nuclei-templates-<v>_checksums.txt). A base image's
# digest comes from `docker buildx imagetools inspect <image>:<tag>`.

# mcr.microsoft.com/playwright/python:v1.56.0-noble
FROM mcr.microsoft.com/playwright/python:v1.56.0-noble@sha256:a7f6cf3ae520c9d670ad956572c13747ed5abdbba5123a01526f873ed1662528
# uv 0.8.24 (the 0.8 tag on 2026-10-17)
COPY --from=ghcr.io/astral-sh/uv:0.8.24@sha256:1d31be550ff927957472b2a491dc3de1ea9b5c2d319a9cea5b6a48021e2990a6 /uv /usr/local/bin/uv

# Nuclei and a fixed nuclei-templates release (MIT). The templates are the release's tag archive,
# checked against nuclei-templates-<v>_checksums.txt, so a build always gets the same templates.
# After install the worker refreshes them weekly with `nuclei -ut` into the nuclei-templates
# volume (worker/maintenance.py); that runtime refresh is Nuclei's own update, not this pin. The
# volume is seeded from this image only while it is empty.
ARG NUCLEI_VERSION=3.4.10
ARG NUCLEI_SHA256=234c12cc5288af071abdcd6f854245b6067345556e1235cf96b76725c1004357
ARG NUCLEI_TEMPLATES_VERSION=10.5.0
ARG NUCLEI_TEMPLATES_SHA256=80fbabceca095fac40afecc7f023748df22b9576b9ff10a4422bd2fbf81f9a41
RUN apt-get update && apt-get install -y --no-install-recommends unzip ca-certificates curl \
 && curl -fsSL -o /tmp/nuclei.zip \
    "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
 && echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c - \
 && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip \
 && curl -fsSL -o /tmp/nuclei-templates.tgz \
    "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz" \
 && echo "${NUCLEI_TEMPLATES_SHA256}  /tmp/nuclei-templates.tgz" | sha256sum -c - \
 && mkdir -p /opt/nuclei-templates \
 && tar -xzf /tmp/nuclei-templates.tgz --strip-components=1 -C /opt/nuclei-templates \
 && rm /tmp/nuclei-templates.tgz \
 && test -f /opt/nuclei-templates/templates-checksum.txt \
 && chown -R pwuser /opt/nuclei-templates \
 && apt-get purge -y unzip && rm -rf /var/lib/apt/lists/*

# Code scanners: separate programs that read the cloned repo (Apache-2.0, MIT, MIT, Apache-2.0).
# Checksums from osv-scanner_SHA256SUMS, gitleaks_<v>_checksums.txt, trivy_<v>_checksums.txt.
# Betterleaks (github.com/betterleaks/betterleaks, MIT, by gitleaks' authors) reads code for
# leaked keys in gitleaks' place (worker/jobs/secret_tool.py). gitleaks stays in the image beside
# it: SECFLASH_SECRET_SCANNER=gitleaks runs the old one, to compare the two on the same repo.
# Checksum from the release's checksums.txt, the same value GitHub lists as the asset's digest.
# 1.10.1 is the newest 1.x release (12 November 2026). 2.x renames commands and flags
# (`--validation` becomes `--validate`): change secret_tool.py with the pin, and read the new
# release's rules again for where a key check may send a request.
ARG OSV_SCANNER_VERSION=2.6.0
ARG OSV_SCANNER_SHA256=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG BETTERLEAKS_VERSION=1.10.1
ARG BETTERLEAKS_SHA256=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e
ARG TRIVY_VERSION=0.75.0
ARG TRIVY_SHA256=c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client \
 && curl -fsSL -o /usr/local/bin/osv-scanner \
    "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
 && echo "${OSV_SCANNER_SHA256}  /usr/local/bin/osv-scanner" | sha256sum -c - \
 && chmod 755 /usr/local/bin/osv-scanner \
 && curl -fsSL -o /tmp/gitleaks.tgz \
    "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && rm /tmp/gitleaks.tgz \
 && curl -fsSL -o /tmp/betterleaks.tgz \
    "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${BETTERLEAKS_SHA256}  /tmp/betterleaks.tgz" | sha256sum -c - \
 && tar -xzf /tmp/betterleaks.tgz -C /usr/local/bin betterleaks && rm /tmp/betterleaks.tgz \
 && curl -fsSL -o /tmp/trivy.tgz \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
 && echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c - \
 && tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy && rm /tmp/trivy.tgz \
 && rm -rf /var/lib/apt/lists/*
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates DATA_DIR=/var/lib/secflash
# Owned by pwuser so the named volumes mounted here start writable for the worker.
RUN mkdir -p /var/lib/secflash /gatus-config && chown pwuser /var/lib/secflash /gatus-config
# Uploaded files to scan, written by the api (another user): see docker-compose.yml.
RUN mkdir -p /var/lib/secflash-uploads && chmod 0777 /var/lib/secflash-uploads
# Backup files (worker/jobs/backup.py): pg_dump from Ubuntu's own PostgreSQL 16 client package
# (PostgreSQL licence), the same major version as the postgres service in docker-compose.yml;
# bump both together. The worker writes the files and the api (another user) serves and deletes
# them, so the folder is open to both like the uploads one. The files are encrypted.
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client-16 \
 && rm -rf /var/lib/apt/lists/* && pg_dump --version \
 && mkdir -p /var/lib/secflash-backups && chmod 0777 /var/lib/secflash-backups
# --- Code pattern scanners (worker/jobs/code_patterns) ----------------------------------------
# Risky patterns in the repo's own source: Bandit (Python, Apache-2.0), ESLint with our fixed
# rules (JS/TS; ESLint MIT, eslint-plugin-security Apache-2.0, typescript-eslint MIT) on Node
# (MIT), gosec (Go, Apache-2.0) with the Go toolchain it needs to load packages (BSD-3-Clause).
# Checksums: Go from go.dev/dl, gosec from its release checksums file, Node from nodejs.org
# SHASUMS256.txt; Bandit and the npm packages are pinned by hash in infra/code-patterns
# (--require-hashes, npm ci with the lockfile's integrity, no install scripts). Go stays at
# 1.26: gosec 2.29 couldn't read Go 1.27's type data, and 2.30 is not yet tried with Go 1.27.
# Opengrep (LGPL-2.1, https://github.com/opengrep/opengrep): the unmodified release binary, fetched
# from Opengrep's own release at build time and run only as a separate program, never linked or
# patched. Its release has signatures but no checksum file: the SHA-256 is the digest GitHub lists
# for the asset (gh api repos/opengrep/opengrep/releases/tags/v<v>), checked here against a download.
# From 2.0.0 the Linux asset is one static binary per architecture, opengrep_linux_x86 (about
# 161 MB); the opengrep_manylinux_x86 of 1.x is gone.
ARG OPENGREP_VERSION=2.0.0
ARG OPENGREP_SHA256=37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0
ARG GO_VERSION=1.26.9
ARG GO_SHA256=42d158b4d8f7b61ac0a830567c940a86098fb7aac52e467a5ebec03ef5cc2f8d
ARG GOSEC_VERSION=2.30.0
ARG GOSEC_SHA256=3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb
ARG NODE_VERSION=24.21.0
ARG NODE_SHA256=6e1db87ef58b8819e5d5402eff1536491b18edd8eb7bee5ef7897876e88dc5ff
COPY infra/code-patterns/bandit-requirements.txt infra/code-patterns/eslint/package.json \
     infra/code-patterns/eslint/package-lock.json infra/code-patterns/eslint/run-eslint.mjs \
     infra/code-patterns/eslint/sfc.mjs infra/code-patterns/eslint/sf-rules.mjs \
     infra/code-patterns/eslint/values.mjs infra/code-patterns/eslint/slow-regex.mjs \
     infra/code-patterns/eslint/html-safe.mjs \
     /tmp/code-patterns/
RUN curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
 && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
 && tar -xzf /tmp/go.tgz -C /usr/local && rm /tmp/go.tgz \
 && ln -s /usr/local/go/bin/go /usr/local/bin/go \
 && curl -fsSL -o /tmp/gosec.tgz \
    "https://github.com/securego/gosec/releases/download/v${GOSEC_VERSION}/gosec_${GOSEC_VERSION}_linux_amd64.tar.gz" \
 && echo "${GOSEC_SHA256}  /tmp/gosec.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gosec.tgz -C /usr/local/bin gosec && rm /tmp/gosec.tgz \
 && curl -fsSL -o /usr/local/bin/opengrep \
    "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86" \
 && echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c - \
 && chmod 755 /usr/local/bin/opengrep \
 && curl -fsSL -o /tmp/node.tgz \
    "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.gz" \
 && echo "${NODE_SHA256}  /tmp/node.tgz" | sha256sum -c - \
 && mkdir -p /opt/node && tar -xzf /tmp/node.tgz -C /opt/node --strip-components=1 \
 && rm /tmp/node.tgz && ln -s /opt/node/bin/node /usr/local/bin/node \
 && uv venv -q /opt/bandit --python /usr/bin/python3 \
 && uv pip install -q --python /opt/bandit/bin/python --require-hashes \
    -r /tmp/code-patterns/bandit-requirements.txt \
 && ln -s /opt/bandit/bin/bandit /usr/local/bin/bandit \
 && mkdir -p /opt/secflash-eslint \
 && cp /tmp/code-patterns/package.json /tmp/code-patterns/package-lock.json \
    /tmp/code-patterns/run-eslint.mjs /tmp/code-patterns/sfc.mjs \
    /tmp/code-patterns/sf-rules.mjs /tmp/code-patterns/values.mjs \
    /tmp/code-patterns/slow-regex.mjs /tmp/code-patterns/html-safe.mjs \
    /opt/secflash-eslint/ \
 && PATH=/opt/node/bin:$PATH npm ci --prefix /opt/secflash-eslint --ignore-scripts \
    --no-audit --no-fund \
 && rm -rf /tmp/code-patterns /root/.npm /root/.cache/uv \
 && go version && gosec -version && bandit --version && node --version && opengrep --version
# --- end of the code pattern scanners ---------------------------------------------------------
# zizmor (MIT), GitHub workflow files in the code scan (worker/jobs/code_workflows.py). It runs
# offline. zizmor publishes no checksums file: the SHA-256 is the GitHub release asset's digest
# (gh api repos/zizmorcore/zizmor/releases/tags/v<v> --jq '.assets[].digest').
ARG ZIZMOR_VERSION=1.31.1
ARG ZIZMOR_SHA256=d185f726bdaf92df78273217dfdd24ebcd6b0ef48cf3ce776ff5762b6e138c99
RUN curl -fsSL -o /tmp/zizmor.tgz \
    "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-x86_64-unknown-linux-gnu.tar.gz" \
 && echo "${ZIZMOR_SHA256}  /tmp/zizmor.tgz" | sha256sum -c - \
 && tar -xzf /tmp/zizmor.tgz -C /usr/local/bin zizmor && rm /tmp/zizmor.tgz \
 && zizmor --version && prlimit --version
# OWASP Noir (MIT, https://github.com/owasp-noir/noir) lists every route in the repo's code for
# the Routes tab (worker/jobs/code_noir.py): a static read, its AI and probing never switched on.
# The release's single static Linux binary (about 73 MB). No checksums file: the SHA-256 is the
# digest GitHub lists for the asset (gh api repos/owasp-noir/noir/releases/tags/v<v>).
ARG NOIR_VERSION=1.5.0
ARG NOIR_SHA256=4e176c92ee16f60fafd3be7ea6f605d82d3f27c39704a3f875cbed5bd050dc70
RUN curl -fsSL -o /usr/local/bin/noir \
    "https://github.com/owasp-noir/noir/releases/download/v${NOIR_VERSION}/noir-v${NOIR_VERSION}-linux-x86_64" \
 && echo "${NOIR_SHA256}  /usr/local/bin/noir" | sha256sum -c - \
 && chmod 755 /usr/local/bin/noir \
 && NOIR_HOME=/tmp/noir-home noir --version && rm -rf /tmp/noir-home
# jadx (Apache-2.0, https://github.com/skylot/jadx) turns the compiled code of an uploaded Android
# build back into Java source for the build check (worker/jobs/build/decompile.py). Only its jar
# is kept (lib/jadx-<v>-all.jar, about 81 MB; the launcher scripts are not used: the worker
# starts Java itself with its own memory limits), with jadx's LICENSE and NOTICE beside it. The
# release has no checksums file: the SHA-256 is the digest GitHub lists for the zip
# (gh api repos/skylot/jadx/releases/tags/v<v> --jq '.assets[].digest').
# jadx needs Java 11 or later: Ubuntu's own openjdk-21-jre-headless (about 199 MB installed),
# licensed GPL-2.0 with the Classpath Exception and run only as a separate program. It comes from
# the distribution's package archive like postgresql-client above, so it is not pinned by hash.
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-21-jre-headless unzip \
 && curl -fsSL -o /tmp/jadx.zip \
    "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c - \
 && mkdir -p /opt/jadx \
 && unzip -p /tmp/jadx.zip "lib/jadx-${JADX_VERSION}-all.jar" > /opt/jadx/jadx.jar \
 && unzip -p /tmp/jadx.zip LICENSE > /opt/jadx/LICENSE \
 && unzip -p /tmp/jadx.zip NOTICE > /opt/jadx/NOTICE \
 && rm /tmp/jadx.zip && apt-get purge -y unzip && rm -rf /var/lib/apt/lists/* \
 && java -version && java -Xmx256m -cp /opt/jadx/jadx.jar jadx.cli.JadxCLI --version
# --- New checks of 2026-11-27 (branch work/new-checks) ----------------------------------------
# tlsx (ProjectDiscovery, MIT): SecFlash's own TLS look (worker/jobs/tls_local.py). Checksum from
# tlsx_<v>_checksums.txt. poutine (BoostSecurity, Apache-2.0): GitLab CI, Azure Pipelines and
# Tekton files in the code scan (worker/jobs/code_pipelines.py). Checksum from
# poutine_<v>_checksums.txt. YARA-X's `yr` (VirusTotal, BSD-3-Clause): runs Cisco's MCP Scanner
# rules (worker/data/mcp-yara, Apache-2.0) on MCP tool text (worker/jobs/code_mcp_text.py). YARA-X
# publishes no checksums file: the SHA-256 is the GitHub release asset's digest
# (gh api repos/VirusTotal/yara-x/releases/tags/v<v> --jq '.assets[].digest'). Each is the newest
# release at least two weeks old on 2026-11-27. About 31 MB, 42 MB and 32 MB unpacked.
ARG TLSX_VERSION=1.4.0
ARG TLSX_SHA256=05628cec246e292e2f9afc6e7bc5de95aaa0fbe78fd556d5ad220b9f4702d364
ARG POUTINE_VERSION=1.1.6
ARG POUTINE_SHA256=abde716599a65608b023a69ed9316e5f083a7bca48612151c2720835883757ea
ARG YARAX_VERSION=1.23.0
ARG YARAX_SHA256=da0c17f23fc743dcd44ad6d3135c906a4c0d197685b661c4cdc923c2f8967a64
# Chromium's HSTS preload list (BSD-3-Clause) at one commit, reduced to names for the headers
# check (worker/jobs/security/hsts_preload.py); the 10.6 MB JSON is deleted after. Checksum of the
# file at that commit, checked against a download on 2026-11-27.
ARG HSTS_COMMIT=ae2874435a43aeef98ad724bcd90b06d07d1d8c8
ARG HSTS_SHA256=cd71340083f6a886d6e364de481a7ab9894a6724d43ecbf34a9ce25d4b4e72a5
# picklescan (MIT) in its own venv, hash-pinned (worker/jobs/code_models.py), and Google's CSP
# Evaluator (Apache-2.0) from the npm lockfile with its integrity, no install scripts
# (worker/jobs/security/csp_grade.py).
COPY infra/model-scan/requirements.txt /tmp/model-scan/requirements.txt
COPY infra/hsts-preload/reduce.py /tmp/hsts/reduce.py
COPY infra/csp-evaluator/package.json infra/csp-evaluator/package-lock.json \
     infra/csp-evaluator/run-csp.mjs /opt/secflash-csp/
RUN apt-get update && apt-get install -y --no-install-recommends unzip \
 && curl -fsSL -o /tmp/tlsx.zip \
    "https://github.com/projectdiscovery/tlsx/releases/download/v${TLSX_VERSION}/tlsx_${TLSX_VERSION}_linux_amd64.zip" \
 && echo "${TLSX_SHA256}  /tmp/tlsx.zip" | sha256sum -c - \
 && unzip -o /tmp/tlsx.zip tlsx -d /usr/local/bin && rm /tmp/tlsx.zip \
 && curl -fsSL -o /tmp/poutine.tgz \
    "https://github.com/boostsecurityio/poutine/releases/download/v${POUTINE_VERSION}/poutine_Linux_x86_64.tar.gz" \
 && echo "${POUTINE_SHA256}  /tmp/poutine.tgz" | sha256sum -c - \
 && tar -xzf /tmp/poutine.tgz -C /usr/local/bin poutine && rm /tmp/poutine.tgz \
 && curl -fsSL -o /tmp/yara-x.tgz \
    "https://github.com/VirusTotal/yara-x/releases/download/v${YARAX_VERSION}/yara-x-v${YARAX_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
 && echo "${YARAX_SHA256}  /tmp/yara-x.tgz" | sha256sum -c - \
 && tar -xzf /tmp/yara-x.tgz -C /usr/local/bin yr && rm /tmp/yara-x.tgz \
 && curl -fsSL --retry 6 --retry-delay 20 --retry-all-errors -o /tmp/hsts/hsts.json \
    "https://raw.githubusercontent.com/chromium/chromium/${HSTS_COMMIT}/net/http/transport_security_state_static.json" \
 && echo "${HSTS_SHA256}  /tmp/hsts/hsts.json" | sha256sum -c - \
 && mkdir -p /opt/secflash-hsts \
 && /usr/bin/python3 -I /tmp/hsts/reduce.py /tmp/hsts/hsts.json /opt/secflash-hsts/preload.txt \
 && rm -rf /tmp/hsts \
 && uv venv -q /opt/picklescan --python /usr/bin/python3 \
 && uv pip install -q --python /opt/picklescan/bin/python --require-hashes \
    -r /tmp/model-scan/requirements.txt \
 && PATH=/opt/node/bin:$PATH npm ci --prefix /opt/secflash-csp --ignore-scripts \
    --no-audit --no-fund \
 && rm -rf /tmp/model-scan /root/.npm /root/.cache/uv \
 && apt-get purge -y unzip && rm -rf /var/lib/apt/lists/* \
 && tlsx -version 2>&1 | tail -1 && poutine version | head -1 && yr --version \
 && /opt/picklescan/bin/python -I -c "import picklescan.scanner" \
 && echo '["default-src *"]' | node /opt/secflash-csp/run-csp.mjs
# --- end of the new checks of 2026-11-27 -------------------------------------------------------
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --extra worker --no-install-project --python /usr/bin/python3
COPY alembic.ini ./
COPY core ./core
COPY api ./api
COPY worker ./worker
COPY infra ./infra
RUN uv sync --frozen --no-dev --extra worker --python /usr/bin/python3
USER pwuser
CMD ["python", "-m", "worker"]
