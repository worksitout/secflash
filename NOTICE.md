# Notices

SecFlash itself is released under the MIT licence, copyright 2026 Filip (see `LICENSE`).

SecFlash uses the following open-source software. Each is used under its own licence.

## Python (api, worker)

| Package | Licence |
|---|---|
| FastAPI, Uvicorn | MIT, BSD-3-Clause |
| Pydantic, pydantic-settings, email-validator | MIT, Unlicense |
| SQLAlchemy, Alembic | MIT |
| Schemathesis | MIT |
| wafw00f | BSD-3-Clause |
| dnstwist | Apache-2.0 |
| psycopg 3 | LGPL-3.0 (used as a library, not modified) |
| argon2-cffi | MIT |
| pyotp | MIT |
| PyJWT (ID token checks for Sign in with your provider) | MIT |
| prometheus-client (the optional metrics endpoint) | Apache-2.0 and BSD-2-Clause (bundles decorator, BSD-2-Clause) |
| cryptography | Apache-2.0 / BSD-3-Clause |
| HTTPX | BSD-3-Clause |
| maxminddb (reads the country database) | Apache-2.0 |
| Locust (load test) | MIT |
| MCP Python SDK (`mcp`) | MIT |
| dnspython | ISC |
| tzdata (time zones for alert quiet hours) | Apache-2.0 |
| py-tree-sitter, tree-sitter-javascript (parsing JS for the RE checks) | MIT |
| PyYAML (reading compose files and render.yaml in code scans, safe loading only) | MIT |
| androguard (reads an uploaded APK's compiled manifest and resource table) | Apache-2.0 |
| apkInspector, asttokens (with androguard) | Apache-2.0 |
| lxml, networkx, IPython, prompt-toolkit, traitlets, matplotlib-inline, ipython-pygments-lexers (with androguard) | BSD-3-Clause |
| asn1crypto, dataset, loguru, mutf8, pydot, pyparsing, jedi, parso, executing, pure-eval, stack-data, wcwidth (with androguard) | MIT |
| Playwright for Python (and Chromium) | Apache-2.0 (Chromium: BSD-3-Clause and others) |
| psutil (stops a cancelled scan's tools in the worker) | BSD-3-Clause |
| pytest, ruff, mypy, respx (dev only) | MIT, MIT, MIT, BSD-3-Clause |

## Web

| Package | Licence |
|---|---|
| React, React DOM | MIT |
| Vite, @vitejs/plugin-react | MIT |
| TypeScript | Apache-2.0 |
| react-router, TanStack Query, react-hook-form, zod, @hookform/resolvers, sonner, date-fns | MIT |
| cmdk (the Ctrl+K command bar and the docs search) | MIT |
| Tailwind CSS, @tailwindcss/vite | MIT |
| shadcn/ui (copied in), Radix UI (radix-ui) | MIT |
| class-variance-authority | Apache-2.0 |
| clsx, tailwind-merge | MIT |
| Recharts (and its d3 modules) | MIT, ISC, BSD-3-Clause |
| lucide-react | ISC |
| simple-icons (company logos; the logos are trademarks of their owners) | CC0-1.0 |
| qrcode.react | ISC |
| openapi-fetch | MIT |
| Fontsource packages: Plus Jakarta Sans, Space Grotesk, JetBrains Mono | OFL-1.1 |
| ESLint, typescript-eslint, eslint-plugin-react-hooks, Prettier, Vitest, Testing Library, jsdom, openapi-typescript (dev only) | MIT |

## CI command line and GitHub Action (`cli/`, `action.yml`)

| Used | Licence |
|---|---|
| HTTPX and its dependencies httpcore, h11, AnyIO, idna, certifi | BSD-3-Clause, BSD-3-Clause, MIT, MIT, BSD-3-Clause, MPL-2.0 (certifi used unmodified as a library) |
| keyring by Jason R. Coombs (`secflash login` keeps the token in the computer's password store) and its dependencies jaraco.classes, jaraco.functools, jaraco.context (MIT); on Windows pywin32-ctypes (BSD-3-Clause); on Linux SecretStorage (BSD-3-Clause), jeepney (MIT) and cryptography (Apache-2.0 or BSD-3-Clause); on Python before 3.12 importlib_metadata (Apache-2.0) | MIT |
| Python 3.12 slim image (the CLI's Docker image) | PSF |
| actions/setup-python (GitHub, run by the Action) | MIT |

## VS Code add-on (`editor/vscode/`)

The add-on ships only its own code (MIT) and the SecFlash icon; nothing below is in the `.vsix` file.

| Used to build and test it (dev only) | Licence |
|---|---|
| TypeScript | Apache-2.0 |
| @types/vscode, @types/node | MIT |
| @vscode/vsce (packs the `.vsix`) and its dependencies | MIT, ISC, Apache-2.0, BSD, BlueOak-1.0.0, Artistic-2.0 (istextorbinary and its helpers), MIT or GPL-3.0 (jszip, used under MIT), MIT and Zlib (pako); `@vscode/vsce-sign` under the Microsoft Software License Terms |
| @vscode/test-electron (downloads VS Code for the integration test) | MIT |

## Bundled data

| Data | Source | Licence |
|---|---|---|
| Script and domain owners (`worker/data/third-party-web/`) | third-party-web 0.30.0 by Patrick Hulce | MIT |
| Leaked-key rules (`worker/data/gitleaks/gitleaks.toml`) | gitleaks `config/gitleaks.toml` by Zachary Rice | MIT |
| Supplemental AI/payment key rules (`worker/data/gitleaks/secflash-extra.toml`): formats for Groq, OpenRouter, Replicate, ElevenLabs, Mistral, Postmark, Resend and Google Gemini keys | derived from MongoDB Kingfisher rules and Google osv-scalibr Veles detectors (cited per rule in the file); Resend from the vendor's documented prefix | Apache-2.0 |
| Outdated-library signatures (`worker/data/retirejs/`, used for the live site and for libraries copied into a repo) | retire.js `jsrepository-v4.json` by Erlend Oftedal, unchanged, with its `LICENSE.md` and `NOTICE.md` | Apache-2.0 |
| Library call lists (`worker/data/models/`: which library calls take request input and which are dangerous to pass it to, per language) | Derived from the model data files of CodeQL (`*.model.json`, `*.model.yml` under `<language>/ql/lib/`), Copyright (c) 2006-2025 GitHub, Inc., and from the taint stubs of Pysa in pyre-check (`stubs/taint/`, `stubs/third_party_taint/`), Copyright (c) Meta Platforms, Inc. and affiliates. Data files only, at the commits in `worker/data/models/README.md`; both licence texts ship beside the data (`LICENSE-codeql.txt`, `LICENSE-pysa.txt`). The CodeQL and Pysa programs, and CodeQL's queries and libraries, are not used, read or shipped | MIT, MIT |
| DOM leak patterns (`worker/jobs/re_exposure/patterns/`): mostly original; backup and `.env` names and file signatures after nuclei-templates (ProjectDiscovery) and SecLists (Daniel Miessler); secret key-name list and entropy limits after Yelp detect-secrets | nuclei-templates, SecLists, detect-secrets | MIT, MIT, Apache-2.0 |
| Server countries and networks for the data flow map (downloaded monthly into the data folder) | IP Geolocation by DB-IP, https://db-ip.com ("IP to Country Lite" and "IP to ASN Lite") | CC BY 4.0 |
| What a cookie is for and who sets it (`worker/data/cookies/`: name, product, purpose and company only, changed from the original CSV) | Open Cookie Database by Jack Kwakman and contributors, https://github.com/jkwakman/Open-Cookie-Database, with its licence beside the data | Apache-2.0 |
| CDN, firewall service and cloud address ranges (`worker/data/cdncheck/`: merged per provider, changed from the original file) | cdncheck by ProjectDiscovery, Inc., https://github.com/projectdiscovery/cdncheck, with its licence beside the data | MIT |
| Known exploited vulnerabilities (asked hourly, kept in the data folder) | CISA Known Exploited Vulnerabilities catalogue, https://www.cisa.gov/known-exploited-vulnerabilities-catalog | US government work, public domain (CISA's GitHub copy: CC0-1.0) |
| Notes on public exploit code, automatable attacks and impact per CVE (asked per CVE that matched a package, three fields kept in the data folder) | CISA Vulnrichment, https://github.com/cisagov/vulnrichment | CC0-1.0 |
| CVE ids that have an attack module, with the module names (downloaded weekly, cut down in the data folder; no module is downloaded or run) | Metasploit Framework's `db/modules_metadata_base.json`, Copyright 2006-2026 Rapid7, Inc., https://github.com/rapid7/metasploit-framework | BSD-3-Clause |
| Exploit likelihood scores (downloaded daily into the data folder) | EPSS, the Exploit Prediction Scoring System by FIRST, https://www.first.org/epss | Free to use, published by FIRST without registration; credited here as FIRST asks |
| Open source advisories and malicious packages (read hourly, matched advisories kept in the database) | OSV.dev, https://osv.dev | Each record keeps its source's licence, named in the record: CC-BY-4.0, CC0-1.0, Apache-2.0 or MIT per source |
| Hosts seen serving malware (optional, off until `SITE_LIST_URL` is set in `.env`; the list is downloaded with the threat sync and only its host names are kept in the database) | URLhaus by abuse.ch, https://urlhaus.abuse.ch | abuse.ch's terms as read on 2026-11-17: free under fair use, each download needs your own Auth-Key, and commercial or for-profit use may need a paid subscription. The page no longer states CC0. Nothing from the list ships with SecFlash |
| Popular npm package names for the look-alike check (`worker/jobs/installs/popular_npm.txt`, names only) | Candidate names from npm-high-impact 1.13.0 by Titus Wormer, ordered by npm's own weekly download counts (api.npmjs.org) | MIT (npm-high-impact); npm Open Source Terms for the counts |
| Popular PyPI package names for the look-alike check (`worker/jobs/installs/popular_pypi.txt`, names only) | PyPI download counts from PyPI's public BigQuery dataset (https://docs.pypi.org/api/bigquery/), read through ClickHouse's ClickPy copy (https://clickpy.clickhouse.com) | CC BY 4.0 (PyPI) |
| Package facts for safe installs (asked when a package is checked, by name and version; kept in memory for a day) | npm registry and npm's download counts (https://www.npmjs.com), PyPI (https://pypi.org) | npm Open Source Terms and PyPI Terms of Service; no package content is copied |
| Newest public version of each app package (asked at most daily, by package name; the version number is kept in the database) | npm registry, https://www.npmjs.com, and PyPI, https://pypi.org | npm Open Source Terms and PyPI Terms of Service; no package content is copied |
| CVE identifiers and text inside those advisories and the CISA list | The CVE Program, https://www.cve.org | CVE Terms of Use, https://www.cve.org/Legal/TermsOfUse. CVE is a trademark of The MITRE Corporation |

## Programs in the worker image

Run as separate programs; their code is not copied into SecFlash.

| Program | Used for | Licence |
|---|---|---|
| Nuclei and nuclei-templates (ProjectDiscovery) | Exposed files and misconfigurations | MIT |
| OSV-Scanner (Google) | Code scans: packages with known vulnerabilities | Apache-2.0 |
| gitleaks (Zachary Rice) | Code scans: keys in git history, where Betterleaks is not the one that runs | MIT |
| Betterleaks (https://github.com/betterleaks/betterleaks, copyright Zachary Rice) | Code scans: keys in git history and in uploaded files; with key checks on, asks the service that issued a key whether it still works. Unmodified release binary, downloaded from Betterleaks when the image is built | MIT |
| Trivy (Aqua Security) | Code scans: Dockerfile and config misconfigurations, dependency licences and the SBOM, base images (known holes; with deep image scans also keys and settings, using Trivy's Java index `trivy-java-db`) | Apache-2.0 |
| Bandit (PyCQA) and its dependencies PyYAML, rich, markdown-it-py, mdurl, Pygments, stevedore | Code scans: risky patterns in Python source | Apache-2.0 (deps MIT, BSD-2-Clause, Apache-2.0) |
| gosec (Secure Go) | Code scans: risky patterns in Go source | Apache-2.0 |
| zizmor (William Woodruff and contributors) | Code scans: GitHub workflow files | MIT |
| OWASP Noir (https://github.com/owasp-noir/noir) | Code scans: the routes and parameters in the repo's code, for Inventory's Routes tab. Unmodified release binary, run with its AI and probing off | MIT |
| Go toolchain (The Go Authors) | Loading Go packages for gosec | BSD-3-Clause |
| Node.js | Running ESLint for the code scans | MIT |
| ESLint (OpenJS Foundation) and its dependencies, eslint-plugin-security, @typescript-eslint/parser, TypeScript | Code scans: risky patterns in JavaScript and TypeScript source | MIT, Apache-2.0, MIT, Apache-2.0 (deps MIT, Apache-2.0, BSD-2/3-Clause, ISC, BlueOak-1.0.0) |
| Opengrep (https://github.com/opengrep/opengrep, source at that address) | Code scans: request data followed to a dangerous call, inside one file and across files. Unmodified release binary, downloaded from Opengrep when the image is built; the rules in `infra/code-patterns/opengrep` are SecFlash's own (MIT) | LGPL-2.1 (run as its own program, never linked or changed) |
| jadx (skylot and contributors, https://github.com/skylot/jadx) | Build check: turning an uploaded Android build's compiled code back into Java source to read it. Unmodified release jar, downloaded from jadx's own release when the image is built, with its LICENSE and NOTICE kept beside it in `/opt/jadx` | Apache-2.0 |
| OpenJDK 21 Java runtime (Ubuntu's `openjdk-21-jre-headless`, with `ca-certificates-java` and `java-common`) | Running jadx | GPL-2.0 with the Classpath Exception (run as its own program) |
| OWASP ZAP (`zaproxy/zap-stable`) | Deep security scan (baseline and attack mode) | Apache-2.0 |
| git | Cloning the app's repo for code scans | GPL-2.0 (run as its own program) |
| PostgreSQL client 16 (`pg_dump`, The PostgreSQL Global Development Group; Ubuntu's `postgresql-client-16` with `libpq5` and `postgresql-client-common`) | Backup files: dumping the SecFlash database | PostgreSQL License (the `postgresql-client-common` wrapper scripts: GPL-2.0-or-later, run as their own program) |
| OpenSSH client | Server audit: which SSH login methods a server offers | BSD |
| ssh-audit (Joe Testa) | Server audit: weak SSH algorithms, from outside | MIT |
| docker (Python SDK, in the zap-control image) | Running the ZAP container | Apache-2.0 |
| Lynis (CISOfy, in the host-audit image) | Server audit: hardening score, warnings and suggestions | GPL-3.0 (run as its own program) |
| AIDE (in the host-audit image) | Server audit: system files changed since the last audit | GPL-2.0 (run as its own program) |

## Added with the checks of 2026-11-27

| Used | For | Licence |
|---|---|---|
| tlsx (ProjectDiscovery), program in the worker image | TLS check: TLS versions and ciphers a server accepts | MIT |
| poutine (BoostSecurity), program in the worker image | Code scans: GitLab CI, Azure Pipelines and Tekton files | Apache-2.0 |
| YARA-X `yr` (VirusTotal), program in the worker image | Code scans: running the MCP tool text rules | BSD-3-Clause |
| picklescan (Matthieu Maitre), in its own venv in the worker image, run as its own process; includes code from CPython (PSF licence, credited in its `NOTICE.txt`) | Code scans: AI model files that run code when loaded | MIT |
| NumPy, in picklescan's venv in the worker image (picklescan needs it to read `.npy` and `.npz` files); its wheel bundles OpenBLAS and LAPACK (BSD-3-Clause) and the GCC runtime library libgfortran (GPL-3.0-or-later with the GCC Runtime Library Exception 3.1, the same terms as the image's own `libgfortran5` and `libgcc-s1` packages), credited in its `LICENSE.txt` | Code scans: AI model files that run code when loaded | BSD-3-Clause |
| Google CSP Evaluator (npm `csp_evaluator`), run with Node in the worker image | Headers check: grading content security policies | Apache-2.0 |
| MCP tool text rules (`worker/data/mcp-yara/`): seven YARA rule files from Cisco AI Defense's MCP Scanner, unchanged, with its `LICENSE` (`secflash.yara` beside them is SecFlash's own) | Code scans: MCP tool text | Apache-2.0 |
| HSTS preload list names (built into the worker image from Chromium's `transport_security_state_static.json`, names and the subdomain flag only), Copyright The Chromium Authors | Headers check: the browsers' HTTPS-only list | BSD-3-Clause |

## Added with the malware watch of 2026-11-27

| Used | For | Licence |
|---|---|---|
| ReversingLabs YARA rules (`worker/data/malware-yara/`): 309 rule files from reversinglabs/reversinglabs-yara-rules at commit `e0a0be54`, unchanged, with its `LICENSE` (Copyright (c) 2020 ReversingLabs) | Malware watch: known malware in the folders an admin watches on the box SecFlash runs on, run with YARA-X (above) | MIT |

## Services run next to the app

| Service | Licence |
|---|---|
| Gatus (uptime) | Apache-2.0 |
| Caddy (HTTPS and the dashboard's web server) | Apache-2.0 |
| PostgreSQL 16 (Docker image) | PostgreSQL License |
| restic (backups to outside storage, installed on the host) | BSD-2-Clause |
| CrowdSec and its firewall bouncer (optional `crowdsec` profile; bouncer installed on the host) | MIT |
| Diun (optional `diun` profile) | MIT |
| PageSpeed Insights and CrUX APIs (Google) | Google API terms, your own key |

| OpenSSF Scorecard API (package health, optional and off until an admin turns it on) | Data under CDLA-Permissive-2.0 |

## Data

- `core/os_eol.py`: release end dates from endoflife.date (MIT).
- `web/src/lib/attackMatrix.ts`, `web/src/lib/attackCoverage.ts`, `core/codes/attack.py` and the
  `attack` part of `web/src/lib/issueCodes.json`: tactic and technique names and IDs
  from MITRE ATT&CK Enterprise. © 2026 The MITRE Corporation. This work is reproduced and distributed
  with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE
  Corporation. MITRE doesn't endorse SecFlash. The full licence is in `docs/third-party/mitre-attack-license.txt`.
- `core/codes/control_data.json` and the `cwe` part of `web/src/lib/issueCodes.json`: CWE IDs and
  names from MITRE's CWE list (written by `scripts/build_control_labels.py`). Copyright © 2006–2026,
  The MITRE Corporation. CWE is a trademark of The MITRE Corporation. Used under the CWE Terms of
  Use, which grant a non-exclusive, royalty-free licence for research, development and commercial
  use on condition that MITRE's copyright designation and the licence are reproduced; the full
  terms are in `docs/third-party/mitre-cwe-terms.txt`. MITRE doesn't endorse SecFlash.
- `core/codes/control_data.json` and the `nist` part of `web/src/lib/issueCodes.json`: NIST SP
  800-53 Rev. 5 control IDs and titles from NIST's OSCAL content (usnistgov/oscal-content). A work
  of the US government, not subject to copyright in the United States; the repository is also
  released under CC0 1.0. NIST doesn't endorse SecFlash.
