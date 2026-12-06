<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/secflash-logo-dark.svg">
    <img src="docs/images/secflash-logo-light.svg" alt="SecFlash" width="240">
  </picture>
</p>

<p align="center">SecFlash is a self-hosted security scanner and monitor for your website, code, server and mobile app. It runs over 550 checks, shows what to fix in the exact file, line or setting, and alerts you within minutes when something changes. It runs on your own server or computer, and is free and open source.</p>

<p align="center">
  <a href="https://secflash.dev"><b>Website</b></a> &nbsp;·&nbsp;
  <a href="https://secflash.dev/demo/"><b>Demo</b></a> &nbsp;·&nbsp;
  <a href="https://secflash.dev/docs"><b>Docs</b></a> &nbsp;·&nbsp;
  <a href="https://cyberwiki.secflash.dev"><b>Cyberwiki</b></a> &nbsp;·&nbsp;
  <a href="https://github.com/worksitout/secflash/issues/new/choose"><b>Report a bug</b></a>
</p>

<p align="center">
  <img src="docs/images/dashboard.png" alt="SecFlash: an app's overview with its scores, uptime and open issues" width="900">
</p>

## Contents

- [Install](#install)
- [What you need](#what-you-need)
- [Features](#features)
- [Plugins](#plugins)
- [Your data](#your-data)
- [For developers](#for-developers)
- [Contributing](#contributing)
- [Licence](#licence)

## Install

1. Run this on your server or computer:

   ```sh
   git clone https://github.com/worksitout/secflash.git && cd secflash && ./install.sh
   ```

2. Open the address it prints at the end.
3. Create your account and add your first site.

On a server, run it as `sudo ./install.sh`. To update later, run `./update.sh`. The full guide:
[secflash.dev/docs/install](https://secflash.dev/docs/install).

## What you need

An Ubuntu server with 4 GB of RAM, or your own computer (Linux, Windows with WSL 2, or a Mac). A
64-bit Intel or AMD processor and about 20 GB of free disk. The install script adds Docker if it is
missing.

A domain is optional. Without one, SecFlash runs on the server's IP address with HTTPS, or stays
private and you open it through an SSH tunnel. On your own computer it opens at
`https://secflash.localhost`.

## Features

Over 550 checks across four areas, plus monitoring. A few of them:

- **Repo:** finds leaked keys and unsafe code, and shows the file and line to fix.
- **Your site:** checks what anyone can open from outside, such as an exposed `.env` file.
- **Your server:** checks open ports and SSH settings, and tells you when a new SSH key appears.
- **Mobile:** reads your `.apk` or `.ipa` and finds keys and test addresses left inside.
- **Monitoring and alerts:** downtime and certificate and domain expiry. Over 30 integrations for
  chat, issue trackers, code hosts and cloud.

See the full list of checks in [Issue codes](https://secflash.dev/docs/issue-codes).

## Plugins

SecFlash can also check code while you and your AI agent write it. Each one connects to your own
SecFlash: you sign in once in the browser, or use a token from the MCP page on a machine without one.

- **Agent hooks:** after each file your AI agent edits, SecFlash checks it and hands what it finds
  back to the agent to fix. Before each install the agent runs, it checks the package. Works with
  Claude Code, Cursor, Codex, Gemini CLI, Copilot and Devin:
  [`pip install secflash-cli`](https://pypi.org/project/secflash-cli/), then `secflash login` and
  `secflash setup <agent>`.
- **Safe installs:** `secflash safe npm install <name>` stops known malware and made-up package
  names before they install. `secflash setup shell` does it for every install you type.
- **VS Code add-on:** checks each file you save, underlines what it finds, and hands the fix to
  your agent in one click. Get it on [Open VSX](https://open-vsx.org/extension/secflash/secflash)
  for Cursor, Windsurf and VSCodium.
- **Pre-commit hook:** stops a commit that adds a serious problem. Copy it from the MCP page into
  `.git/hooks/pre-commit`.

Setup for each: [Check as you write](https://secflash.dev/docs/check-as-you-write) and
[Safe installs](https://secflash.dev/docs/safe-installs).

## Your data

No telemetry and no account with us: it runs on your own server, and your data stays there. Every
outside connection is listed in [the docs](https://secflash.dev/docs/data-leaving).

**Only scan apps and servers you own or are clearly authorized to test.**

## For developers

- **Check one site without installing:**
  `docker build -f infra/docker/oneshot.Dockerfile -t secflash-oneshot .` then
  `docker run --rm secflash-oneshot https://example.com`.
- **Re-check after every deploy from CI:** the GitHub Action in this repo and `secflash-cli`.
  Setup: [secflash.dev/docs/ci](https://secflash.dev/docs/ci).
- **Run it locally and the checks before a pull request:**
  [docs/development.md](docs/development.md).

| Folder | What's in it |
| --- | --- |
| `web/` | The dashboard (React) and the docs |
| `api/` | The server behind the dashboard (FastAPI), the MCP endpoint and database migrations |
| `worker/` | The job queue and every scan |
| `core/` | Code the api and the worker share: the findings format, the issue codes, the guard that keeps scans off private addresses |
| `cli/` | `secflash-cli`: the agent hooks, safe installs and the check from CI |
| `editor/vscode/` | The VS Code add-on |
| `oneshot/` | The one-site check without installing |
| `infra/` | Dockerfiles and the config of the tools SecFlash runs (Caddy, Nuclei, ZAP, Gatus and more) |
| `tests/` | The tests and a fake site with known problems that every check runs against |
| `docs/` | Notes for contributors and the findings format |
| `scripts/` | Helper scripts for building data and screenshots |

## Contributing

Bug reports, fixes and new checks are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). Found a
security hole in SecFlash itself? Please report it privately: [SECURITY.md](SECURITY.md).

## Licence

SecFlash is open source under the MIT licence. Copyright 2026 Filip. See [LICENSE](LICENSE); the
open-source tools and data it uses are listed in [NOTICE.md](NOTICE.md).
