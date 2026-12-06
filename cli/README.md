# secflash-cli

The command-line tool for [SecFlash](https://secflash.dev), the self-hosted security scanner. It
needs a SecFlash install of your own.

```
pip install secflash-cli
secflash login
```

`secflash login` opens your SecFlash in the browser with a code; check it and click Allow. In CI
or without a browser, `secflash login --token` takes a token instead (typed, or piped in).

## What it does

- **Blocks bad packages.** `secflash safe npm install <name>` checks a package before it installs:
  known malware and made-up names (a typo of a real package) are stopped.
- **Checks what your AI agent writes.** `secflash setup <agent>` adds hooks to Claude Code, Cursor,
  Codex, Gemini CLI, Copilot or Devin. Each file the agent edits is checked, and each install it
  runs goes through `secflash safe`. `secflash setup` lists the agents.
- **Runs a report from CI.** `secflash-cli scan` starts a scan and waits for it; `secflash-cli
  issues` lists an app's open issues. The token comes from `SECFLASH_TOKEN`.

Docs: [secflash.dev/docs](https://secflash.dev/docs). Source and issues:
[github.com/worksitout/secflash](https://github.com/worksitout/secflash). MIT licence.
