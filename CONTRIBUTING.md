# Contributing to SecFlash

Thanks for helping. Bug reports, fixes and new checks are all welcome.

## Before you start

- **Found a security hole?** Please report it privately, as [SECURITY.md](SECURITY.md) describes,
  so it can be fixed before it's public.
- **For anything bigger than a fix, open an issue first** and say what you want to build. That
  saves you work on something that doesn't fit.

## Run it locally

[docs/development.md](docs/development.md) has the steps, with Docker or without. The fake test
site in `tests/site/` has known problems.

## Before you open a pull request

Lint, typecheck and tests must pass:

```sh
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
cd web && pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

- **A new check comes with a test** against the fake test site.
- Say in the pull request what changed and how you tested it.

## Licence

SecFlash is MIT licensed (see [LICENSE](LICENSE)). By sending a pull request you agree that your
contribution is released under the same licence.
