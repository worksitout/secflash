# Contributing to SecFlash

Thanks for helping. Bug reports, fixes and new checks are all welcome.

## Before you start

- **Security holes go to private reporting, never to a public issue.** See
  [SECURITY.md](SECURITY.md).
- **For anything bigger than a fix, open an issue first** and say what you want to build. That
  saves you work on something that doesn't fit.

## Run it locally

[docs/development.md](docs/development.md) has the steps, with Docker or without. The fake test
site in `tests/site/` has known problems; every check is tested against it.

## Before you open a pull request

Lint, typecheck and tests must pass:

```sh
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
cd web && pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

- **One feature or fix per pull request.**
- **A new check comes with a test** against the fake test site.
- **A new library or tool:** MIT, Apache-2.0 or BSD only, and add it to [NOTICE.md](NOTICE.md).
  Ask in the issue first for anything else.
- Say in the pull request what changed and how you tested it.

## How your pull request is merged

SecFlash is developed in a separate working repository and copied here in batches. When your pull
request is accepted, the change is applied there with you credited as co-author (`Co-authored-by:`
in the commit), and the next sync brings it here. The sync closes your pull request with a link to
it.

## Licence

SecFlash is MIT licensed (see [LICENSE](LICENSE)). By sending a pull request you agree that your
contribution is released under the same licence.
