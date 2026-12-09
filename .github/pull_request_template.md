**What changed**

**Why**

**How you tested it**

**Checks**

- [ ] `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest`
- [ ] `cd web && pnpm lint && pnpm typecheck && pnpm test && pnpm build`
- [ ] A new check has a test against the fake test site
