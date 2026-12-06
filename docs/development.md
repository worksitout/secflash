# Developing SecFlash

How to run SecFlash locally, the checks every change has to pass, and where the code lives. How
to send a change: [`../CONTRIBUTING.md`](../CONTRIBUTING.md).

## Local development

Needs Docker, or Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 22 with pnpm, and
Postgres 16.

With Docker:

```sh
cp .env.dev.example .env.dev
docker compose -f docker-compose.dev.yml up --build
```

Then open http://localhost:5173. The fake test site with known problems runs at
`http://testsite:8081` inside the stack; add it as an app to see findings.

Without Docker:

```sh
uv sync --extra worker
createdb secflash && createdb secflash_test
export DATABASE_URL=postgresql+psycopg://localhost/secflash SECFLASH_SECRET_KEY=... COOKIE_SECURE=false
uv run alembic upgrade head
uv run uvicorn app.main:app --app-dir api --reload      # api on :8000
uv run python -m worker                                  # worker
cd web && pnpm install && pnpm dev                       # dashboard on :5173
```

The `SECFLASH_SECRET_KEY` in `.env.dev.example` and `tests/conftest.py` is a fixed development
key. Never use it for a real install; `install.sh` writes a random one.

## Checks before every push

```sh
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
cd web && pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

## Docs screenshots

The screenshots in the in-app docs come from the demo data. When a screen changes, take them again:

```sh
node scripts/docs_shots.mjs                    # every shot, light and dark
node scripts/docs_shots.mjs --only add-app     # one shot (add --skip-build to reuse web/dist-demo)
```

Needs Node 22, the web dependencies installed and Chrome or Chromium (set `CHROME_PATH` if it isn't
in the usual place). The shot list is `web/src/pages/docs/shots.json`; the files land in
`web/public/docs/shots/`. Look at every image before you commit it.

## Layout

`core/` shared Python code (findings format, SSRF guard), `api/` FastAPI app and
migrations, `worker/` the job queue and checks, `web/` the React dashboard, `infra/`
Dockerfiles and service config, `tests/` tests and the fake
test site.
