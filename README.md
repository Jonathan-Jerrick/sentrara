# Sentrara

Sentrara sits between a company's AI product and its model provider. Every
request a customer sends and every answer the model returns is checked, acted
on (allowed, redacted, flagged or blocked), priced and recorded in a
tamper-evident ledger. The company changes one line, the API base URL, and
keeps its SDK, model and provider bill. Nobody at the company, and nobody at
Sentrara, can read a customer's conversation.

All rights reserved. This repository is private and no licence is granted.

## Layout

| Path                 | What it is                                                                                                                   |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `app/`               | The gateway, the worker, the console API, the simulator and the seed (Python, FastAPI)                                       |
| `alembic/`           | The database schema: one baseline revision                                                                                   |
| `console/`           | The staff website (React, TypeScript, Vite, Tailwind)                                                                        |
| `tests/`             | Unit, property and integration tests; `tests/fixtures/eval/` holds the detector evaluation sets                              |
| `e2e/`               | Browser journeys with accessibility checks (Playwright, axe)                                                                 |
| `infra/`             | Dockerfiles, Caddy, database provisioning, the checks run against a live stack, the scan, the red-team suite, model fetching |
| `docker-compose.yml` | The whole stack                                                                                                              |
| `NOTICE`             | Every shipped model's source, revision and licence                                                                           |

## Running it

Docker, and Demo Lender's image: by default one built from a
`sentrara-demo-lender` checkout beside this one (`LENDER_IMAGE` names another).

```bash
docker build -t sentrara-demo-lender:local ../sentrara-demo-lender
cp .env.example .env    # fill the keys: openssl rand -hex 32
docker compose -f docker-compose.yml -f infra/compose.dev.yml up -d --build
docker compose exec -T gateway python -m app.seed demo > ../logins.txt && chmod 600 ../logins.txt
```

The console is on http://localhost:8080 and Demo Lender on
http://localhost:8090. The seed prints the demo organisation's sign-ins and the
lender's two API keys (`LENDER_SENTRARA_KEY`, `LENDER_SENTRARA_SMALL_KEY`), which
go into `.env` before `docker compose up -d lender-api`.

## Checking it

| What            | Command                                                                                                                                                                      |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Lint and types  | `ruff check . && ruff format --check . && mypy app tests infra e2e`                                                                                                          |
| Tests           | `pytest tests --cov` then `python infra/coverage_gate.py coverage.json` (integration tests need `DATABASE_URL` and `REDIS_URL` for test databases: they empty what they use) |
| Console         | `cd console && npm ci && npx tsc -b --noEmit && npm run lint && npm run coverage && npm run build`                                                                           |
| A running stack | `infra/persona_check.py`, `infra/security_check.py`, `infra/fuzz_check.py`, `infra/browser_check.py`, `e2e/run.sh`, `infra/redteam/run.py --check`, `infra/scan.sh`          |

## CI

`.github/workflows/ci.yml`: lint, types, unit and property tests and the
console on every push; the integration suite, the fresh install, the whole
stack with every check, e2e, the scan and the red team on pull requests to
`main` and on `v*` tags. `mutation.yml` runs monthly and on demand. Actions are
pinned by commit, the token is read-only, and no job holds a secret. The
repository variable `LENDER_IMAGE` names Demo Lender's published image, pinned
by digest.

## Branches and releases

- `main` is always releasable.
- Work happens on short-lived `feat/…` or `fix/…` branches, merged by pull
  request once CI passes.
- Releases are tags such as `v0.1.0-beta.1`.
