# Sentrara

Sentrara sits between a company's AI product and its model provider. Every
request a customer sends and every answer the model returns is checked, acted
on (allowed, redacted, flagged or blocked), priced and recorded in a
tamper-evident ledger. The company changes one line, the API base URL, and
keeps its SDK, model and provider bill. Nobody at the company, and nobody at
Sentrara, can read a customer's conversation.

Sentrara is in beta. The current release is `v0.1.0-beta.3` (8 December 2026).
The source is public so anyone can read and review it. All rights are reserved
and no licence is granted.

## Live demo

**[Open the live demo](https://jonathan-jerrick.github.io/sentrara/)**

The demo runs on an AWS server that is turned on only for demos and switches
itself off after three hours with no visitors. The link checks whether the
server is running. If it is, you can open Demo Lender, a made-up lender whose
support assistant runs through Sentrara, and the staff console. If it isn't,
the page says the server is switched off.

## What it does

- **One-line switch.** A company points its OpenAI-compatible client at
  Sentrara's base URL and keeps its SDK, model and provider bill.
- **Checks every call.** Credentials, card numbers and Indian ID numbers (with
  their checksums) are matched by pattern. Prompt injection, toxicity, names and
  addresses, and off-topic messages are scored by ONNX models inside the
  gateway, each under a per-call time budget. The injection detector catches
  91.4% of the attacks in its evaluation set at a 0.8% false-alarm rate.
- **Acts on policy.** A policy allows, flags, redacts or blocks. New policies can
  run in shadow mode first, and a second approver turns enforcement on.
- **Records without text.** A Redis Streams worker writes every call into a
  hash-chained PostgreSQL ledger with Ed25519-signed checkpoints. Records hold
  metadata and hashes, never the conversation.
- **Customer allowances.** Each end customer has a monthly token allowance they
  can see, with their usage split by reason.
- **Staff console.** A React website with seven roles and TOTP for everyone,
  covering policies, a review queue, disputes, privacy requests, alerts and
  evidence packs.

## Layout

| Path                 | What it is                                                                                                                   |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `app/`               | The gateway, the worker, the console API, the simulator and the seed (Python, FastAPI)                                       |
| `alembic/`           | The database schema: one baseline revision                                                                                   |
| `console/`           | The staff website (React, TypeScript, Vite, Tailwind)                                                                        |
| `tests/`             | Unit, property and integration tests; `tests/fixtures/eval/` holds the detector evaluation sets                              |
| `e2e/`               | Browser journeys with accessibility checks (Playwright, axe)                                                                 |
| `infra/`             | Dockerfiles, Caddy, database provisioning, the checks run against a live stack, the scan, the red-team suite, model fetching |
| `docs/`              | The live demo page, published with GitHub Pages                                                                              |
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

`.github/workflows/ci.yml` runs on pull requests, on pushes to `main` and on
`v*` tags. Every run has lint, types, the unit and property tests and the
console. Pull requests to `main` and `v*` tags add the integration suite, the
fresh install, the whole stack with every check, e2e, the scan, the red team
and a production install. On `v*` tags, `publish` builds the images, pushes them
to Amazon ECR through a keyless GitHub OIDC role and attaches the release
manifest to a GitHub release; it is the only job that holds secrets. CodeQL
scans the code, and `mutation.yml` runs monthly and on demand. Actions are
pinned by commit and the token is read-only. The repository variable
`LENDER_IMAGE` names Demo Lender's published image, pinned by digest.

## Branches and releases

- `main` is always releasable.
- Work happens on short-lived `feat/…` or `fix/…` branches, merged by pull
  request once CI passes.
- Releases are tags such as `v0.1.0-beta.1`.
