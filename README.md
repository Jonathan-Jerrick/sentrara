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

## AWS

The demo server runs in `ap-south-2` under the `sentrara` AWS profile; nothing
holds an AWS access key. `infra/aws/sentrara.yaml` describes it as the
CloudFormation stack `sentrara`. Every resource was created by hand first and
then imported, so each one is retained if the stack is deleted:

- the GitHub OIDC provider and the push role `sentrara-github-push`, which
  trusts only `main` and `v*` tags of this repository;
- the server role `sentrara-ec2` (Session Manager, ECR pull, put-only on the
  backup bucket) and its instance profile;
- the ECR repositories `sentrara/gateway`, `web` and `config`, with their
  lifecycle rules;
- the security group `sentrara-web` (80 and 443 only), the launch template
  `sentrara` and the instance;
- the backup bucket and its TLS-only policy.

`infra/aws/stack.sh update` applies a template change as a change set. It
refuses any change set that would replace or remove a resource. The instance
stays on launch template version 1; a new version, such as new user data,
takes effect only on a new instance. `infra/aws/stack.sh drift` runs drift
detection on the stack and checks the budget below.

### Outside the stack

The cost budget `sentrara-monthly` is not in the stack. Budgets are a
`us-east-1` resource and this stack is in `ap-south-2`, and the budget's alert
subscriber is a personal email address that does not belong in a public
template. Its specification: a monthly cost budget of 10 USD, actual-spend
alerts at 50, 80 and 100 percent by email, tagged `project=sentrara`.
`stack.sh drift` compares the live budget with that and fails on any
difference. To change it, change it in the Budgets console, in `BUDGET` in
`stack.sh` and here.
