# Security

## Reporting a vulnerability

Report it privately through GitHub: the **Security** tab of this repository, then **Report a vulnerability**. Please don't open a public issue or pull request for it.

Include what you found, the steps to reproduce it, and what an attacker could do with it. You'll get a reply within a week.

## In scope

- The gateway, the worker and the console in this repository.
- The deployment files under `infra/`.
- The demo at https://sentrara.duckdns.org, while it is running.

## Out of scope

- Denial of service, load or volume testing against the demo.
- Third-party services the demo uses: AWS, Groq, DuckDNS, Let's Encrypt.
- The red-team tooling in `infra/redteam`, which only runs in CI.
- Demo Lender, which has its own repository and policy.

## Bounty

There is no bug bounty. Reports are credited in the fix if you'd like.
