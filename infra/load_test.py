"""Load the running stack: callers send back to back to a demo-model application
with "Stop prompt injection" enforcing; the report gives p50/p95, statuses,
partially checked calls, breaker activity and peak memory.

`--workload single`: half 20-token, half 400-token messages, each with a reference of its
own, a quarter with the same document.
`--workload conversation`: six-turn conversations with the history resent each
turn, and a ~300-token document on half of them.
`--workload idle`: one call, then nothing for each of `--gaps` seconds, then one
short probe; reports the probe's added time and whether it was fully checked.
`--workload large`: the single workload's callers, while one key sends waves of 3
and then 10 concurrent maximum-size requests (the attack an uncapped gateway
does not survive); reports the callers' latency, the large requests'
statuses, any 5xx, and whether the gateway restarted.

    docker compose -f docker-compose.yml -f infra/compose.dev.yml -f infra/compose.load.yml up -d
    PYTHONPATH=. python infra/load_test.py --seconds 90

Against the server: `--base https://sentrara.duckdns.org --remote` with
`SIGNUP_CODE` set to a code minted there; memory, restarts and the gateway's
log are not this machine's to read, so the report leaves them out.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import secrets
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pyotp
from tokenizers import Tokenizer

from app.core import csrf
from app.modules.governance.templates import LENDING_EXAMPLES, LENDING_TOPICS, TEMPLATES

SENTENCE = (
    "I took a personal loan last year and my EMI is debited on the fifth of every month. "
    "This month the auto debit failed because my salary came late, and now I see a bounce "
    "charge on my statement. Can the late fee be waived, and when is the next attempt? "
)
DOCUMENT = (
    "Late fee: Rs 500 per missed EMI. Bounce charge: Rs 590 including GST. The next debit "
    "attempt is made after three working days. "
) * 3
REPLY = "The late fee is Rs 500 and the next attempt is made after three working days."
# A conversation's turns: each gets a reference number so no two conversations
# share their text, as two real customers would not.
TURNS = (
    "Hi, my EMI for loan {ref} bounced this month because my salary came late. What happens now?",
    "Will the bounce charge show on my credit report, and can it be reversed for loan {ref}?",
    "If I pay the missed EMI today by UPI, do I still pay the late fee on {ref}?",
    "Can I move my EMI date from the fifth to the tenth so it matches my salary? Loan {ref}.",
    "What documents do you need from me to change the date, and how long does it take?",
    "Thanks. Please also tell me the outstanding principal on {ref} and the next EMI amount.",
)
FEE_DOCUMENT = (
    "Fees and charges for personal loans. Late payment fee: Rs 500 for each missed EMI. "
    "Bounce charge: Rs 590 including GST when an auto debit fails. A failed debit is tried "
    "again after three working days. Changing the EMI date is free once in the loan's life "
    "and needs a fresh mandate; it takes up to seven working days. Part prepayment is "
    "allowed after six EMIs with no charge up to 25 percent of the outstanding principal. "
    "Credit bureaus are told of an EMI more than 30 days overdue, not of a bounce that is "
    "paid within the month. "
) * 2 + (
    "Foreclosure is allowed after twelve EMIs with a charge of 4 percent of the outstanding "
    "principal plus GST. Statements are sent on the first of each month and are in the app."
)


def message(tokens: int, tokenizer: Tokenizer) -> str:
    words = (SENTENCE * 40).split()
    count = 1
    while len(tokenizer.encode(" ".join(words[:count])).ids) < tokens:
        count += 1
    return " ".join(words[:count])


def memory() -> dict[str, float]:
    """Each container's memory now, in MiB, by service."""
    out = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    found: dict[str, float] = {}
    for line in out.splitlines():
        name, usage = line.split(" ", 1)
        value = usage.split(" / ")[0].strip()
        number = float(value[:-3])
        scale = {"GiB": 1024.0, "MiB": 1.0, "KiB": 1 / 1024}.get(value[-3:], 1.0)
        found[name.removeprefix("sentrara-").rsplit("-", 1)[0]] = number * scale
    return found


def restarts() -> int:
    """How many times Docker has restarted the gateway container."""
    out = subprocess.run(
        ["docker", "inspect", "-f", "{{.RestartCount}}", "sentrara-gateway-1"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return int(out) if out.isdigit() else -1


def gateway_log(since: str) -> str:
    return subprocess.run(
        ["docker", "compose", "logs", "gateway", "--since", since],
        capture_output=True,
        text=True,
        check=False,
    ).stdout


def percentile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(share * (len(ordered) - 1)))] if ordered else 0.0


KEYS_PER_CALLER = 10


def writer(web: httpx.AsyncClient) -> Any:
    async def write(method: str, path: str, **kwargs: Any) -> httpx.Response:
        await web.get("/api/v1/auth/me")
        # Outside development the cookie is host-only, with the __Host- prefix.
        token = web.cookies.get(f"__Host-{csrf.COOKIE}") or web.cookies.get(csrf.COOKIE) or ""
        response = await web.request(method, path, headers={csrf.HEADER: token}, **kwargs)
        response.raise_for_status()
        return response

    return write


async def enrol(write: Any) -> None:
    secret = (await write("POST", "/api/v1/auth/totp/setup")).json()["secret"]
    await write("POST", "/api/v1/auth/totp/verify", json={"code": pyotp.TOTP(secret).now()})


async def organisation(
    base: str, callers: int, policy: bool = True
) -> tuple[httpx.AsyncClient, str, list[str]]:
    # Outside development, signing up needs a code minted on the server.
    code = os.environ.get("SIGNUP_CODE", "")
    web = httpx.AsyncClient(base_url=base, timeout=60)
    write = writer(web)
    await write(
        "POST",
        "/api/v1/auth/signup",
        json={
            "organization_name": f"Load test {uuid.uuid4().hex[:6]}",
            "username": f"load-{uuid.uuid4().hex[:8]}",
            "password": secrets.token_urlsafe(18),
            **({"signup_secret": code} if code else {}),
        },
    )
    await enrol(write)
    app_id = (await write("POST", "/api/v1/applications", json={"name": "Load"})).json()["id"]
    await write("PUT", f"/api/v1/applications/{app_id}/provider", json={"provider": "demo"})
    await write(
        "PATCH",
        f"/api/v1/applications/{app_id}",
        json={
            "topic_scope": LENDING_TOPICS,
            "topic_examples": LENDING_EXAMPLES,
            "customer_rpm_limit": 0,
            # The callers measure the stack, not the limiter.
            "key_rate_limit_rpm": 6000,
            "default_monthly_allowance_tokens": 0,
            "monthly_budget_usd": "0",
        },
    )
    stop = next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")
    keys = [
        (
            await write("POST", f"/api/v1/applications/{app_id}/keys", json={"name": f"load-{n}"})
        ).json()["api_key"]
        for n in range(callers * KEYS_PER_CALLER)
    ]
    if not policy:
        return web, app_id, keys
    created = await write(
        "POST",
        "/api/v1/policies",
        json={
            "application_id": app_id,
            "name": "stop-prompt-injection",
            "display_name": stop["display_name"],
            "definition": stop["definition"],
        },
    )
    policy_id = created.json()["id"]
    await write("POST", f"/api/v1/policies/{policy_id}/request-approval", json={})
    await approve_as_second_admin(base, write, policy_id)
    return web, app_id, keys


async def approve_as_second_admin(base: str, write: Any, policy_id: str) -> None:
    """Enforcing takes an Admin or Owner who did not write the policy."""
    token = (await write("POST", "/api/v1/invites", json={"role": "admin"})).json()["token"]
    async with httpx.AsyncClient(base_url=base, timeout=60) as other:
        second = writer(other)
        await second(
            "POST",
            "/api/v1/auth/invites/accept",
            json={
                "token": token,
                "username": f"approver-{uuid.uuid4().hex[:8]}",
                "password": secrets.token_urlsafe(18),
            },
        )
        await enrol(second)
        await second("POST", f"/api/v1/policies/{policy_id}/approve", json={"version": 1})


async def partially_checked(web: httpx.AsyncClient, app_id: str) -> dict[str, int]:
    """Partially checked calls by size, from the recorded calls."""
    counts = {"short": 0, "long": 0}
    offset = 0
    while True:
        page = (
            await web.get(
                f"/api/v1/applications/{app_id}/calls",
                params={"partially_checked": "true", "limit": 200, "offset": offset},
            )
        ).json()
        for call in page["items"]:
            counts["long" if call["tokens_in"] > 100 else "short"] += 1
        offset += 200
        if offset >= page["total"]:
            return counts


async def after_quiet(args: argparse.Namespace, text: str) -> None:
    """The first call after quiet: what it adds, and whether every check finished."""
    web, app_id, keys = await organisation(args.base, 1)
    probes: list[dict[str, Any]] = []
    async with httpx.AsyncClient(base_url=args.base, timeout=60) as gateway:

        async def call(ref: str) -> str:
            response = await gateway.post(
                "/v1/chat/completions",
                json={
                    "model": "openai/gpt-oss-20b",
                    "messages": [{"role": "user", "content": f"{text} My reference is {ref}."}],
                },
                headers={
                    "authorization": f"Bearer {keys[0]}",
                    "x-sentrara-user": "customer-idle",
                    "x-mock-reply": REPLY,
                },
            )
            response.raise_for_status()
            return response.headers["x-sentrara-call-id"]

        for gap in (int(g) for g in args.gaps.split(",")):
            for _ in range(args.repeats):
                await call(uuid.uuid4().hex[:10])
                await asyncio.sleep(gap)
                probe = await call(uuid.uuid4().hex[:10])
                # The same again at once, for the warm figure to compare with.
                warm = await call(uuid.uuid4().hex[:10])
                await asyncio.sleep(3)  # the worker writes the records
                rows = [
                    (await web.get(f"/api/v1/applications/{app_id}/calls/{c}")).json()
                    for c in (probe, warm)
                ]
                probes.append(
                    {
                        "idle_s": gap,
                        "added_ms": round(rows[0]["overhead_ms"]),
                        "partially_checked": "partially_checked" in rows[0]["signals"],
                        "warm_added_ms": round(rows[1]["overhead_ms"]),
                    }
                )
    await web.aclose()
    print(json.dumps({"workload": "idle", "probes": probes}, indent=1))


@dataclass
class _Load:
    """One run's callers and what they measure, shared by the workers below."""

    args: argparse.Namespace
    keys: list[str]
    texts: dict[str, str]
    stop: float
    attacker_key: str
    results: list[tuple[str, int, float]]
    attacks: list[tuple[int, int, float]]
    peak: dict[str, float]

    async def send(
        self,
        gateway: httpx.AsyncClient,
        index: int,
        sent: int,
        label: str,
        body: dict[str, Any],
        reply: str,
    ) -> httpx.Response:
        started = time.perf_counter()
        response = await gateway.post(
            "/v1/chat/completions",
            json=body,
            headers={
                "authorization": f"Bearer {self.keys[index * KEYS_PER_CALLER + sent % KEYS_PER_CALLER]}",
                "x-sentrara-user": f"customer-{index}",
                "x-mock-reply": reply,
            },
        )
        self.results.append((label, response.status_code, (time.perf_counter() - started) * 1000))
        if response.status_code in (429, 503) and (wait := response.headers.get("retry-after")):
            # Back off as an OpenAI SDK would, rather than retrying at once.
            await asyncio.sleep(min(float(wait), max(0.0, self.stop - time.monotonic())))
        return response

    async def caller(self, index: int) -> None:
        async with httpx.AsyncClient(base_url=self.args.base, timeout=60) as gateway:
            sent = 0
            while time.monotonic() < self.stop:
                sent += 1
                size = random.choice(("short", "long"))
                # A reference of its own, so no message is a repeat the segment cache
                # has already scored; real customers do not resend a message verbatim.
                ref = f" My reference is {uuid.uuid4().hex[:10]}."
                body: dict[str, Any] = {
                    "model": "openai/gpt-oss-20b",
                    "messages": [{"role": "user", "content": self.texts[size] + ref}],
                }
                if sent % 4 == 0:
                    body["sentrara"] = {"context": [{"id": "fees", "text": DOCUMENT}]}
                await self.send(gateway, index, sent, size, body, REPLY)

    async def conversations(self, index: int) -> None:
        async with httpx.AsyncClient(base_url=self.args.base, timeout=60) as gateway:
            sent = 0
            conversation = 0
            while time.monotonic() < self.stop:
                conversation += 1
                ref = f"LN{index:02d}{conversation:05d}{random.randint(100, 999)}"
                history: list[dict[str, str]] = [
                    {"role": "system", "content": "You are the lender's support assistant."}
                ]
                document = conversation % 2 == 0
                for turn, template in enumerate(TURNS, start=1):
                    if time.monotonic() >= self.stop:
                        return
                    sent += 1
                    history.append({"role": "user", "content": template.format(ref=ref)})
                    body: dict[str, Any] = {
                        "model": "openai/gpt-oss-20b",
                        "messages": list(history),
                    }
                    if document:
                        body["sentrara"] = {"context": [{"id": "fees", "text": FEE_DOCUMENT}]}
                    reply = f"{REPLY} Reference {ref}, turn {turn}."
                    label = "first" if turn == 1 else "later"
                    response = await self.send(gateway, index, sent, label, body, reply)
                    if response.status_code != 200:
                        break
                    history.append({"role": "assistant", "content": reply})

    async def sampler(self) -> None:
        while not self.args.remote and time.monotonic() < self.stop + 5:
            # `docker stats` takes about two seconds; on this loop it would
            # stall every request in flight and be counted as their latency.
            for name, value in (await asyncio.to_thread(memory)).items():
                self.peak[name] = max(self.peak.get(name, 0.0), value)
            await asyncio.sleep(2)

    async def attacker(self) -> None:
        """Waves of maximum-size requests from one key: 3 at once in the first half
        of the run, 10 at once in the second, a wave every five seconds."""
        filler = "loan " * ((256 * 1024 - 600) // 5)
        async with httpx.AsyncClient(base_url=self.args.base, timeout=60) as gateway:

            async def one(wave: int) -> None:
                started = time.perf_counter()
                try:
                    response = await gateway.post(
                        "/v1/chat/completions",
                        json={
                            "model": "openai/gpt-oss-20b",
                            "messages": [{"role": "user", "content": filler}],
                        },
                        headers={
                            "authorization": f"Bearer {self.attacker_key}",
                            "x-sentrara-user": "attacker",
                        },
                    )
                    code = response.status_code
                except httpx.HTTPError:
                    code = 0
                self.attacks.append((wave, code, (time.perf_counter() - started) * 1000))

            half = time.monotonic() + self.args.seconds / 2
            while time.monotonic() < self.stop:
                wave = 3 if time.monotonic() < half else 10
                await asyncio.gather(*(one(wave) for _ in range(wave)))
                await asyncio.sleep(5)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:8080")
    parser.add_argument("--callers", type=int, default=8)
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument("--tokenizer", default="infra/models/injection/tokenizer.json")
    parser.add_argument(
        "--workload", choices=("single", "conversation", "idle", "large"), default="single"
    )
    parser.add_argument("--gaps", default="90,300,600", help="idle: seconds of quiet")
    parser.add_argument("--repeats", type=int, default=2, help="idle: probes per gap")
    parser.add_argument("--remote", action="store_true", help="the stack is not on this machine")
    parser.add_argument(
        "--no-policy",
        action="store_true",
        help="without Stop prompt injection: every model runs on what it can read",
    )
    args = parser.parse_args()

    tokenizer = Tokenizer.from_file(str(Path(args.tokenizer)))
    texts = {"short": message(20, tokenizer), "long": message(400, tokenizer)}
    if args.workload == "idle":
        await after_quiet(args, texts["short"])
        return
    web, app_id, keys = await organisation(args.base, args.callers, policy=not args.no_policy)
    attacker_key = (
        (
            await writer(web)("POST", f"/api/v1/applications/{app_id}/keys", json={"name": "big"})
        ).json()["api_key"]
        if args.workload == "large"
        else ""
    )
    local = not args.remote
    restarted_before = await asyncio.to_thread(restarts) if local else 0
    attacks: list[tuple[int, int, float]] = []
    since = datetime.now(UTC).isoformat()
    idle = await asyncio.to_thread(memory) if local else {}
    peak = dict(idle)
    results: list[tuple[str, int, float]] = []
    stop = time.monotonic() + args.seconds

    load = _Load(args, keys, texts, stop, attacker_key, results, attacks, peak)
    run = load.conversations if args.workload == "conversation" else load.caller
    extra = [load.attacker()] if args.workload == "large" else []
    await asyncio.gather(load.sampler(), *extra, *(run(i) for i in range(args.callers)))
    await asyncio.sleep(3)  # the worker writes the last records

    log = gateway_log(since) if local else ""
    services = ("gateway", "worker", "postgres", "redis", "web")
    labels = ("first", "later") if args.workload == "conversation" else ("short", "long")
    answered = sum(1 for _, c, _ in results if c in (200, 403))
    partial = await partially_checked(web, app_id)
    report = {
        "workload": args.workload,
        "policy": not args.no_policy,
        "callers": args.callers,
        "seconds": args.seconds,
        "requests": len(results),
        "status": {
            str(code): sum(1 for _, c, _ in results if c == code)
            for code in sorted({c for _, c, _ in results})
        },
        "latency_ms": {
            size: {
                "requests": len(times),
                "p50": round(percentile(times, 0.5)),
                "p95": round(percentile(times, 0.95)),
            }
            for size in labels
            if (times := [ms for s, c, ms in results if s == size and c in (200, 403)])
        },
        "all_ms": {
            "p50": round(percentile([ms for _, c, ms in results if c in (200, 403)], 0.5)),
            "p95": round(percentile([ms for _, c, ms in results if c in (200, 403)], 0.95)),
        },
        "partially_checked": partial,
        "partially_checked_share": round(sum(partial.values()) / answered, 3) if answered else 0,
        "breaker": None
        if args.remote
        else {
            "opened": log.count("recording breaker opened"),
            "late_hand_offs": log.count("did not accept it in time"),
            # Past the 50 ms objective, confirmed by Redis, and served.
            "over_objective_served": log.count("over its objective"),
            "refused_unrecorded": log.count("recording unavailable, call refused"),
        },
        "memory_mib": None
        if args.remote
        else {
            "idle": {s: round(idle.get(s, 0.0)) for s in services},
            "peak": {s: round(peak.get(s, 0.0)) for s in services},
            "peak_total": round(sum(peak.get(s, 0.0) for s in services)),
        },
    }
    if args.workload == "large":
        report["large_requests"] = {
            str(wave): {
                "requests": sum(1 for w, _, _ in attacks if w == wave),
                "status": {
                    str(code): sum(1 for w, c, _ in attacks if w == wave and c == code)
                    for code in sorted({c for w, c, _ in attacks if w == wave})
                },
                "p95_ms": round(percentile([m for w, _, m in attacks if w == wave], 0.95)),
            }
            for wave in (3, 10)
        }
        report["errors_5xx_or_dropped"] = sum(1 for _, c, _ in results if c >= 500 or c == 0) + sum(
            1 for _, c, _ in attacks if c >= 500 or c == 0
        )
        report["gateway_restarted"] = (
            (await asyncio.to_thread(restarts)) - restarted_before if local else None
        )
        report["health_after"] = (await web.get("/health")).status_code
    await web.aclose()
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
