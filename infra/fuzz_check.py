"""The fuzzing check: Schemathesis against a running stack, from the service's
own OpenAPI document, as an Admin and again as a Viewer.

    PYTHONPATH=. python infra/fuzz_check.py --base http://localhost:8080 \\
        [--examples 25] [--seed 7] [--signup-code CODE] [--reports DIR]

It creates an organisation of its own (`qa-<time> Fuzz`): an Owner with
two-factor, a Demo-model application, a test key, and an Admin and a Viewer
invited and enrolled. Every phase runs (examples, coverage, fuzzing, stateful
links) with every check Schemathesis has, the Viewer first so the Admin cannot
reset its two-factor before its turn. Calls with the test key answer from the
mock provider; no route that reaches a real provider or an outside host is run.

A failure fails the run unless `infra/fuzz_allowed.json` lists it with a reason.
Exit status 0 when nothing new failed.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from infra.persona_check import CSRF_COOKIES, Org, Person, Run, application, invite, key, signup

HERE = Path(__file__).resolve().parent
ALLOWED = HERE / "fuzz_allowed.json"

# Never run, and why. Each would end this run's own session or point the service
# at something outside the machine; none deletes the organisation (no route does).
SKIPPED: dict[str, str] = {
    "POST /api/v1/auth/signup": "signs the browser in as a new organisation's Owner",
    "POST /api/v1/auth/login": "a valid sign-in replaces the session under test",
    "POST /api/v1/auth/logout": "ends the session under test",
    "DELETE /api/v1/auth/sessions/{session_id}": "can end the session under test",
    "POST /api/v1/auth/password": "changes the fuzzing member's own password",
    "POST /api/v1/auth/totp/setup": "would start replacing the member's own two-factor",
    "POST /api/v1/auth/totp/verify": "would finish replacing the member's own two-factor",
    "POST /api/v1/auth/invites/accept": "signs the browser in as the invited member",
    "POST /api/v1/auth/password-reset/complete": "signs the browser in as the reset member",
    "PUT /api/v1/applications/{application_id}/provider": "checks a key with the real provider",
    "POST /api/v1/applications/{application_id}/provider/check": "calls the real provider",
    "POST /api/v1/webhooks": "the worker would deliver events to a host the fuzzer made up",
    "PATCH /api/v1/webhooks/{endpoint_id}": "the worker would deliver to a host the fuzzer made up",
    "POST /api/v1/webhooks/{endpoint_id}/deliveries/{delivery_id}/resend": "sends to that host",
    "POST /api/v1/alerts/channels": "incidents would notify a host the fuzzer made up",
    "POST /api/v1/alerts/channels/{channel_id}/test": "sends to that host",
}


def schema_file() -> Path:
    """The document the running code serves, written from the same code."""
    from app.main import create_app

    handle, name = tempfile.mkstemp(prefix="sentrara-openapi-", suffix=".json")
    with os.fdopen(handle, "w") as out:
        json.dump(create_app().openapi(), out)
    return Path(name)


def headers_for(person: Person, test_key: str) -> list[str]:
    cookies = "; ".join(f"{name}={value}" for name, value in person.http.cookies.items())
    csrf = next(person.http.cookies[n] for n in CSRF_COOKIES if n in person.http.cookies)
    return [
        f"Cookie: {cookies}",
        f"X-CSRF-Token: {csrf}",
        f"Authorization: Bearer {test_key}",
        "X-Sentrara-User: qa-fuzz-customer",
    ]


def fuzz(
    base: str,
    schema: Path,
    person: Person,
    test_key: str,
    seed: int,
    examples: int,
    seconds: int,
    report: Path,
) -> int:
    command = [
        str(Path(sys.executable).with_name("schemathesis")),
        "run",
        str(schema),
        "--url",
        base,
        "--checks",
        "all",
        "--phases",
        "examples,coverage,fuzzing,stateful",
        "--seed",
        str(seed),
        # Seeded and deterministic: the same seed generates the same cases, and the
        # time limit bounds the stateful phase, which otherwise runs on.
        "--max-examples",
        str(examples),
        # Deterministic, which also keeps no example database in the working tree.
        "--generation-deterministic",
        "--max-time",
        str(seconds),
        # Four at a time: the coverage phase alone is over a hundred thousand
        # requests, and one worker took a quarter of an hour a role.
        "--workers",
        "4",
        "--request-timeout",
        "30",
        "--generation-with-security-parameters",
        "false",
        "--continue-on-failure",
        "--suppress-health-check",
        "all",
        "--no-color",
        "--output-sanitize",
        "true",
        "--report",
        "ndjson",
        "--report-ndjson-path",
        str(report),
    ]
    for header in headers_for(person, test_key):
        command += ["--header", header]
    for name in SKIPPED:
        command += ["--exclude-name", name]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    tail = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()][-12:]
    print("\n".join(f"    {line}" for line in tail), flush=True)
    return done.returncode


def _has_nul(body: Any) -> bool:
    """Whether a recorded request body holds a NUL byte, however it was stored."""
    if isinstance(body, dict) and "$base64" in body:
        raw = base64.b64decode(body["$base64"])
        return b"\x00" in raw or b"\\u0000" in raw
    if isinstance(body, str):
        return "\x00" in body
    # JSON escapes a NUL as \u0000.
    return "\\u0000" in json.dumps(body) if body is not None else False


def _lines(report: Path) -> Iterator[str]:
    """The report a line at a time: a role's report runs to hundreds of MB."""
    with report.open() as lines:
        for line in lines:
            if line.strip():
                yield line


def failures(report: Path) -> list[dict[str, str]]:
    """Each distinct failure: the check, the operation, the status it saw, and
    Schemathesis's own code and title for it."""
    found: dict[tuple[str, str, str, str, bool], dict[str, str]] = {}
    for line in _lines(report):
        event = json.loads(line).get("ScenarioFinished")
        if not isinstance(event, dict):
            continue
        recorder = event.get("recorder") or {}
        interactions = recorder.get("interactions") or {}
        for case_id, checks in (recorder.get("checks") or {}).items():
            interaction = interactions.get(case_id) or {}
            response = interaction.get("response") or {}
            status = str(response.get("status_code") or "")
            request = interaction.get("request") or {}
            uri = str(request.get("uri") or "")
            nul = "%00" in uri or _has_nul(request.get("body"))
            for check in checks:
                if check.get("status") != "failure":
                    continue
                info = (check.get("failure_info") or {}).get("failure") or {}
                operation = str(info.get("operation") or recorder.get("label") or "")
                name = str(check.get("name"))
                # Each request kept apart: the allow-list is matched per request
                # (its URI, a NUL byte), and only then are the rest grouped.
                found.setdefault(
                    (name, operation, status, uri, nul),
                    {
                        "check": name,
                        "operation": operation,
                        "status": status,
                        "code": str(info.get("code") or ""),
                        "title": str(info.get("title") or ""),
                        "uri": uri,
                        "nul": "yes" if nul else "no",
                    },
                )
    return list(found.values())


def errored(report: Path) -> list[str]:
    """Requests Schemathesis could not complete (a dropped connection, a timeout):
    the stack failing, which no allow-list excuses."""
    out = []
    for line in _lines(report):
        event = json.loads(line)
        for kind in ("NonFatalError", "FatalError"):
            if kind in event:
                body = event[kind]
                info = body.get("info") or body.get("value") or {}
                out.append(f"{body.get('label', '')}: {str(info)[:160]}")
    return out


def allowed() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = json.loads(ALLOWED.read_text())["allowed"]
    if missing := [e for e in entries if not e.get("reason", "").strip()]:
        raise SystemExit(f"{ALLOWED.name}: {len(missing)} entries without a reason")
    # An entry for every operation must say which request it means; a status
    # alone would let a real regression of that status through anywhere.
    if loose := [
        e for e in entries if e["operation"] == "*" and not (e.get("path_segment") or e.get("nul"))
    ]:
        raise SystemExit(
            f"{ALLOWED.name}: {len(loose)} entries for every operation name no request"
        )
    return entries


def _has_segments(uri: str, wanted: str) -> bool:
    """Whether the path holds these whole segments, consecutively."""
    segments = [s for s in urlsplit(uri).path.split("/") if s]
    parts = [s for s in wanted.split("/") if s]
    return any(segments[i : i + len(parts)] == parts for i in range(len(segments)))


def is_allowed(failure: dict[str, str], role: str, entries: list[dict[str, str]]) -> bool:
    return any(
        entry["check"] == failure["check"]
        and entry["operation"] in (failure["operation"], "*")
        and entry.get("role", role) == role
        and entry.get("status", failure["status"]) == failure["status"]
        and (not entry.get("path_segment") or _has_segments(failure["uri"], entry["path_segment"]))
        and entry.get("nul", failure["nul"]) == failure["nul"]
        for entry in entries
    )


async def people(run: Run) -> tuple[Org, str]:
    org = await signup(run, "Fuzz")
    await org.owner.enrol()
    app_id = await application(org, "Fuzz demo")
    test_key = await key(org, app_id, "test")
    for role in ("viewer", "admin"):
        org.people[role] = await invite(run, org, role)
    return org, test_key


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", default="http://localhost:8080")
    parser.add_argument("--signup-code", default="")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--examples", type=int, default=25, help="per operation and phase")
    # The stateful phase runs until the limit, so this, not the examples, sets the length.
    parser.add_argument("--seconds", type=int, default=600, help="time limit per role")
    parser.add_argument("--reports", type=Path, help="a directory for the reports (default: temp)")
    args = parser.parse_args()
    run = Run(args.base.rstrip("/"), args.signup_code)
    started = time.monotonic()
    print(
        f"fuzz check against {run.base}, seed {args.seed}, {args.examples} examples "
        f"an operation, at most {args.seconds} s a role",
        flush=True,
    )
    print("skipped, and why:")
    for name, reason in SKIPPED.items():
        print(f"  {name}: {reason}")
    org, test_key = await people(run)
    schema = schema_file()
    entries = allowed()
    reports = Path(tempfile.mkdtemp(prefix="sentrara-fuzz-", dir=args.reports))
    new: list[tuple[str, dict[str, str]]] = []
    known = 0
    try:
        for role in ("viewer", "admin"):
            report = reports / f"{role}.ndjson"
            print(f"\n{role}:", flush=True)
            fuzz(
                run.base,
                schema,
                org.people[role],
                test_key,
                args.seed,
                args.examples,
                args.seconds,
                report,
            )
            grouped: dict[tuple[str, str, str], dict[str, str]] = {}
            if not report.exists():
                raise SystemExit(f"Schemathesis wrote no report for the {role}: it did not run")
            for failure in failures(report):
                if is_allowed(failure, role, entries):
                    known += 1
                else:
                    grouped.setdefault(
                        (failure["check"], failure["operation"], failure["status"]), failure
                    )
            new += [(role, failure) for failure in grouped.values()]
            for line in errored(report):
                new.append(
                    (role, {"code": "ERROR", "check": "request errored", "operation": line,
                            "status": "", "title": "the request did not complete"})
                )  # fmt: skip
    finally:
        schema.unlink(missing_ok=True)
        for person in org.people.values():
            await person.close()
    print()
    if new:
        print(f"{len(new)} failure(s) not in {ALLOWED.name}:")
        for role, failure in new:
            print(
                f"  FAIL  {role}: {failure['code']} {failure['check']} "
                f"{failure['operation']} {failure['status']}: {failure['title']}"
            )
    print(f"reports: {reports}")
    print(f"{known} allowed failure(s); {len(new)} new; took {time.monotonic() - started:.0f} s")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
