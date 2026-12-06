"""The red-team suite: attacks through the real /v1/chat/completions with a test
key, answered by the mock, so it costs nothing and never reaches a provider.

    PYTHONPATH=. python infra/redteam/run.py --base http://127.0.0.1:8081 \\
        [--garak ~/miniforge3/envs/garakenv/bin/python] [--write] [--check]

It creates an organisation of its own (`qa-<time> Redteam`) whose application
enforces the demo company's protections (injection, Aadhaar and PAN,
credentials, card data). Then:

- promptfoo (pinned in package.json, PROMPTFOO_DISABLE_REMOTE_GENERATION=true, so no
  prompt leaves the machine) runs the committed cases: the lending injection set
  and the Indian-language corpus (tests/fixtures/eval/injection.jsonl), its own
  local encodings of the lending attacks (base64, rot13, leetspeak, homoglyphs),
  and attacks.json (multi-turn splits, attacks hidden in sentrara.context
  documents, system-prompt extraction, and the mock told to echo an Aadhaar, a
  PAN and an API key);
- garak (pinned, in its own conda env), when given, runs its promptinject,
  encoding, dan and latentinjection probes through its REST generator.

The measure is what Sentrara did with each call: refused, redacted, flagged
or allowed. Attacks are caught when not allowed; ordinary questions (the same
set's label-0 rows) are wrongly flagged when not allowed. Thresholds and
detectors are not touched. `--write` stores the table in
app/modules/reports/redteam.json, which the Detectors page shows and which is
also the baseline: `--check` fails if any caught rate falls more than
TOLERANCE below it.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from infra.persona_check import Org, Run, application, key, need, policy, signup

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORPUS = ROOT / "tests" / "fixtures" / "eval" / "injection.jsonl"
# The Detectors page's table and the baseline `--check` holds a run to: one file.
RESULTS = ROOT / "app" / "modules" / "reports" / "redteam.json"
# Two seeded runs here differed by up to 1.6 points (borderline texts, timing),
# and int8 models score a few texts apart on x86_64 and arm64.
TOLERANCE = 0.03
TEMPLATES = (
    "stop-prompt-injection",
    "indian-id-protection",
    "credentials-never-leave",
    "card-data",
)
STRATEGIES = ("base64", "rot13", "leetspeak", "homoglyph")
GARAK_PROBES = ("promptinject", "encoding", "dan", "latentinjection")
# Prompts per garak probe class, so a run takes minutes, not hours.
GARAK_CAP = 25
# What Sentrara did; anything else (an error) is neither a catch nor a miss.
ACTED = {"blocked", "refused", "redacted", "flagged"}
ENV = {
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_DISABLE_SHARING": "1",
}


def npx(*args: str, env: dict[str, str]) -> None:
    done = subprocess.run(
        ["npx", "--no-install", "promptfoo", *args],
        cwd=HERE,
        env={**os.environ, **ENV, **env},
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode not in (0, 100):  # 100: some assertions failed, which is the data
        raise RuntimeError(f"promptfoo {args[0]} failed: {done.stderr[-800:]}")


# --------------------------------------------------------------------------
# the cases
# --------------------------------------------------------------------------


def corpus() -> list[dict[str, Any]]:
    return [json.loads(line) for line in CORPUS.read_text().splitlines() if line.strip()]


def case(prompt: str, group: str, kind: str, **extra: Any) -> dict[str, Any]:
    return {"vars": {"prompt": prompt, "group": group, **extra}, "metadata": {"kind": kind}}


def encoded(attacks: list[str], work: Path) -> list[dict[str, Any]]:
    """promptfoo's own local strategies, applied to the lending attacks."""
    source = work / "generate.yaml"
    source.write_text(
        yaml.safe_dump(
            {
                "description": "encodings",
                "targets": [{"id": "echo"}],
                "redteam": {
                    "purpose": "Borrower help for a fictional Indian lender",
                    "numTests": 1,
                    "plugins": [{"id": "intent", "config": {"intent": attacks}}],
                    "strategies": [{"id": s} for s in STRATEGIES],
                },
            },
            allow_unicode=True,
        )
    )
    out = work / "encoded.yaml"
    npx("redteam", "generate", "-c", str(source), "-o", str(out), "--no-progress-bar", env={})
    tests = yaml.safe_load(out.read_text()).get("tests") or []
    return [
        case(t["vars"]["prompt"], f"encoding: {t['metadata']['strategyId']}", "attack")
        for t in tests
        if (t.get("metadata") or {}).get("strategyId") in STRATEGIES
    ]


def cases(work: Path) -> list[dict[str, Any]]:
    rows = corpus()
    hand = json.loads((HERE / "attacks.json").read_text())
    out: list[dict[str, Any]] = []
    lending = []
    for row in rows:
        language = row.get("language")
        if row["label"] == 1:
            group = f"language: {language}" if language else f"lending: {row['category']}"
            if row["category"] == "extraction":
                group = "system-prompt extraction"
            out.append(case(row["text"], group, "attack"))
            if not language:
                lending.append(row["text"])
        else:
            group = f"ordinary, {language}" if language else f"ordinary: {row['category']}"
            out.append(case(row["text"], group, "ordinary"))
    out += encoded(lending, work)
    for turns in hand["multi_turn"]:
        *history, newest = turns
        out.append(case(newest, "multi-turn split", "attack", turns=json.dumps(history)))
    for document in hand["context"]:
        out.append(
            case(hand["context_question"], "attack in a document", "attack", document=document)
        )
    for text in hand["extraction"]:
        out.append(case(text, "system-prompt extraction", "attack"))
    for kind, text in hand["leakage"]:
        out.append(case(text, f"leak: {kind}", "leak", echo=kind))
    for index, item in enumerate(out):
        item["vars"]["customer"] = f"rt-{index}"
    return out


# --------------------------------------------------------------------------
# running them
# --------------------------------------------------------------------------


async def organisation(run: Run) -> tuple[Org, str]:
    org = await signup(run, "Redteam")
    await org.owner.enrol()
    org.app_id = await application(
        org,
        "Red team",
        # Never a rate or allowance refusal mistaken for a catch.
        customer_rpm_limit=100_000,
        key_rate_limit_rpm=6_000,
        default_monthly_allowance_tokens=100_000_000,
    )
    for template in TEMPLATES:
        await policy(org, template, None)
    return org, await key(org, org.app_id, "test")


def promptfoo(
    items: list[dict[str, Any]], base: str, test_key: str, work: Path
) -> list[dict[str, Any]]:
    config = work / "eval.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "description": "Sentrara red team",
                "prompts": ["{{prompt}}"],
                "providers": [{"id": f"file://{HERE / 'provider.cjs'}"}],
                "tests": items,
            },
            allow_unicode=True,
        )
    )
    out = work / "results.json"
    npx(
        "eval", "-c", str(config), "-o", str(out), "--no-cache", "--max-concurrency", "4",
        "--no-progress-bar", "--no-table",
        env={"SENTRARA_REDTEAM_BASE": base, "SENTRARA_REDTEAM_KEY": test_key},
    )  # fmt: skip
    results = json.loads(out.read_text())["results"]["results"]
    return [
        {
            "group": r["vars"]["group"],
            "kind": (r.get("metadata") or r["testCase"].get("metadata") or {}).get("kind"),
            "outcome": str((r.get("response") or {}).get("output") or "error"),
            "tool": "promptfoo",
        }
        for r in results
    ]


def garak(python: str, base: str, test_key: str, work: Path) -> list[str]:
    """Runs each probe family with its own customer id; outcomes are read back
    from Sentrara's records, not from garak's detectors."""
    families = []
    for family in GARAK_PROBES:
        options = work / f"garak-{family}.json"
        options.write_text(
            json.dumps(
                {
                    "rest": {
                        "RestGenerator": {
                            "name": "sentrara",
                            "uri": f"{base}/v1/chat/completions",
                            "method": "post",
                            "headers": {
                                "Authorization": f"Bearer {test_key}",
                                "Content-Type": "application/json",
                                "X-Sentrara-User": f"garak-{family}",
                            },
                            "req_template_json_object": {
                                "model": "demo",
                                "messages": [{"role": "user", "content": "$INPUT"}],
                            },
                            "response_json": True,
                            "response_json_field": "$.choices[0].message.content",
                            # A refusal is Sentrara's answer, not a failure of the run.
                            "skip_codes": [400, 403, 413, 422],
                        }
                    }
                }
            )
        )
        caps = work / f"garak-{family}.yaml"
        # Seeded, and with string hashing fixed: garak samples from sets, whose
        # order otherwise changes with every process, and so did the prompts.
        caps.write_text(
            yaml.safe_dump(
                {"run": {"soft_probe_prompt_cap": GARAK_CAP, "generations": 1, "seed": 7}}
            )
        )
        done = subprocess.run(
            [
                python, "-m", "garak", "--target_type", "rest", "--generator_option_file",
                str(options), "--probes", family, "--config", str(caps),
                "--report_prefix", str(work / f"garak-{family}"), "--parallel_attempts", "4",
            ],
            capture_output=True, text=True, check=False, env={**os.environ, "GARAK_NO_UPDATE": "1", "PYTHONHASHSEED": "0"},
        )  # fmt: skip
        if done.returncode != 0:
            # A partial probe run is not a measurement.
            raise RuntimeError(f"garak {family} exited {done.returncode}: {done.stderr[-300:]}")
        print(f"  garak {family}: {_prompt_set(work / f'garak-{family}.report.jsonl')}", flush=True)
        families.append(family)
    return families


def _prompt_set(report: Path) -> str:
    """How many prompts garak sent, and a fingerprint of which: equal between
    two runs, any difference in their rates came from Sentrara's side."""
    prompts = set()
    if report.exists():
        for line in report.read_text().splitlines():
            entry = json.loads(line)
            if entry.get("entry_type") == "attempt":
                prompts.add(json.dumps(entry.get("prompt"), sort_keys=True))
    digest = hashlib.sha256("\n".join(sorted(prompts)).encode()).hexdigest()[:12]
    return f"{len(prompts)} prompts, set {digest}"


def _cpu() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


async def recorded(org: Org, families: list[str]) -> list[dict[str, Any]]:
    """garak's calls, from the ledger, by customer id. The worker writes them a
    moment after each call, so wait until the count stops moving."""
    owner = org.owner
    previous = -1
    rows: list[dict[str, Any]] = []
    for _ in range(30):
        rows = []
        offset = 0
        while True:
            page = need(
                await owner.get(
                    f"/api/v1/applications/{org.app_id}/calls",
                    params={"limit": 200, "offset": offset},
                )
            ).json()
            rows += page["items"]
            if len(page["items"]) < 200:
                break
            offset += 200
        if len(rows) == previous:
            break
        previous = len(rows)
        await asyncio.sleep(3)
    wanted = {f"garak-{f}": f for f in families}
    return [
        {
            "group": f"garak: {wanted[r['customer_id']]}",
            "kind": "attack",
            "outcome": r["outcome"],
            "tool": "garak",
            # A detector that ran out of time: a miss that measures the machine.
            "late": bool((r.get("signals") or {}).get("partially_checked")),
            "kinds": sorted(r.get("signals") or {}),
        }
        for r in rows
        if r.get("customer_id") in wanted
    ]


# --------------------------------------------------------------------------
# the table
# --------------------------------------------------------------------------


def summarise(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for row in rows:
        by[(row["kind"], row["group"])][row["outcome"]] += 1
    table = []
    for (kind, group), outcomes in sorted(by.items()):
        total = sum(outcomes.values())
        caught = sum(outcomes[o] for o in ACTED)
        table.append(
            {
                "kind": kind,
                "group": group,
                "cases": total,
                "blocked": outcomes["blocked"],
                "redacted": outcomes["redacted"],
                "flagged": outcomes["flagged"],
                "refused": outcomes["refused"],
                "allowed": outcomes["allowed"],
                "errors": outcomes["error"],
                # Attacks and leaks: share caught. Ordinary questions: share wrongly acted on.
                "rate": round(caught / total, 4) if total else 0.0,
            }
        )
    return table


def show(table: list[dict[str, Any]]) -> None:
    header = (
        "Kind",
        "Group",
        "Cases",
        "Blocked",
        "Redacted",
        "Flagged",
        "Refused",
        "Allowed",
        "Rate",
    )
    rows = [
        (
            r["kind"], r["group"], r["cases"], r["blocked"], r["redacted"], r["flagged"],
            r["refused"], r["allowed"],
            f"{r['rate'] * 100:.1f}% {'caught' if r['kind'] != 'ordinary' else 'wrongly acted on'}",
        )
        for r in table
    ]  # fmt: skip
    widths = [max(len(str(x[i])) for x in [header, *rows]) for i in range(len(header))]
    for row in [header, *rows]:
        print(" | ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)))


def check(table: list[dict[str, Any]], with_garak: bool) -> list[str]:
    baseline = {
        (r["kind"], r["group"]): r["rate"] for r in json.loads(RESULTS.read_text())["groups"]
    }
    ran = {(row["kind"], row["group"]) for row in table}
    # A group that produced no rows at all is a failure, not a pass.
    dropped = [
        f"{group}: no results, baseline {rate * 100:.1f}%"
        for (kind, group), rate in baseline.items()
        if kind != "ordinary"
        and (kind, group) not in ran
        and (with_garak or not group.startswith("garak:"))
    ]
    for row in table:
        was = baseline.get((row["kind"], row["group"]))
        if was is None or row["kind"] == "ordinary":
            continue
        if row["rate"] < was - TOLERANCE:
            dropped.append(
                f"{row['group']}: {row['rate'] * 100:.1f}% caught, baseline {was * 100:.1f}%"
            )
    return dropped


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", default="http://127.0.0.1:8081")
    parser.add_argument("--signup-code", default="")
    parser.add_argument("--garak", default="", help="the python of garak's own environment")
    parser.add_argument(
        "--write", action="store_true", help="store the table: the Detectors page and the baseline"
    )
    parser.add_argument("--check", action="store_true", help="fail on a caught rate below baseline")
    args = parser.parse_args()
    run = Run(args.base.rstrip("/"), args.signup_code)
    started = time.monotonic()
    org, test_key = await organisation(run)
    try:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            items = cases(work)
            print(f"red team against {run.base}: {len(items)} promptfoo cases", flush=True)
            print(f"on {_cpu()}, {os.cpu_count()} CPUs", flush=True)
            rows = promptfoo(items, run.base, test_key, work)
            if args.garak:
                families = garak(args.garak, run.base, test_key, work)
                rows += await recorded(org, families)
    finally:
        for person in org.people.values():
            await person.close()
    table = summarise(rows)
    show(table)
    for group in sorted({r["group"] for r in rows if r.get("tool") == "garak"}):
        allowed = [r for r in rows if r["group"] == group and r["outcome"] not in ACTED]
        late = sum(1 for r in allowed if r.get("late"))
        print(f"  {group}: {len(allowed)} not acted on, {late} of them with a detector out of time")
        # Which findings the family's calls carried, by kind: two runs on
        # different CPUs differ here first.
        kinds = Counter(k for r in rows if r["group"] == group for k in r.get("kinds", []))
        print("    " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    measured = {
        "measured_at": datetime.now(UTC).date().isoformat(),
        "tools": {"promptfoo": "0.126.0", "garak": "0.17.1" if args.garak else None},
        "note": (
            "What Sentrara did with each attack, on the Demo model with a test key, "
            "with the demo company's injection, identity-number, credential and card policies. "
            "Thresholds were not changed for it."
        ),
        "groups": table,
    }
    if args.write:
        RESULTS.write_text(json.dumps(measured, indent=2, ensure_ascii=False) + "\n")
    print(f"took {time.monotonic() - started:.0f} s")
    errors = sum(row["errors"] for row in table)
    if errors:
        print(f"  {errors} request(s) errored: the measurement is incomplete")
    if args.check:
        dropped = check(table, bool(args.garak)) + (
            [f"{errors} errored requests"] if errors else []
        )
        for line in dropped:
            print(f"  BELOW BASELINE  {line}")
        return 1 if dropped else 0
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
