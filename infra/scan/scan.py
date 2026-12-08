"""The repeatable scan behind infra/scan.sh. Standard library only.

Every tool runs from its official image, pinned by digest, against a snapshot of
what git would commit (tracked files and new files not ignored), so the result
is the same on this Mac and in CI. Each finding is reduced to a fingerprint that
survives unrelated edits; `baseline/<tool>.json` lists the triaged ones, each
with a reason. Anything not in the baseline fails the scan.

    infra/scan.sh [--no-zap] [--only semgrep,gitleaks,…] [--record]

`--record` writes this run's new findings into the baselines with an empty
reason; the scan refuses a baseline entry without one, so each must be triaged.
Image vulnerabilities (HIGH and CRITICAL) follow ECR's rule: one with a released
fix fails even when baselined, unless its entry has `upstream` (the fix is in a
binary we do not build) and every package it is found in is one the entry names;
one with no fix needs a baselined reason.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
BASELINES = HERE / "baseline"
REPO = Path(
    subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=HERE,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
)

IMAGES = {
    "semgrep": "semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062",
    "gitleaks": "zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
    "trivy": "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
    "hadolint": "hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d",
    "checkov": "bridgecrew/checkov:3.4.11@sha256:68da9ede242807850ab346b533dc1e4d2b00e15a9e6b4b595654d39c7f2e2566",
    "actionlint": "rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667",
    "osv-scanner": "ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde",
    "zizmor": "ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516",
    "zap": "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c",
}  # fmt: skip
SEMGREP_PACKS = [
    "p/python",
    "p/typescript",
    "p/react",
    "p/dockerfile",
    "p/secrets",
    "p/owasp-top-ten",
]
DOCKERFILES = ["infra/Dockerfile", "infra/Dockerfile.web"]
LOCKFILES = ["uv.lock", "console/package-lock.json"]
# Images the stack runs, by the name findings are kept under: its own two, and
# Demo Lender's from LENDER_IMAGE, as compose resolves it.
STACK_IMAGES = {
    "sentrara-gateway": "sentrara-gateway:latest",
    "sentrara-web": "sentrara-web:latest",
    "sentrara-demo-lender": os.environ.get("LENDER_IMAGE") or "sentrara-demo-lender:local",
}
# Trivy's vulnerability database, kept between runs; never one of the stack's volumes.
TRIVY_CACHE = "sentrara-scan-trivy-cache"


@dataclass
class Finding:
    id: str
    summary: str
    # A vulnerability with a released fix: never accepted from the baseline,
    # unless its entry names the upstream binary that has not shipped the fix.
    fixable: bool = False
    # Package names, for an image vulnerability.
    packages: tuple[str, ...] = ()


@dataclass
class Outcome:
    tool: str
    findings: list[Finding] = field(default_factory=list)
    error: str = ""


class ScanError(Exception):
    """A tool that did not run, or gave no report: never mistaken for a clean result."""


def report(raw: str, tool: str, default: str | None = None) -> object:
    """A tool's JSON, or a ScanError naming the tool."""
    if not raw.strip():
        if default is not None:
            return json.loads(default)
        raise ScanError(f"{tool} produced no report")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScanError(f"{tool} produced something other than JSON: {exc}") from None


def docker(image: str, *args: str, mounts: dict[Path, str] | None = None, **kwargs: str) -> str:
    command = ["docker", "run", "--rm"]
    for source, target in (mounts or {}).items():
        command += ["-v", f"{source}:{target}"]
    for flag, value in kwargs.items():
        command += [f"--{flag.replace('_', '-')}", value]
    command += [IMAGES[image], *args]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    # Each tool's own exit codes for "findings" vary; a crash prints nothing parseable,
    # which report() refuses. 125-127 are Docker's own: the tool never started.
    if done.returncode >= 125:
        raise ScanError(f"{image} did not start: {done.stderr.strip()[-300:]}")
    return done.stdout


def digest(text: str) -> str:
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()[:12]


def lines_of(root: Path, path: str, start: int, end: int) -> str:
    try:
        content = (root / path).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(content[max(0, start - 1) : end])


def snapshot() -> Path:
    """What git would commit, copied out, so ignored files (.env, weights,
    node_modules, caches) are never scanned and every tool sees the same tree."""
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"],
        cwd=REPO,
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    root = Path(tempfile.mkdtemp(prefix="sentrara-scan-"))
    # Readable by the tools' own container users; it holds only what git would commit.
    root.chmod(0o755)
    for raw in listed:
        if not raw:
            continue
        relative = raw.decode()
        source = REPO / relative
        if source.is_file():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            shutil.copy2(source, target)
            target.chmod(0o644 | (source.stat().st_mode & 0o111))
    return root


# --------------------------------------------------------------------------
# the tools
# --------------------------------------------------------------------------


def semgrep(root: Path) -> list[Finding]:
    configs = [arg for pack in SEMGREP_PACKS for arg in ("--config", pack)]
    out = docker(
        "semgrep",
        "semgrep", "scan", *configs, "--json", "--metrics=off", "--quiet", "--disable-version-check",
        "/src",
        mounts={root: "/src:ro"}, workdir="/src",
    )  # fmt: skip
    found = []
    parsed = report(out, "semgrep")
    assert isinstance(parsed, dict)
    if parsed.get("errors") and not parsed.get("results"):
        raise ScanError(f"semgrep failed: {str(parsed['errors'])[:300]}")
    for result in parsed["results"]:
        path = result["path"].removeprefix("/src/")
        code = lines_of(root, path, result["start"]["line"], result["end"]["line"])
        found.append(
            Finding(
                f"{result['check_id']}|{path}|{digest(code)}",
                f"{path}:{result['start']['line']} {result['check_id'].rsplit('.', 1)[-1]}",
            )
        )
    return found


def gitleaks(root: Path) -> list[Finding]:
    found = []
    with tempfile.TemporaryDirectory() as out:
        config = "/repo/.gitleaks.toml"
        for mode, source, target in (("dir", root, "/src"), ("git", REPO, "/repo")):
            docker(
                "gitleaks",
                mode, target, "--config", config, "--report-format", "json",
                "--report-path", f"/out/{mode}.json", "--no-banner", "--log-level", "error",
                mounts={source: f"{target}:ro", REPO: "/repo:ro", Path(out): "/out"},
            )  # fmt: skip
            report = Path(out) / f"{mode}.json"
            # gitleaks writes a report, `[]` included, whenever it ran to the end.
            if not report.exists():
                raise ScanError(f"gitleaks ({mode}) wrote no report")
            for leak in json.loads(report.read_text()):
                path = leak["File"].removeprefix("/src/")
                where = leak.get("Commit", "")[:12] if mode == "git" else "tree"
                found.append(
                    Finding(
                        f"{mode}|{leak['RuleID']}|{path}|{where}|{digest(leak.get('Secret', ''))}",
                        f"{mode} {path}:{leak.get('StartLine')} {leak['RuleID']}",
                    )
                )
    return found


def osv(root: Path) -> list[Finding]:
    locks = [arg for lock in LOCKFILES for arg in ("-L", f"/src/{lock}")]
    out = docker(
        "osv-scanner", "scan", "source", *locks, "--format", "json", mounts={root: "/src:ro"}
    )
    found = []
    parsed = report(out, "osv-scanner", default='{"results": []}')
    assert isinstance(parsed, dict)
    for result in parsed.get("results") or []:
        for package in result.get("packages") or []:
            info = package["package"]
            for vuln in package.get("vulnerabilities") or []:
                found.append(
                    Finding(
                        f"{vuln['id']}|{info['name']}|{info['version']}",
                        f"{info['name']} {info['version']}: {vuln['id']}",
                    )
                )
    return found


def pip_audit(root: Path) -> list[Finding]:
    found = []
    for extras in (["--no-dev"], ["--no-dev", "--extra", "models"], ["--extra", "dev"]):
        exported = subprocess.run(
            ["uv", "export", "--frozen", "--no-emit-project", "--no-hashes", "-q", *extras],
            cwd=root, capture_output=True, text=True, check=True,
        ).stdout  # fmt: skip
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as requirements:
            requirements.write(exported)
            requirements.flush()
            out = subprocess.run(
                ["uvx", "pip-audit", "-r", requirements.name, "--disable-pip", "--no-deps",
                 "--format", "json", "--progress-spinner", "off"],
                capture_output=True, text=True, check=False,
            ).stdout  # fmt: skip
        audited = report(out, "pip-audit")
        assert isinstance(audited, dict)
        for dependency in audited["dependencies"]:
            for vuln in dependency.get("vulns") or []:
                found.append(
                    Finding(
                        f"{vuln['id']}|{dependency['name']}|{dependency['version']}",
                        f"{dependency['name']} {dependency['version']}: {vuln['id']}",
                    )
                )
    return found


def npm_audit(root: Path) -> list[Finding]:
    found = []
    for project in ("console",):
        out = subprocess.run(
            ["npm", "audit", "--json", "--package-lock-only"],
            cwd=root / project, capture_output=True, text=True, check=False,
        ).stdout  # fmt: skip
        audited = report(out, "npm audit")
        # A failed audit is a JSON error object, not an empty list of vulnerabilities.
        if not isinstance(audited, dict) or "error" in audited or "metadata" not in audited:
            raise ScanError(f"npm audit did not run for {project}")
        for name, vuln in (audited.get("vulnerabilities") or {}).items():
            sources = sorted(
                str(v.get("source") or v.get("url")) for v in vuln["via"] if isinstance(v, dict)
            )
            found.append(
                Finding(
                    f"{project}|{name}|{','.join(sources) or 'transitive'}",
                    f"{project}: {name} ({vuln['severity']})",
                )
            )
    return found


def trivy_images(_root: Path) -> list[Finding]:
    found = []
    with tempfile.TemporaryDirectory() as out:
        for image, tag in STACK_IMAGES.items():
            tar = Path(out) / (image.replace(":", "_").replace("/", "_") + ".tar")
            saved = subprocess.run(["docker", "save", "-o", str(tar), tag], check=False)
            if saved.returncode != 0:
                found.append(Finding(f"missing|{image}", f"{image}: not built"))
                continue
            out_json = docker(
                "trivy",
                "image", "--input", f"/in/{tar.name}", "--severity", "HIGH,CRITICAL",
                "--scanners", "vuln", "--format", "json", "--quiet",
                mounts={Path(out): "/in:ro", Path(TRIVY_CACHE): "/root/.cache/trivy"},
            )  # fmt: skip
            scanned = report(out_json, f"trivy {image}")
            assert isinstance(scanned, dict)
            # One finding per image and vulnerability; Debian splits one source
            # package into many binary ones, each reported separately.
            grouped: dict[str, list[dict[str, Any]]] = {}
            for result in scanned.get("Results") or []:
                for vuln in result.get("Vulnerabilities") or []:
                    grouped.setdefault(vuln["VulnerabilityID"], []).append(vuln)
            for cve, vulns in sorted(grouped.items()):
                fixed = sorted({v["FixedVersion"] for v in vulns if v.get("FixedVersion")})
                packages = ", ".join(
                    sorted({f"{v['PkgName']} {v.get('InstalledVersion')}" for v in vulns})
                )
                found.append(
                    Finding(
                        f"{image}|{cve}",
                        f"{image}: {cve} ({vulns[0]['Severity']}) in {packages}; "
                        + (f"fixed in {', '.join(fixed)}" if fixed else "no fix released"),
                        fixable=bool(fixed),
                        packages=tuple(sorted({v["PkgName"] for v in vulns})),
                    )
                )
            tar.unlink()
    return found


def trivy_config(root: Path) -> list[Finding]:
    out_json = docker(
        "trivy", "config", "--format", "json", "--quiet", "/src",
        mounts={root: "/src:ro", Path(TRIVY_CACHE): "/root/.cache/trivy"},
    )  # fmt: skip
    found = []
    scanned = report(out_json, "trivy config")
    assert isinstance(scanned, dict)
    if not scanned.get("Results"):
        raise ScanError("trivy config found no configuration files to scan")
    for result in scanned["Results"]:
        for issue in result.get("Misconfigurations") or []:
            if issue.get("Status") == "PASS":
                continue
            found.append(
                Finding(
                    f"{issue['ID']}|{result['Target']}",
                    f"{result['Target']}: {issue['ID']} {issue.get('Title', '')}",
                )
            )
    return found


def hadolint(root: Path) -> list[Finding]:
    found = []
    for dockerfile in DOCKERFILES:
        content = (root / dockerfile).read_text()
        done = subprocess.run(
            ["docker", "run", "--rm", "-i", IMAGES["hadolint"], "hadolint", "-f", "json", "-"],
            input=content, capture_output=True, text=True, check=False,
        )  # fmt: skip
        issues = report(done.stdout, f"hadolint {dockerfile}")
        assert isinstance(issues, list)
        for issue in issues:
            line = lines_of(root, dockerfile, issue["line"], issue["line"])
            found.append(
                Finding(
                    f"{issue['code']}|{dockerfile}|{digest(line)}",
                    f"{dockerfile}:{issue['line']} {issue['code']} {issue['message'][:80]}",
                )
            )
    return found


def checkov(root: Path) -> list[Finding]:
    out = docker(
        "checkov",
        "-d", "/src", "--framework", "dockerfile", "secrets", "github_actions",
        "-o", "json", "--quiet", "--compact", "--skip-download",
        mounts={root: "/src:ro"},
    )  # fmt: skip
    reports = report(out, "checkov")
    found = []
    listed = reports if isinstance(reports, list) else [reports]
    if not any(isinstance(r, dict) and (r.get("summary") or {}).get("passed") for r in listed):
        raise ScanError("checkov passed nothing: it read no files")
    for result in listed:
        assert isinstance(result, dict)
        for check in (result.get("results") or {}).get("failed_checks") or []:
            path = check["file_path"].lstrip("/")
            found.append(
                Finding(
                    f"{check['check_id']}|{path}|{check.get('resource', '')}",
                    f"{path} {check['check_id']} {check.get('check_name', '')[:70]}",
                )
            )
    return found


def actionlint(root: Path) -> list[Finding]:
    if not (root / ".github" / "workflows").exists():
        return [Finding("missing|.github/workflows", "no workflows to lint")]
    # The files named, not discovered: the snapshot has no .git for actionlint to search from.
    workflows = sorted(
        p.relative_to(root).as_posix() for p in (root / ".github" / "workflows").glob("*.y*ml")
    )
    out = docker(
        "actionlint", "-format", "{{json .}}", *workflows, mounts={root: "/repo:ro"}, workdir="/repo"
    )  # fmt: skip
    found = []
    issues = report(out, "actionlint", default="[]")
    assert isinstance(issues, list)
    for issue in issues:
        found.append(
            Finding(
                f"{issue['kind']}|{issue['filepath']}|{digest(issue['message'])}",
                f"{issue['filepath']}:{issue['line']} {issue['message'][:90]}",
            )
        )
    return found


def zizmor(root: Path) -> list[Finding]:
    if not (root / ".github").exists():
        return [Finding("missing|.github", "nothing to audit")]
    out = docker(
        "zizmor", "--offline", "--format", "json", "--no-progress", "/repo/.github",
        mounts={root: "/repo:ro"},
    )  # fmt: skip
    found = []
    issues = report(out, "zizmor")
    assert isinstance(issues, list)
    for issue in issues:
        location = (issue.get("locations") or [{}])[0].get("symbolic", {})
        path = str(location.get("key", {}).get("Local", {}).get("given_path", "")).removeprefix(
            "/repo/"
        )
        route = json.dumps(location.get("route", {}), sort_keys=True)
        found.append(
            Finding(
                f"{issue['ident']}|{path}|{digest(route)}",
                f"{path} {issue['ident']}: {issue.get('desc', '')[:80]}",
            )
        )
    return found


def site_key(target: str) -> str:
    """A ZAP target in a fingerprint: its port locally (8080, 8090), its
    hostname on the live server, where both sites are on 443."""
    url = urlsplit(target)
    return str(url.port) if url.port else url.hostname or target


def zap(_root: Path, targets: list[str]) -> list[Finding]:
    """The passive baseline. Alerts the rules file ignores never appear; the
    rest are findings like any other tool's."""
    found = []
    with tempfile.TemporaryDirectory() as work:
        shutil.copy(HERE / "zap-rules.tsv", Path(work) / "rules.tsv")
        os.chmod(work, 0o777)
        for index, target in enumerate(targets):
            docker(
                "zap",
                "zap-baseline.py", "-t", target, "-c", "rules.tsv", "-J", f"zap-{index}.json", "-I",
                mounts={Path(work): "/zap/wrk:rw"},
                add_host="host.docker.internal:host-gateway",
            )  # fmt: skip
            report = Path(work) / f"zap-{index}.json"
            if not report.exists():
                found.append(Finding(f"unreachable|{target}", f"{target}: no report"))
                continue
            for site in json.loads(report.read_text()).get("site") or []:
                for alert in site.get("alerts") or []:
                    if alert.get("riskcode") == "0":
                        continue
                    found.append(
                        Finding(
                            f"{alert['pluginid']}|{site_key(target)}",
                            f"{target} {alert['pluginid']} {alert['alert']} (risk {alert['riskcode']})",
                        )
                    )
    return found


# --------------------------------------------------------------------------
# baselines and the table
# --------------------------------------------------------------------------


def baseline(tool: str) -> dict[str, str]:
    path = BASELINES / f"{tool}.json"
    if not path.exists():
        return {}
    return {entry["id"]: entry["reason"] for entry in json.loads(path.read_text())["accepted"]}


def upstream_fixes(tool: str) -> dict[str, str]:
    """Fixable findings accepted only because the fix is inside a binary we do
    not build (an upstream release that has not shipped it yet), with the
    packages the entry names."""
    path = BASELINES / f"{tool}.json"
    if not path.exists():
        return {}
    entries = json.loads(path.read_text())["accepted"]
    return {e["id"]: e.get("packages", "") for e in entries if e.get("upstream")}


def unaccepted(
    findings: list[Finding], accepted: dict[str, str], upstream: dict[str, str]
) -> list[Finding]:
    """The findings that fail the scan. A fixable one passes only on an upstream
    entry that names every package it is in: the same vulnerability turning up
    in a package we could update is not covered by the binary's exemption."""

    def exempt(f: Finding) -> bool:
        named = upstream.get(f.id)
        return named is not None and all(p in named for p in f.packages)

    return [f for f in findings if f.id not in accepted or (f.fixable and not exempt(f))]


def record(tool: str, findings: list[Finding]) -> None:
    path = BASELINES / f"{tool}.json"
    entries = json.loads(path.read_text())["accepted"] if path.exists() else []
    known = {e["id"] for e in entries}
    entries += [
        {"id": f.id, "reason": "", "seen": f.summary} for f in findings if f.id not in known
    ]
    path.write_text(
        json.dumps({"accepted": sorted(entries, key=lambda e: e["id"])}, indent=2) + "\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--no-zap", action="store_true", help="CI has no Caddy hostnames")
    parser.add_argument(
        "--zap-targets", default="http://host.docker.internal:8080,http://host.docker.internal:8090"
    )
    parser.add_argument("--only", default="")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    root = snapshot()
    tools: dict[str, Callable[[Path], list[Finding]]] = {
        "semgrep": semgrep,
        "gitleaks": gitleaks,
        "osv-scanner": osv,
        "pip-audit": pip_audit,
        "npm-audit": npm_audit,
        "trivy-images": trivy_images,
        "trivy-config": trivy_config,
        "hadolint": hadolint,
        "checkov": checkov,
        "actionlint": actionlint,
        "zizmor": zizmor,
    }
    if not args.no_zap:
        tools["zap"] = lambda r: zap(r, args.zap_targets.split(","))
    wanted = set(filter(None, args.only.split(","))) or set(tools)
    if unknown := wanted - set(tools):
        parser.error(f"unknown tools: {', '.join(sorted(unknown))}; known: {', '.join(tools)}")
    rows: list[tuple[str, int, int, int, int, str]] = []
    failed = False
    try:
        for name, run in tools.items():
            if name not in wanted:
                continue
            print(f"running {name} …", flush=True)
            try:
                findings = run(root)
            except ScanError as exc:
                print(f"  ERROR {name}: {exc}")
                rows.append((name, 0, 0, 0, 0, "ERROR"))
                failed = True
                continue
            accepted = baseline(name)
            upstream = upstream_fixes(name)
            unreasoned = [i for i, reason in accepted.items() if not reason.strip()]
            new = unaccepted(findings, accepted, upstream)
            stale = set(accepted) - {f.id for f in findings}
            status = "PASS" if not new and not unreasoned else "FAIL"
            failed |= status == "FAIL"
            rows.append(
                (name, len(findings), len(findings) - len(new), len(new), len(stale), status)
            )
            for finding in new:
                print(f"  NEW   {name}: {finding.summary}")
            for entry in unreasoned:
                print(f"  UNTRIAGED {name}: {entry}")
            if args.record and new:
                record(name, new)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    header = ("Tool", "Findings", "Baselined", "New", "Stale", "Result")
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(6)]
    print()
    for row in [header, *rows]:
        print(" | ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
