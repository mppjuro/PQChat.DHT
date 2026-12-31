#!/usr/bin/env python3
"""
Consolidate Tier-3 Live DHT Verification Artifacts into a Release Report.

Checks installed APK digests, phase summaries and JUnit results before writing a report and checksum.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
import sys
from pathlib import Path
from typing import List, Optional

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.release_checks import PHASE_NODES, release_steps


def _sha256_file(path: Path) -> str:
    """Compute hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _suite(path: Path) -> ET.Element:
    """Require a complete, nonempty JUnit suite and reject explicit test failures."""
    root = ET.parse(path).getroot()
    cases = root.findall("testcase")
    if root.tag != "testsuite" or not cases or len(cases) != int(root.get("tests", "-1")):
        raise ValueError(f"Incomplete JUnit evidence: {path.name}")
    if any(int(root.get(k, "0")) for k in ("failures", "errors")) or any(
        case.find("failure") is not None or case.find("error") is not None for case in cases
    ):
        raise AssertionError(f"Test failed: {path.name}")
    if int(root.get("skipped", "0")) or root.find(".//skipped") is not None:
        raise ValueError(f"Skipped test in {path.name}")
    return root


def _validate_results(root: Path, digest: str, commit: str) -> list[str]:
    """Cross-check independently required assertions, XML test cases and installed APKs."""
    seen = set()
    rows = []
    for path in sorted(root.rglob("e2e_summary.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        phase = data["live_phase"]
        if phase not in PHASE_NODES or phase in seen:
            raise ValueError(f"Unexpected or duplicate phase: {phase}")
        seen.add(phase)
        nodes = PHASE_NODES[phase]
        hashes = data["installed_sha256"]
        if (data["commit"] != commit or data["nodes"] != nodes or data["real_dht"] is not True
                or data["fast_mode"] is not False or len(hashes) != nodes or set(hashes.values()) != {digest}):
            raise ValueError(f"Invalid device or build identity: {phase}")
        if data["overall_passed"] is not True or data["failed"] != 0 or data["missing_required"] != []:
            raise AssertionError(f"Unsuccessful release phase: {phase}")
        suite = _suite(path.with_name("junit-e2e.xml"))
        cases = suite.findall("testcase")
        passed = data["passed_steps"]
        if len(cases) != data["total_steps"] or len(passed) != data["passed"]:
            raise ValueError(f"Inconsistent test counts: {phase}")
        names = {case.get("name") for case in cases if case.find("system-out") is None}
        missing = set(release_steps(phase)) - (names & set(passed))
        if missing:
            raise ValueError(f"Missing mandatory assertion in {phase}: {sorted(missing)}")
        rows.extend(f"| Signed APK ({phase}) | {step} | PASS |" for step in release_steps(phase))
    if seen != set(PHASE_NODES):
        raise ValueError(f"Missing release phases: {sorted(set(PHASE_NODES) - seen)}")

    required = {
        "StrictPoissonEnforcementTest": "ack receipt and tombstone emit zero writes between two Poisson ticks",
        "TorFailClosedTest": "when Tor is enabled and proxy is unreachable, fail-closed strictly blocks clearnet UDP packets",
        "DhtClientTorIntegrationTest": "Fail-closed behavior when Tor is enabled strictly blocks clearnet UDP leaks",
        "ReedSolomonDeliveryLatencyTest": "pacedDeliveryAcrossProfilesOnPublicDht",
    }
    for name, method in required.items():
        paths = list(root.rglob(f"TEST-*.{name}.xml"))
        if len(paths) != 1:
            raise ValueError(f"Expected one JVM suite for {name}")
        suite = _suite(paths[0])
        if not suite.get("name", "").endswith("." + name) or not any(
            case.get("name", "").removesuffix("()") == method for case in suite.findall("testcase")
        ):
            raise ValueError(f"Missing mandatory JVM assertion: {method}")
        rows.append(f"| JVM | {name} ({suite.get('tests')} tests) | PASS |")
        if name == "ReedSolomonDeliveryLatencyTest":
            output = suite.findtext("system-out", "").splitlines()
            for profile in ("Off (1:1)", "2 of 3", "3 of 4", "3 of 5"):
                prefix = f"RS_LATENCY | {profile} | Public DHT | "
                matching = [line for line in output if line.startswith(prefix)]
                timing = matching[0].removeprefix(prefix).split(" | ") if len(matching) == 1 else []
                attempts = [line.split(" | ") for line in output if line.startswith(f"RS_ROUND | {profile} | ")]
                if (len(timing) != 2 or timing[0] != "1/1" or not timing[1].removesuffix(" |").isdigit()
                        or not 1 <= len(attempts) <= 4):
                    raise ValueError(f"Missing successful public DHT delivery: {profile}")
                for number, attempt in enumerate(attempts, start=1):
                    outcomes = {"record found |"} if number == len(attempts) else {"lookup miss |", "below threshold |"}
                    if len(attempt) != 5 or attempt[2] != str(number) or attempt[4] not in outcomes:
                        raise ValueError(f"Inconsistent public DHT attempts: {profile}")
                elapsed = int(timing[1].removesuffix(" |"))
                rows.append(f"| JVM, public DHT | Record delivery ({profile}), {len(attempts)} round(s), {elapsed} ms | PASS |")
    return rows


def build_live_release_report(
    artifacts_dir: Path, version: str, version_code: str, apk_path: Path, commit_sha: str
) -> str:
    """Generate a report only after the release gate has accepted all evidence."""
    if not commit_sha or not apk_path.stat().st_size:
        raise ValueError("Missing APK or commit identity")
    digest = _sha256_file(apk_path)
    rows = _validate_results(artifacts_dir, digest, commit_sha)
    return "\n".join([
        f"# Live DHT release v{version} (versionCode {version_code})",
        "",
        f"Commit `{commit_sha}`",
        f"Signed APK `{apk_path.name}` · SHA-256 `{digest}`",
        "",
        "Device checks ran on installed copies of the release APK with matching digests.",
        "JVM checks run separately and do not establish device performance or anonymity.",
        "Each public DHT profile sends one message. Latency includes polling and same-record retries (up to four rounds).",
        "",
        "| Environment | Required evidence | Result |",
        "|---|---|---|", *rows, "",
    ])


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint to generate ``live-dht-release-report.md``."""
    parser = argparse.ArgumentParser(description="Generate consolidated Tier-3 Live DHT Release report")
    parser.add_argument("--artifacts-dir", required=True, help="Root directory containing downloaded Phase 1-4 artifacts")
    parser.add_argument("--version", required=True, help="Release version string without leading v")
    parser.add_argument("--version-code", required=True, help="Android integer versionCode")
    parser.add_argument("--apk", required=True, help="Signed release APK")
    parser.add_argument("--commit-sha", required=True, help="Git commit SHA")
    parser.add_argument("--output", required=True, help="Output Markdown report path")
    parser.add_argument("--sha256-output", default=None, help="Optional output SHA256SUMS.txt path")
    args = parser.parse_args(argv)

    apk_path = Path(args.apk) if args.apk else None
    report = build_live_release_report(
        artifacts_dir=Path(args.artifacts_dir),
        version=args.version,
        version_code=args.version_code,
        apk_path=apk_path,
        commit_sha=args.commit_sha,
    )
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report, encoding="utf-8")

    if args.sha256_output and apk_path and apk_path.is_file():
        sha_path = Path(args.sha256_output)
        sha_path.parent.mkdir(parents=True, exist_ok=True)
        sha_path.write_text(f"{_sha256_file(apk_path)}  {apk_path.name}\n", encoding="utf-8")

    print(f"[OK] Wrote Live DHT release report to {out_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        raise SystemExit(f"::error title=Release assertion failed::{error}") from error
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as error:
        raise SystemExit(f"::error title=Infrastructure or incomplete evidence::{error}") from error
