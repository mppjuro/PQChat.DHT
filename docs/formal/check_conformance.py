#!/usr/bin/env python3
"""
Static Formal-to-Implementation Conformance Verifier for PQChat.DHT.

Validates synchronization across:
  1. ProVerif models (``docs/formal/*.pv``), ``docs/formal/run_verification.sh``,
     and ``docs/formal/verify_lemmas.py::MODEL_TRACEABILITY``.
  2. Latest checked-in ``docs/formal/verification_summary.json`` lemma verdicts.
  3. Linked Kotlin source files/functions under ``app/src/main/java/org/pqchat/dht/``
     and test suites under ``app/src/test/`` or ``tests/``.
  4. Cross-layer protocol constants shared between Kotlin, Python DHT harness,
     and Go ``go-libp2p`` interoperability peer (900-byte frame invariant,
     BEP-44/frame opcodes, Row-Bound V2 magic ``0x52``, and ``PQL1`` magic).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

#: Repository root directory resolved relative to ``docs/formal/check_conformance.py``.
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(DEFAULT_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(DEFAULT_REPO_ROOT))

from docs.formal.verify_lemmas import MODEL_TRACEABILITY  # noqa: E402


#: Required message-type and framing constants verified in ``BinaryFrameCodec.kt``.
REQUIRED_BINARY_FRAME_CONSTANTS: Dict[str, str] = {
    "MAX_FRAME_PAYLOAD_BYTES": "900",
    "TYPE_HANDSHAKE_FINALIZE": "0x01",
    "TYPE_TEXT_MESSAGE": "0x02",
    "TYPE_REKEY_OFFER": "0x03",
    "TYPE_REKEY_RESPONSE": "0x04",
    "TYPE_CHUNK_DATA": "0x05",
    "TYPE_GROUP_CONTROL": "0x06",
    "TYPE_REACTION": "0x07",
    "TYPE_LOCATION_PIN": "0x08",
    "TYPE_VOICE_NOTE": "0x09",
    "TYPE_GROUP_POLL": "0x0A",
    "TYPE_SAFETY_CANARY": "0x0B",
    "TYPE_COMPRESSED_MICRO_DOC": "0x0C",
    "TYPE_SEALED_GROUP_INVITE": "0x0D",
    "TYPE_RATCHET_RESYNC": "0x0E",
    "TYPE_KEY_REVOCATION": "0x0F",
    "KEY_REVOCATION_VERSION_V2": "0x02",
    "MAGIC_REKEY_CONFIRM_V1": "0x5051435F524B4331L",
    "MAGIC_EPHEMERAL": "0x5051435F4550484DL",
}


def _index_files(root: Path, suffix: str) -> Dict[str, Path]:
    """Index files matching ``suffix`` under ``root`` by filename."""
    mapping: Dict[str, Path] = {}
    if not root.is_dir():
        return mapping
    for path in root.rglob(f"*{suffix}"):
        if path.is_file():
            mapping.setdefault(path.name, path)
    return mapping


def _symbol_exists_in_text(text: str, symbol: str) -> bool:
    """Check whether a Kotlin or Python function/symbol definition exists in ``text``."""
    escaped = re.escape(symbol)
    patterns = (
        rf"\bfun\s+(?:<[^>]+>\s+)?{escaped}\b",
        rf"\bdef\s+{escaped}\b",
        rf"\b(?:val|var|const\s+val|object|class)\s+{escaped}\b",
    )
    return any(re.search(pat, text) for pat in patterns)


def check_formal_conformance(repo_root: Path | str = DEFAULT_REPO_ROOT) -> Dict[str, Any]:
    """Run all static formal-to-implementation conformance checks against ``repo_root``."""
    root = Path(repo_root).resolve()
    formal_dir = root / "docs" / "formal"
    kotlin_main_root = root / "app" / "src" / "main" / "java" / "org" / "pqchat" / "dht"
    kotlin_test_root = root / "app" / "src" / "test"
    python_tools_root = root / "tools"
    python_scripts_root = root / "scripts"

    errors: List[str] = []
    checks: List[Dict[str, str]] = []

    pv_files = sorted(p.name for p in formal_dir.glob("*.pv"))
    if not pv_files:
        errors.append(f"No ProVerif (.pv) models found in {formal_dir}")

    # 1. Verify .pv models <-> MODEL_TRACEABILITY <-> run_verification.sh
    run_sh_path = formal_dir / "run_verification.sh"
    run_sh_text = run_sh_path.read_text(encoding="utf-8") if run_sh_path.is_file() else ""
    if not run_sh_text:
        errors.append(f"Missing verification runner script: {run_sh_path}")

    for pv in pv_files:
        if pv not in MODEL_TRACEABILITY:
            errors.append(f"ProVerif model '{pv}' missing from MODEL_TRACEABILITY in docs/formal/verify_lemmas.py")
        if f'"{pv}"' not in run_sh_text and f"=== MODEL: {pv} ===" not in run_sh_text:
            errors.append(f"ProVerif model '{pv}' is not executed with a canonical MODEL header in docs/formal/run_verification.sh")
    if '=== MODEL: ${pv_file} ===' not in run_sh_text:
        for pv in pv_files:
            if f"=== MODEL: {pv} ===" not in run_sh_text:
                errors.append(f"ProVerif model '{pv}' missing canonical header '=== MODEL: {pv} ===' in run_verification.sh")
    for mapped_pv in MODEL_TRACEABILITY:
        if mapped_pv not in pv_files:
            errors.append(f"MODEL_TRACEABILITY references missing model file '{mapped_pv}'")

    checks.append({
        "check": "ProVerif Model & Runner Coverage",
        "status": "PASS" if not any("ProVerif model" in e or "runner script" in e for e in errors) else "FAIL",
        "details": f"{len(pv_files)} .pv models mapped and verified in run_verification.sh",
    })

    # 2. Verify checked-in verification_summary.json and exact sync with verification_summary.md
    summary_json_path = formal_dir / "verification_summary.json"
    summary_md_path = formal_dir / "verification_summary.md"
    summary_ok = True
    summary_details = ""
    if not summary_json_path.is_file():
        errors.append(f"Missing formal verification summary: {summary_json_path}")
        summary_ok = False
    else:
        summary_data = json.loads(summary_json_path.read_text(encoding="utf-8"))
        overall_status = summary_data.get("overall_status")
        total_lemmas = int(summary_data.get("total_lemmas", 0))
        passed_lemmas = int(summary_data.get("passed_lemmas", 0))
        failed_lemmas = int(summary_data.get("failed_lemmas", 1))
        models_count = int(summary_data.get("models_count", 0))
        model_entries = summary_data.get("models", [])

        if overall_status != "PASS":
            errors.append(f"verification_summary.json overall_status={overall_status} != PASS")
            summary_ok = False
        if total_lemmas <= 0:
            errors.append(f"verification_summary.json reports total_lemmas={total_lemmas} <= 0")
            summary_ok = False
        if failed_lemmas != 0:
            errors.append(f"verification_summary.json reports failed_lemmas={failed_lemmas}")
            summary_ok = False
        if passed_lemmas != total_lemmas:
            errors.append(
                f"verification_summary.json passed_lemmas={passed_lemmas} != total_lemmas={total_lemmas}"
            )
            summary_ok = False
        if models_count != len(pv_files) or len(model_entries) != len(pv_files):
            errors.append(
                f"verification_summary.json models_count={models_count} (entries={len(model_entries)}) "
                f"!= {len(pv_files)} .pv files"
            )
            summary_ok = False

        summarized_models: Dict[str, Dict[str, Any]] = {}
        for entry in model_entries:
            mname = str(entry.get("model", ""))
            summarized_models[mname] = entry
            if entry.get("status") != "PASS":
                errors.append(f"verification_summary.json model '{mname}' status={entry.get('status')} != PASS")
                summary_ok = False
            if int(entry.get("total_lemmas", 0)) <= 0:
                errors.append(f"verification_summary.json model '{mname}' has total_lemmas <= 0")
                summary_ok = False
            if int(entry.get("failed_lemmas", 1)) != 0:
                errors.append(
                    f"verification_summary.json model '{mname}' reports failed_lemmas={entry.get('failed_lemmas')}"
                )
                summary_ok = False

        missing_in_summary = sorted(set(pv_files) - set(summarized_models.keys()))
        extra_in_summary = sorted(set(summarized_models.keys()) - set(pv_files))
        if missing_in_summary:
            errors.append(f"verification_summary.json missing models: {', '.join(missing_in_summary)}")
            summary_ok = False
        if extra_in_summary:
            errors.append(f"verification_summary.json lists unknown models: {', '.join(extra_in_summary)}")
            summary_ok = False

        if not summary_md_path.is_file():
            errors.append(f"Missing formal verification Markdown summary: {summary_md_path}")
            summary_ok = False
        else:
            md_text = summary_md_path.read_text(encoding="utf-8")
            verdict_match = re.search(
                r"\*\*Overall Verdict:\*\*\s*`([A-Z]+)`\s*\((\d+)/(\d+)\s+queries verified across\s+(\d+)\s+models\)\.",
                md_text,
            )
            if not verdict_match:
                errors.append("verification_summary.md missing canonical Overall Verdict line")
                summary_ok = False
            else:
                md_status, md_passed, md_total, md_models = verdict_match.groups()
                if (
                    md_status != overall_status
                    or int(md_passed) != passed_lemmas
                    or int(md_total) != total_lemmas
                    or int(md_models) != models_count
                ):
                    errors.append(
                        f"verification_summary.md verdict ({md_status} {md_passed}/{md_total} across {md_models} models) "
                        f"does not match verification_summary.json ({overall_status} {passed_lemmas}/{total_lemmas} across {models_count} models)"
                    )
                    summary_ok = False

            row_matches = re.findall(
                r"^\|\s*\*\*([A-Za-z0-9_.\-]+\.pv)\*\*\s*\|\s*(\d+)/(\d+)\s*\|\s*(PASS|FAIL)\s*\|",
                md_text,
                flags=re.MULTILINE,
            )
            md_rows = {m: (int(p), int(t), st) for m, p, t, st in row_matches}
            if set(md_rows.keys()) != set(summarized_models.keys()):
                errors.append(
                    "verification_summary.md model rows do not match verification_summary.json models"
                )
                summary_ok = False
            else:
                for mname, entry in summarized_models.items():
                    exp_tuple = (
                        int(entry.get("passed_lemmas", -1)),
                        int(entry.get("total_lemmas", -1)),
                        str(entry.get("status", "")),
                    )
                    if md_rows[mname] != exp_tuple:
                        errors.append(
                            f"verification_summary.md row for '{mname}' {md_rows[mname]} "
                            f"disagrees with verification_summary.json {exp_tuple}"
                        )
                        summary_ok = False

        summary_details = (
            f"{passed_lemmas}/{total_lemmas} lemmas PASS "
            f"across {models_count} models (JSON/MD synced)"
        )
    checks.append({
        "check": "Formal Verification Summary Snapshot",
        "status": "PASS" if summary_ok else "FAIL",
        "details": summary_details or "Missing or failing summary",
    })

    # 3. Verify Kotlin/Python function linkage and test linkage
    kt_sources = _index_files(kotlin_main_root, ".kt")
    py_sources = {
        **_index_files(python_tools_root, ".py"),
        **_index_files(python_scripts_root, ".py"),
    }
    kt_tests = _index_files(kotlin_test_root, ".kt")

    link_errors: List[str] = []
    linked_fn_count = 0
    linked_test_count = 0
    for model_name, meta in MODEL_TRACEABILITY.items():
        for spec in meta.get("kotlin_functions", []):
            if "::" not in spec:
                link_errors.append(f"{model_name}: malformed function reference '{spec}'")
                continue
            fname, symbols_raw = spec.split("::", 1)
            src_path = kt_sources.get(fname) or py_sources.get(fname)
            if src_path is None:
                link_errors.append(f"{model_name}: referenced source file '{fname}' not found")
                continue
            src_text = src_path.read_text(encoding="utf-8", errors="ignore")
            for sym in [s.strip() for s in symbols_raw.split("/") if s.strip()]:
                linked_fn_count += 1
                if not _symbol_exists_in_text(src_text, sym):
                    link_errors.append(f"{model_name}: symbol '{sym}' not found in {fname}")

        for test_ref in meta.get("jvm_tests", []):
            linked_test_count += 1
            if test_ref.endswith(".py"):
                if not (root / test_ref).is_file():
                    link_errors.append(f"{model_name}: referenced Python test '{test_ref}' not found")
            else:
                if f"{test_ref}.kt" not in kt_tests:
                    link_errors.append(f"{model_name}: referenced JVM test '{test_ref}.kt' not found")

    errors.extend(link_errors)
    checks.append({
        "check": "Traceability Source & Test Linkage",
        "status": "PASS" if not link_errors else "FAIL",
        "details": f"Verified {linked_fn_count} function bindings and {linked_test_count} test references",
    })

    # 4. Cross-layer protocol constant conformance
    const_errors: List[str] = []
    binary_codec_path = kt_sources.get("BinaryFrameCodec.kt")
    if binary_codec_path is None:
        const_errors.append("Missing BinaryFrameCodec.kt")
    else:
        codec_text = binary_codec_path.read_text(encoding="utf-8")
        for cname, expected_val in REQUIRED_BINARY_FRAME_CONSTANTS.items():
            pat = rf"const\s+val\s+{re.escape(cname)}(?:\s*:\s*\w+)?\s*=\s*{re.escape(expected_val)}\b"
            if not re.search(pat, codec_text):
                const_errors.append(f"BinaryFrameCodec.kt missing expected constant {cname} = {expected_val}")

    keystore_path = kt_sources.get("KeystoreCrypto.kt")
    if keystore_path is None:
        const_errors.append("Missing KeystoreCrypto.kt")
    else:
        ks_text = keystore_path.read_text(encoding="utf-8")
        if not re.search(r"const\s+val\s+MAGIC_ROW_BOUND_V2(?:\s*:\s*Byte)?\s*=\s*0x52\b", ks_text):
            const_errors.append("KeystoreCrypto.kt missing MAGIC_ROW_BOUND_V2 = 0x52")

    retention_cli_path = root / "tools" / "dht_harness" / "dht_retention_cli.py"
    if not retention_cli_path.is_file() or not re.search(
        r"FRAME_PAYLOAD_BYTES\s*=\s*900\b", retention_cli_path.read_text(encoding="utf-8")
    ):
        const_errors.append("tools/dht_harness/dht_retention_cli.py missing FRAME_PAYLOAD_BYTES = 900")

    go_interop_path = root / "tools" / "libp2p_interop" / "main.go"
    if not go_interop_path.is_file():
        const_errors.append("Missing tools/libp2p_interop/main.go")
    else:
        go_text = go_interop_path.read_text(encoding="utf-8")
        if not re.search(r'pql1Magic\s*=\s*"PQL1"', go_text) or not re.search(
            r"framePayloadBytes\s*=\s*900\b", go_text
        ):
            const_errors.append("tools/libp2p_interop/main.go missing PQL1 / framePayloadBytes = 900")

    errors.extend(const_errors)
    checks.append({
        "check": "Cross-Layer Frame & Crypto Constants",
        "status": "PASS" if not const_errors else "FAIL",
        "details": "900B frame, 0x01-0x0F opcodes, MAGIC_EPHEMERAL, MAGIC_ROW_BOUND_V2=0x52, PQL1",
    })

    return {
        "overall_status": "PASS" if not errors else "FAIL",
        "models_count": len(pv_files),
        "checks": checks,
        "errors": errors,
    }


def render_markdown_summary(report: Dict[str, Any]) -> str:
    """Format the conformance check report as a GitHub-flavored Markdown table."""
    lines = [
        "## Formal-to-Implementation Conformance Check",
        "",
        "| Check | Status | Details |",
        "| :--- | :---: | :--- |",
    ]
    for item in report["checks"]:
        badge = "PASS" if item["status"] == "PASS" else "FAIL"
        lines.append(f"| {item['check']} | {badge} | {item['details']} |")
    lines.append("")
    if report["errors"]:
        lines.append("### Conformance Violations")
        lines.append("")
        for err in report["errors"]:
            lines.append(f"- {err}")
        lines.append("")
    lines.append(f"**Overall Verdict:** `{report['overall_status']}`")
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    """Run the formal conformance verifier CLI and return 0 on pass, 1 on failure."""
    parser = argparse.ArgumentParser(description="Verify ProVerif traceability & cross-layer protocol conformance")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT), help="Path to PQChat.DHT repository root")
    parser.add_argument("--summary-md", default=None, help="Optional Markdown summary output path")
    parser.add_argument("--json", "--json-out", dest="json_out", default=None, help="Optional JSON report output path")
    parser.add_argument("--append-github-summary", action="store_true", help="Append report to $GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)

    report = check_formal_conformance(args.repo_root)
    md = render_markdown_summary(report)
    print(md)

    if args.summary_md:
        p = Path(args.summary_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8")

    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.append_github_summary:
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write("\n" + md + "\n")

    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
