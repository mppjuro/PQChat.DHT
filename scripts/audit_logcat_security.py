#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Security Leak Auditor for Android Logcat & Emulator Logs.

Scans `/tmp/emu_*.log`, `adb logcat -d` dumps, and E2E log artifacts for:
1. Private keys, chain/Ed25519/ML-KEM seeds, TARGET0 digests, or 864-byte pairing QR payloads
2. Unencrypted test plaintext message strings leaking into logs
3. `AEADBadTagException` cryptographic authentication failures
4. Android `StrictMode` policy violations

Never echoes matched secret payloads to stdout or `$GITHUB_STEP_SUMMARY`.
Exits non-zero when any finding is detected so CI jobs fail closed on leaks.
"""

import argparse
import base64
from dataclasses import dataclass
import glob
import os
from pathlib import Path
import re
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

#: Default synthetic E2E plaintext probe strings that must never appear in application logs.
DEFAULT_FORBIDDEN_PLAINTEXTS: Tuple[str, ...] = (
    "Hello_Bob_PQ_Direct_Message",
    "Hello_Alice_Direct_ACK_PQC",
    "NetLoss_Recovery_Msg_PQC",
    "Post_Doze_Delivery_Msg_PQC",
    "Ephemeral_Group_Secret_60s",
    "Ephemeral Secret Auto Purge Test",
    "Physical Canary SOS Note",
    "Charlie_here_group_pqc_confirmed",
    "Dave_4th_node_pqc_group_active",
    "Mobile_network_delivery_probe",
    "Rotation_Crypto_State_Probe",
    "Post_Doze_Wake_Verified",
    "BlindRepublish_Relay_PQC_Probe",
)

#: Compiled regex matching PEM-encoded private key headers in log lines.
PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
#: Compiled regex matching labeled hex or base64 cryptographic secret assignments.
LABELED_SECRET_RE = re.compile(
    r"\b(?:privateKey|secretKey|masterKey|chainKey|msgKey|edSeed|seedInit|"
    r"sharedSecret|mlKemSecret|x25519Private|senderKey)\b\s*[:=]\s*"
    r"(?:[0-9a-fA-F]{32,}|[A-Za-z0-9+/=_-]{44,})",
    re.IGNORECASE,
)
#: Compiled regex matching logged 40-hex-character TARGET0 rendezvous digests.
TARGET0_HEX_RE = re.compile(r"\bTARGET0\s*[:=]\s*[0-9a-fA-F]{40}\b", re.IGNORECASE)
#: Compiled regex matching candidate Base64-encoded 864-byte pairing QR payloads.
PAIRING_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{1150,1156}={0,2})(?![A-Za-z0-9+/=])")
#: Compiled regex matching Java/Android AEADBadTagException authentication failures.
AEAD_EXCEPTION_RE = re.compile(r"\b(?:javax\.crypto\.)?AEADBadTagException\b")
#: Compiled regex matching Android StrictMode policy violation log entries.
STRICT_MODE_RE = re.compile(
    r"(?:StrictMode policy violation|android\.os\.StrictMode\$[A-Za-z]*Violation\b)"
)
#: Threadtime header extractor for correlating paired FinalizerDaemon StrictMode lines.
THREADTIME_HEADER_RE = re.compile(
    r"^(?:\d{4}-)?(\d{2}-\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+StrictMode:\s+"
)
#: AOSP Contacts boot receiver may read its preferences during a device-wide capture.
CONTACTS_DISK_RE = re.compile(r"android\.os\.strictmode\.Disk(?:Read|Write)Violation$")
#: Only this exact system receiver is eligible for the disk-access exception.
CONTACTS_RECEIVER_RE = re.compile(
    r"at com\.android\.providers\.contacts\.ContactsUpgradeReceiver\.onReceive\(ContactsUpgradeReceiver\.java:\d+\)$"
)
#: Narrow exemption for Android's built-in Contacts provider SQLite cursor leak during finalization.
SYSTEM_CONTACTS_STRICTMODE_RE = re.compile(
    r"android\.os\.strictmode\.SqliteObjectLeakedViolation:.*database\s*=\s*/data/user(?:_de)?/\d+/com\.android\.providers\.contacts/"
)
#: Companion CloseGuard line emitted immediately after SqliteObjectLeakedViolation on the same FinalizerDaemon thread.
SYSTEM_CONTACTS_CLOSEGUARD_RE = re.compile(
    r"android\.os\.strictmode\.LeakedClosableViolation:\s+A resource was acquired at attached stack trace but never released\."
)
# Android `uiautomator dump` unconditionally logs `AccessibilityNodeInfo.toString()` for
# scrolled/clipped UI nodes via `Log.i("AccessibilityNodeInfoDumper", "Skipping invisible child: ...")`.
# Rendered chat bubbles legitimately expose message text to Accessibility/UI Automator, so these
# test-harness-only lines are excluded from plaintext-leak matching while still being scanned for
# private keys, seeds, TARGET0 digests, pairing QR payloads, AEAD errors, and StrictMode violations.
#: Compiled regex matching UI Automator AccessibilityNodeInfoDumper invisible-child lines exempt from plaintext checks.
UI_AUTOMATOR_DUMPER_SKIP_RE = re.compile(
    r"^(?:(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEF]\s+|"
    r"(?:(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+)?[VDIWEF]/)"
    r"AccessibilityNodeInfoDumper(?:\(\s*\d+\))?:\s+"
    r"Skipping invisible child:\s+android\.view\.accessibility\.AccessibilityNodeInfo@[0-9a-fA-F]+\b"
)


@dataclass(frozen=True)
class AuditFinding:
    """Single security finding discovered in a scanned log file (never holds secret text)."""

    #: Normalized file path where the finding occurred.
    file_path: str
    #: 1-based line number of the violating log entry.
    line_number: int
    #: High-level violation category (for example, PRIVATE_KEY_OR_SEED_LEAK).
    category: str
    #: Specific detection rule identifier triggered on the line.
    rule_id: str


def _is_log_file_in_dir(path: Path) -> bool:
    """Returns True if the given file path looks like a log or logcat dump file."""
    name_lower = path.name.lower()
    if name_lower.endswith(".log"):
        return True
    if name_lower.endswith(".txt") and "logcat" in name_lower:
        return True
    return False


def collect_target_files(inputs: Sequence[str]) -> List[Path]:
    """Resolves file paths, log directories (`*.log`, `*logcat*.txt`), and glob patterns cleanly."""
    discovered: List[Path] = []
    seen = set()

    def add_file(p: Path):
        resolved = p.resolve()
        key = str(resolved)
        if key not in seen and resolved.is_file():
            seen.add(key)
            discovered.append(p)

    for raw_spec in inputs:
        spec_path = Path(raw_spec)
        if spec_path.is_file():
            add_file(spec_path)
            continue
        if spec_path.is_dir():
            for candidate in sorted(spec_path.rglob("*")):
                if candidate.is_file() and _is_log_file_in_dir(candidate):
                    add_file(candidate)
            continue
        for match_str in sorted(glob.glob(raw_spec, recursive=True)):
            match_path = Path(match_str)
            if match_path.is_file():
                add_file(match_path)
            elif match_path.is_dir():
                for candidate in sorted(match_path.rglob("*")):
                    if candidate.is_file() and _is_log_file_in_dir(candidate):
                        add_file(candidate)

    return discovered


def _contains_864_byte_pairing_b64(line: str) -> bool:
    """Checks whether a log line contains a valid Base64 encoding of an 864-byte pairing QR payload."""
    for match in PAIRING_BASE64_RE.finditer(line):
        token = match.group(1)
        try:
            decoded = base64.b64decode(token, validate=True)
            if len(decoded) == 864:
                return True
        except Exception:
            continue
    return False


def scan_line(
    line: str,
    file_label: str,
    line_number: int,
    forbidden_plaintexts: Sequence[str],
) -> List[AuditFinding]:
    """Evaluates a single log line against all security rules without storing raw secrets."""
    findings: List[AuditFinding] = []

    if PEM_PRIVATE_KEY_RE.search(line):
        findings.append(AuditFinding(file_label, line_number, "PRIVATE_KEY_OR_SEED_LEAK", "pem_private_key"))
    elif LABELED_SECRET_RE.search(line):
        findings.append(AuditFinding(file_label, line_number, "PRIVATE_KEY_OR_SEED_LEAK", "labeled_key_or_seed"))
    elif TARGET0_HEX_RE.search(line):
        findings.append(AuditFinding(file_label, line_number, "PRIVATE_KEY_OR_SEED_LEAK", "target0_digest"))
    elif len(line) >= 1152 and _contains_864_byte_pairing_b64(line):
        findings.append(AuditFinding(file_label, line_number, "PRIVATE_KEY_OR_SEED_LEAK", "pairing_qr_864b_base64"))

    if not UI_AUTOMATOR_DUMPER_SKIP_RE.search(line):
        for probe in forbidden_plaintexts:
            if probe and probe in line:
                findings.append(
                    AuditFinding(file_label, line_number, "PLAINTEXT_MESSAGE_LEAK", "forbidden_test_plaintext")
                )
                break

    if AEAD_EXCEPTION_RE.search(line):
        findings.append(AuditFinding(file_label, line_number, "CRYPTO_AEAD_EXCEPTION", "aead_bad_tag_exception"))

    if STRICT_MODE_RE.search(line):
        findings.append(AuditFinding(file_label, line_number, "STRICT_MODE_VIOLATION", "strict_mode_policy_violation"))

    return findings


def _parse_threadtime_strictmode_key(line: str) -> Optional[Tuple[str, str, int]]:
    """Returns `(pid, tid, timestamp_ms)` for a threadtime StrictMode line, or None if unmatched."""
    match = THREADTIME_HEADER_RE.match(line)
    if not match:
        return None
    _, hh, mm, ss, ms, pid, tid = match.groups()
    ts_ms = ((int(hh) * 3600 + int(mm) * 60 + int(ss)) * 1000) + int(ms)
    return (pid, tid, ts_ms)


def audit_files(
    files: Sequence[Path],
    forbidden_plaintexts: Optional[Sequence[str]] = None,
) -> List[AuditFinding]:
    """Scans all resolved log files line-by-line and returns discovered AuditFinding items."""
    probes = tuple(DEFAULT_FORBIDDEN_PLAINTEXTS) + tuple(forbidden_plaintexts or ())
    findings: List[AuditFinding] = []
    for path in files:
        label = path.as_posix()
        exempt_contacts_finalizer: Dict[Tuple[str, str], int] = {}
        pending_disk: Optional[AuditFinding] = None
        disk_key = None
        receiver = False
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, line in enumerate(handle, start=1):
                line_findings = scan_line(line, label, idx, probes)
                tt = _parse_threadtime_strictmode_key(line)
                if pending_disk and tt == disk_key:
                    # Fail closed on truncated, mixed or application stacks. Remove only
                    # the original disk finding, leaving all leak checks intact.
                    if "org.pqchat.dht" in line or "at " not in line or idx - pending_disk.line_number > 64:
                        pending_disk = None
                    elif CONTACTS_RECEIVER_RE.search(line):
                        receiver = True
                    elif "at com.android.internal.os.ZygoteInit.main(" in line:
                        if receiver:
                            findings.remove(pending_disk)
                        pending_disk = None
                strict = next((f for f in line_findings if f.category == "STRICT_MODE_VIOLATION"), None)
                if strict and "org.pqchat.dht" not in line:
                    if tt and tt[0] == tt[1] and CONTACTS_DISK_RE.search(line):
                        pending_disk, disk_key, receiver = strict, tt, False
                    if SYSTEM_CONTACTS_STRICTMODE_RE.search(line):
                        if tt is not None:
                            exempt_contacts_finalizer[(tt[0], tt[1])] = tt[2]
                        line_findings = [f for f in line_findings if f.category != "STRICT_MODE_VIOLATION"]
                    elif tt is not None and SYSTEM_CONTACTS_CLOSEGUARD_RE.search(line):
                        prev_ts = exempt_contacts_finalizer.get((tt[0], tt[1]))
                        if prev_ts is not None and 0 <= tt[2] - prev_ts <= 1000:
                            line_findings = [f for f in line_findings if f.category != "STRICT_MODE_VIOLATION"]
                findings.extend(line_findings)
    return findings


def render_markdown_report(
    title: str,
    files_scanned: Sequence[Path],
    findings: Sequence[AuditFinding],
) -> str:
    """Formats a redacted Markdown security audit summary suitable for `$GITHUB_STEP_SUMMARY`."""
    counts: Dict[str, int] = {
        "PRIVATE_KEY_OR_SEED_LEAK": 0,
        "PLAINTEXT_MESSAGE_LEAK": 0,
        "CRYPTO_AEAD_EXCEPTION": 0,
        "STRICT_MODE_VIOLATION": 0,
    }
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1

    status_badge = "✅ CLEAN (0 findings)" if not findings else f"❌ FAILED ({len(findings)} finding(s))"
    lines = [
        f"### 🔒 {title}",
        "",
        f"- **Audit Result:** {status_badge}",
        f"- **Log Files Scanned:** `{len(files_scanned)}`",
        "",
        "| Security Check Category | Findings | Status |",
        "| :--- | ---: | :---: |",
        f"| Private Keys, Seeds, `TARGET0` & Pairing QR | `{counts['PRIVATE_KEY_OR_SEED_LEAK']}` | {'✅ PASS' if counts['PRIVATE_KEY_OR_SEED_LEAK'] == 0 else '❌ LEAK'} |",
        f"| Unencrypted Plaintext Message Strings | `{counts['PLAINTEXT_MESSAGE_LEAK']}` | {'✅ PASS' if counts['PLAINTEXT_MESSAGE_LEAK'] == 0 else '❌ LEAK'} |",
        f"| `AEADBadTagException` Crypto Errors | `{counts['CRYPTO_AEAD_EXCEPTION']}` | {'✅ PASS' if counts['CRYPTO_AEAD_EXCEPTION'] == 0 else '❌ ERROR'} |",
        f"| `StrictMode` Policy Violations | `{counts['STRICT_MODE_VIOLATION']}` | {'✅ PASS' if counts['STRICT_MODE_VIOLATION'] == 0 else '❌ VIOLATION'} |",
        "",
    ]
    if findings:
        lines.append("#### Finding Locations (Redacted)")
        lines.append("")
        lines.append("| File | Line | Category | Rule |")
        lines.append("| :--- | ---: | :--- | :--- |")
        for finding in findings[:50]:
            lines.append(
                f"| `{Path(finding.file_path).name}` | `{finding.line_number}` | `{finding.category}` | `{finding.rule_id}` |"
            )
        lines.append("")
    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parses command-line arguments for the logcat security leak auditor."""
    parser = argparse.ArgumentParser(description="Security leak auditor for Android logcat and emulator logs")
    parser.add_argument(
        "--input",
        dest="inputs",
        action="append",
        default=[],
        help="File, log directory, or glob pattern to scan (repeatable)",
    )
    parser.add_argument(
        "--forbidden-text",
        dest="forbidden_texts",
        action="append",
        default=[],
        help="Additional forbidden plaintext message substring (repeatable)",
    )
    parser.add_argument(
        "--summary-title",
        default="Android Logcat & Emulator Security Audit",
        help="Heading for the generated Markdown report",
    )
    parser.add_argument(
        "--append-github-summary",
        action="store_true",
        help="Append redacted Markdown audit report to $GITHUB_STEP_SUMMARY",
    )
    parser.add_argument(
        "--report-out",
        help="Optional path to write the Markdown audit report",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Exit 0 even when zero matching log files are discovered",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Executes the logcat audit workflow and exits non-zero on leaks or missing inputs."""
    args = parse_args(argv)
    inputs = args.inputs or ["/tmp/emu_*.log"]
    files = collect_target_files(inputs)
    if not files and not args.allow_empty:
        print("[Security Audit] ERROR: No log files matched input specification.", file=sys.stderr, flush=True)
        return 1

    findings = audit_files(files, forbidden_plaintexts=args.forbidden_texts)
    report_md = render_markdown_report(args.summary_title, files, findings)

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_md, encoding="utf-8")

    if args.append_github_summary:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(report_md + "\n")

    print(
        f"[Security Audit] Scanned {len(files)} log file(s); discovered {len(findings)} finding(s).",
        flush=True,
    )
    for finding in findings[:50]:
        print(
            f"[Security Audit] FAIL {finding.file_path}:{finding.line_number} "
            f"[{finding.category}:{finding.rule_id}]",
            flush=True,
        )

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
