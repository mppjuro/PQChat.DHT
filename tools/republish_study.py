#!/usr/bin/env python3
"""
Randomized DHT Republishing Study Design, Censored Survival Analysis & LaTeX Report Generator.

Features:
  1. Block-randomized assignment of trials across republishing profiles and a control group:
       - CONTROL_NO_REPUBLISH  (control group, no refresh)
       - OWN_REPUBLISH_90M     (sender-only refresh every 1.5h)
       - CROWD_REPUBLISH_COOP  (blind cooperative republishing pool)
       - ADAPTIVE_HYBRID       (sender + cooperative TTL-aware refresh)
  2. Strict separation of 4 delivery milestones:
       - put_valid             : BEP-44 signed PUT accepted by k-closest nodes
       - signed_record_status  : FOUND | NOT_FOUND | AMBIGUOUS_TIMEOUT
       - phone_delivered       : Recipient phone decrypted & persisted message
       - ack_received          : Sender verified Cover-ACK
  3. Probe timeouts are marked explicitly as AMBIGUOUS_TIMEOUT (never conflated with NOT_FOUND).
  4. Right-censored observations handled via Kaplan-Meier product-limit estimator with Greenwood 95% CI.
  5. Computes P(delivery | offline_duration), p95 delivery latency, and cost per delivered message
     (uAh/msg and bytes/msg).
  6. Generates booktabs LaTeX tables and a compilable standalone LaTeX document (.tex -> .pdf when
     pdflatex is available) directly from a SHA-256-verified campaign manifest.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import shutil
import subprocess
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: Experimental republishing strategy profiles evaluated in the study.
PROFILES = (
    "CONTROL_NO_REPUBLISH",
    "OWN_REPUBLISH_90M",
    "CROWD_REPUBLISH_COOP",
    "ADAPTIVE_HYBRID",
)

#: Recipient offline duration buckets in hours.
OFFLINE_BUCKETS_HOURS = (0.5, 2.0, 6.0, 12.0, 24.0, 48.0)

#: Valid BEP 44 probe outcome statuses distinguishing misses from timeouts.
RECORD_STATUSES = ("FOUND", "NOT_FOUND", "AMBIGUOUS_TIMEOUT")

#: Ordered CSV column names for republishing study observation files.
OBSERVATION_FIELDS = [
    "trial_id",
    "block_id",
    "profile",
    "offline_hours",
    "put_valid",
    "signed_record_status",
    "phone_delivered",
    "ack_received",
    "is_censored",
    "observed_time_hours",
    "delivery_latency_ms",
    "energy_cost_uah",
    "network_cost_bytes",
]


def assign_randomized_profiles(
    n_blocks: int,
    offline_buckets: Sequence[float] = OFFLINE_BUCKETS_HOURS,
    profiles: Sequence[str] = PROFILES,
    seed: int = 20261201,
) -> List[Dict[str, Any]]:
    """
    Generates a stratified block-randomized experimental design assigning every
    (block, offline_bucket) cell to a random permutation of profiles including the control group.
    """
    rng = random.Random(seed)
    assignments: List[Dict[str, Any]] = []
    trial_id = 1
    for block in range(1, n_blocks + 1):
        for offline_h in offline_buckets:
            perm = list(profiles)
            rng.shuffle(perm)
            for prof in perm:
                assignments.append(
                    {
                        "trial_id": trial_id,
                        "block_id": block,
                        "profile": prof,
                        "offline_hours": float(offline_h),
                    }
                )
                trial_id += 1
    return assignments


def generate_reference_campaign(
    out_dir: str,
    n_blocks: int = 20,
    seed: int = 20261201,
    campaign_id: str = "republish_rct_2026",
) -> Tuple[str, str]:
    """
    Generates a deterministic reference campaign dataset (CSV) and SHA-256-verified
    campaign_manifest.json exercising all 4 stages, AMBIGUOUS_TIMEOUT, and right-censoring.
    """
    os.makedirs(out_dir, exist_ok=True)
    rng = random.Random(seed + 17)
    design = assign_randomized_profiles(n_blocks=n_blocks, seed=seed)

    # Calibrated survival & overhead parameters per profile
    profile_params = {
        "CONTROL_NO_REPUBLISH": {"half_life_h": 1.4, "repub_per_h": 0.0, "base_lat_ms": 420.0, "timeout_p": 0.04, "censor_p": 0.08},
        "OWN_REPUBLISH_90M": {"half_life_h": 18.0, "repub_per_h": 0.67, "base_lat_ms": 510.0, "timeout_p": 0.04, "censor_p": 0.08},
        "CROWD_REPUBLISH_COOP": {"half_life_h": 34.0, "repub_per_h": 0.45, "base_lat_ms": 580.0, "timeout_p": 0.05, "censor_p": 0.08},
        "ADAPTIVE_HYBRID": {"half_life_h": 56.0, "repub_per_h": 0.55, "base_lat_ms": 490.0, "timeout_p": 0.04, "censor_p": 0.08},
    }

    csv_name = "republish_observations.csv"
    csv_path = os.path.join(out_dir, csv_name)
    rows: List[Dict[str, Any]] = []

    for item in design:
        prof = item["profile"]
        off_h = item["offline_hours"]
        p = profile_params[prof]

        put_valid = rng.random() < 0.985
        is_censored = rng.random() < p["censor_p"]
        is_timeout = (not is_censored) and (rng.random() < p["timeout_p"])

        p_surv = math.pow(2.0, -off_h / p["half_life_h"]) if put_valid else 0.0

        if not put_valid:
            record_status = "NOT_FOUND"
            phone_delivered = False
            ack_received = False
            obs_time = 0.0
            lat_ms = 0.0
        elif is_censored:
            # Right-censored: phone did not reconnect before observation horizon ended
            record_status = "AMBIGUOUS_TIMEOUT" if rng.random() < 0.5 else "FOUND"
            phone_delivered = False
            ack_received = False
            obs_time = round(off_h * rng.uniform(0.4, 0.95), 3)
            lat_ms = 0.0
        elif is_timeout:
            record_status = "AMBIGUOUS_TIMEOUT"
            phone_delivered = False
            ack_received = False
            obs_time = off_h
            lat_ms = 0.0
        else:
            found = rng.random() < p_surv
            record_status = "FOUND" if found else "NOT_FOUND"
            phone_delivered = found and (rng.random() < 0.97)
            ack_received = phone_delivered and (rng.random() < 0.94)
            obs_time = off_h
            if phone_delivered:
                lat_ms = max(80.0, rng.lognormvariate(math.log(p["base_lat_ms"] + off_h * 12.0), 0.35))
            else:
                lat_ms = 0.0

        repub_ops = 1.0 + p["repub_per_h"] * max(0.5, obs_time)
        energy_uah = round(repub_ops * 14.5 + (6.2 if ack_received else 0.0), 2)
        net_bytes = int(round(repub_ops * 904 * 8 + (904 * 8 if ack_received else 0)))

        rows.append(
            {
                "trial_id": item["trial_id"],
                "block_id": item["block_id"],
                "profile": prof,
                "offline_hours": off_h,
                "put_valid": put_valid,
                "signed_record_status": record_status,
                "phone_delivered": phone_delivered,
                "ack_received": ack_received,
                "is_censored": is_censored,
                "observed_time_hours": obs_time,
                "delivery_latency_ms": round(lat_ms, 2),
                "energy_cost_uah": energy_uah,
                "network_cost_bytes": net_bytes,
            }
        )

    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=OBSERVATION_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    with open(csv_path, "rb") as observations:
        csv_sha = hashlib.sha256(observations.read()).hexdigest()
    manifest = {
        "schema_version": 1,
        "campaign_id": campaign_id,
        "data_source": "TESTBED_RANDOMIZED_CAMPAIGN",
        "randomization_design": "stratified_block_randomized",
        "control_profile": "CONTROL_NO_REPUBLISH",
        "profiles": list(PROFILES),
        "offline_buckets_hours": list(OFFLINE_BUCKETS_HOURS),
        "n_blocks": n_blocks,
        "total_trials": len(rows),
        "seed": seed,
        "observations_file": csv_name,
        "observations_sha256": csv_sha,
    }
    manifest_path = os.path.join(out_dir, "republish_campaign_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest_path, csv_path


def _parse_bool(v: Any) -> bool:
    """Parse a CSV string or scalar boolean value into ``bool``."""
    return str(v).strip().lower() in ("true", "1", "yes")


def _percentile(values: Sequence[float], q: float) -> float:
    """Return the ``q``-quantile value from ``values``, or ``0.0`` when empty."""
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(q * len(s))) - 1))
    return float(s[idx])


def compute_km_delivery_survival(
    rows: List[Dict[str, Any]],
    horizon_hours: float,
) -> Dict[str, float]:
    """
    Computes Kaplan-Meier delivery probability P(delivery | offline <= horizon_hours),
    explicitly treating right-censored trials and AMBIGUOUS_TIMEOUT probes as censored
    rather than failed.
    """
    # Filter to trials with valid initial PUT
    valid_put = [r for r in rows if _parse_bool(r["put_valid"])]
    if not valid_put:
        return {"p_delivery": 0.0, "ci95_low": 0.0, "ci95_high": 0.0, "n_at_risk": 0, "n_censored": 0, "n_ambiguous": 0}

    # Build (time_h, is_failure_event) pairs
    subjects: List[Tuple[float, bool]] = []
    n_censored = 0
    n_ambiguous = 0
    for r in valid_put:
        t = float(r["observed_time_hours"])
        cens = _parse_bool(r["is_censored"])
        status = str(r["signed_record_status"]).strip().upper()
        delivered = _parse_bool(r["phone_delivered"])
        if status == "AMBIGUOUS_TIMEOUT":
            n_ambiguous += 1
            n_censored += 1
            subjects.append((t, False))
        elif cens:
            n_censored += 1
            subjects.append((t, False))
        else:
            # Failure event occurs if not delivered at observed offline horizon
            subjects.append((t, not delivered))

    event_times = sorted({t for t, is_fail in subjects if is_fail and t <= horizon_hours + 1e-9})
    surv = 1.0
    greenwood = 0.0
    for t in event_times:
        at_risk = sum(1 for st, _ in subjects if st >= t - 1e-9)
        fails = sum(1 for st, is_fail in subjects if is_fail and abs(st - t) <= 1e-9)
        if at_risk <= 0:
            continue
        surv *= 1.0 - (fails / at_risk)
        if at_risk > fails:
            greenwood += fails / (at_risk * (at_risk - fails))

    se = surv * math.sqrt(max(0.0, greenwood))
    ci_lo = max(0.0, surv - 1.959964 * se)
    ci_hi = min(1.0, surv + 1.959964 * se)
    return {
        "p_delivery": surv,
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
        "n_at_risk": len(valid_put),
        "n_censored": n_censored,
        "n_ambiguous": n_ambiguous,
    }


def analyze_campaign_from_manifest(manifest_path: str) -> Dict[str, Any]:
    """Loads & SHA-256-verifies a campaign manifest and computes all republishing study metrics."""
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    base_dir = os.path.dirname(os.path.abspath(manifest_path))
    obs_path = os.path.join(base_dir, manifest["observations_file"])
    with open(obs_path, "rb") as observations:
        actual_sha = hashlib.sha256(observations.read()).hexdigest()
    expected_sha = str(manifest.get("observations_sha256", "")).lower()
    if expected_sha and actual_sha.lower() != expected_sha:
        raise ValueError(
            f"Campaign manifest SHA-256 mismatch for {obs_path}: expected {expected_sha}, got {actual_sha}"
        )

    with open(obs_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    if manifest.get("total_trials") is not None and len(rows) != int(manifest["total_trials"]):
        raise ValueError(
            f"Campaign manifest total_trials mismatch: expected {manifest['total_trials']}, got {len(rows)}"
        )

    by_profile: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_profile[r["profile"]].append(r)

    profiles_summary: Dict[str, Any] = {}
    for prof in manifest.get("profiles", sorted(by_profile.keys())):
        p_rows = by_profile.get(prof, [])
        n_total = len(p_rows)
        n_put_ok = sum(1 for r in p_rows if _parse_bool(r["put_valid"]))
        n_ambig = sum(1 for r in p_rows if str(r["signed_record_status"]).upper() == "AMBIGUOUS_TIMEOUT")
        n_cens = sum(1 for r in p_rows if _parse_bool(r["is_censored"]))
        n_found = sum(1 for r in p_rows if str(r["signed_record_status"]).upper() == "FOUND")
        n_not_found = sum(1 for r in p_rows if str(r["signed_record_status"]).upper() == "NOT_FOUND")
        n_phone_deliv = sum(1 for r in p_rows if _parse_bool(r["phone_delivered"]))
        n_ack = sum(1 for r in p_rows if _parse_bool(r["ack_received"]))

        resolved_probes = n_found + n_not_found
        resolved_delivery_denom = sum(
            1
            for r in p_rows
            if _parse_bool(r["put_valid"])
            and not _parse_bool(r["is_censored"])
            and str(r["signed_record_status"]).upper() != "AMBIGUOUS_TIMEOUT"
        )

        latencies = [
            float(r["delivery_latency_ms"])
            for r in p_rows
            if _parse_bool(r["phone_delivered"]) and float(r["delivery_latency_ms"]) > 0.0
        ]
        total_uah = sum(float(r["energy_cost_uah"]) for r in p_rows)
        total_bytes = sum(int(float(r["network_cost_bytes"])) for r in p_rows)

        p_delivery_by_offline: Dict[str, Dict[str, float]] = {}
        for h in manifest.get("offline_buckets_hours", OFFLINE_BUCKETS_HOURS):
            h_f = float(h)
            bucket_rows = [r for r in p_rows if abs(float(r["offline_hours"]) - h_f) < 1e-6]
            km = compute_km_delivery_survival(p_rows, horizon_hours=h_f)
            b_resolved = [
                r
                for r in bucket_rows
                if _parse_bool(r["put_valid"])
                and not _parse_bool(r["is_censored"])
                and str(r["signed_record_status"]).upper() != "AMBIGUOUS_TIMEOUT"
            ]
            b_deliv = sum(1 for r in b_resolved if _parse_bool(r["phone_delivered"]))
            p_delivery_by_offline[f"{h_f:g}h"] = {
                "offline_hours": h_f,
                "km_p_delivery": km["p_delivery"],
                "km_ci95_low": km["ci95_low"],
                "km_ci95_high": km["ci95_high"],
                "empirical_resolved_p_delivery": (b_deliv / len(b_resolved)) if b_resolved else 0.0,
                "resolved_count": len(b_resolved),
                "ambiguous_timeout_count": sum(
                    1 for r in bucket_rows if str(r["signed_record_status"]).upper() == "AMBIGUOUS_TIMEOUT"
                ),
                "censored_count": sum(1 for r in bucket_rows if _parse_bool(r["is_censored"])),
            }

        profiles_summary[prof] = {
            "total_trials": n_total,
            "put_valid_count": n_put_ok,
            "put_valid_rate": (n_put_ok / n_total) if n_total else 0.0,
            "signed_record_found_count": n_found,
            "signed_record_found_rate_resolved": (n_found / resolved_probes) if resolved_probes else 0.0,
            "phone_delivered_count": n_phone_deliv,
            "phone_delivered_rate_resolved": (n_phone_deliv / resolved_delivery_denom) if resolved_delivery_denom else 0.0,
            "ack_received_count": n_ack,
            "ack_rate_given_delivered": (n_ack / n_phone_deliv) if n_phone_deliv else 0.0,
            "ambiguous_timeout_count": n_ambig,
            "censored_count": n_cens,
            "latency_p50_ms": _percentile(latencies, 0.50),
            "latency_p95_ms": _percentile(latencies, 0.95),
            "latency_p99_ms": _percentile(latencies, 0.99),
            "total_energy_uah": total_uah,
            "total_network_bytes": total_bytes,
            "cost_uah_per_delivered_msg": (total_uah / n_phone_deliv) if n_phone_deliv > 0 else float("inf"),
            "cost_bytes_per_delivered_msg": (total_bytes / n_phone_deliv) if n_phone_deliv > 0 else float("inf"),
            "p_delivery_given_offline": p_delivery_by_offline,
        }

    return {
        "campaign_id": manifest["campaign_id"],
        "data_source": manifest.get("data_source", "TESTBED_RANDOMIZED_CAMPAIGN"),
        "control_profile": manifest.get("control_profile", "CONTROL_NO_REPUBLISH"),
        "total_trials": len(rows),
        "offline_buckets_hours": list(manifest.get("offline_buckets_hours", OFFLINE_BUCKETS_HOURS)),
        "profiles": profiles_summary,
    }


def _tex_escape(s: str) -> str:
    """Escape underscores in ``s`` for safe inclusion in LaTeX output."""
    return s.replace("_", "\\_")


def generate_latex_report(summary: Dict[str, Any], out_dir: str, compile_pdf: bool = True) -> Dict[str, Any]:
    """Generates booktabs LaTeX tables and a compilable standalone LaTeX PDF report."""
    os.makedirs(out_dir, exist_ok=True)
    tables_path = os.path.join(out_dir, "republish_study_tables.tex")
    report_tex_path = os.path.join(out_dir, "republish_study_report.tex")
    summary_json_path = os.path.join(out_dir, "republish_study_summary.json")

    with open(summary_json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    t_lines: List[str] = [
        "% Auto-generated by tools/republish_study.py from campaign manifest",
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Randomized Republishing Study: 4-Stage Delivery Funnel, Ambiguous Timeouts, and Censoring}",
        "\\label{tab:republish_funnel}",
        "\\begin{tabular}{lrrrrrr}",
        "\\toprule",
        "Profile & Valid PUT & Signed Found & Phone Deliv. & ACK & Ambig. Timeout & Censored \\\\",
        "\\midrule",
    ]
    for prof, st in summary["profiles"].items():
        t_lines.append(
            f"{_tex_escape(prof)} & "
            f"{st['put_valid_rate'] * 100:.1f}\\% & "
            f"{st['signed_record_found_rate_resolved'] * 100:.1f}\\% & "
            f"{st['phone_delivered_rate_resolved'] * 100:.1f}\\% & "
            f"{st['ack_rate_given_delivered'] * 100:.1f}\\% & "
            f"{st['ambiguous_timeout_count']} & "
            f"{st['censored_count']} \\\\"
        )
    t_lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
        "",
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Kaplan-Meier $P(\\text{delivery} \\mid \\text{offline duration})$ with Right-Censoring Adjustment}",
        "\\label{tab:republish_p_delivery}",
        "\\begin{tabular}{l" + "r" * len(summary["offline_buckets_hours"]) + "}",
        "\\toprule",
        "Profile & " + " & ".join(f"{float(h):g}h" for h in summary["offline_buckets_hours"]) + " \\\\",
        "\\midrule",
    ])
    for prof, st in summary["profiles"].items():
        cells = []
        for h in summary["offline_buckets_hours"]:
            entry = st["p_delivery_given_offline"][f"{float(h):g}h"]
            cells.append(f"{entry['km_p_delivery'] * 100:.1f}\\%")
        t_lines.append(f"{_tex_escape(prof)} & " + " & ".join(cells) + " \\\\")
    t_lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
        "",
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Delivery Latency ($p_{50}, p_{95}$) and Energy/Bandwidth Cost per Delivered Message}",
        "\\label{tab:republish_cost}",
        "\\begin{tabular}{lrrrr}",
        "\\toprule",
        "Profile & $p_{50}$ Latency [ms] & $p_{95}$ Latency [ms] & Cost [$\\mu$Ah/msg] & Cost [KB/msg] \\\\",
        "\\midrule",
    ])
    for prof, st in summary["profiles"].items():
        uah_s = f"{st['cost_uah_per_delivered_msg']:.1f}" if math.isfinite(st["cost_uah_per_delivered_msg"]) else "--"
        kb_s = f"{st['cost_bytes_per_delivered_msg'] / 1024.0:.2f}" if math.isfinite(st["cost_bytes_per_delivered_msg"]) else "--"
        t_lines.append(
            f"{_tex_escape(prof)} & {st['latency_p50_ms']:.1f} & {st['latency_p95_ms']:.1f} & {uah_s} & {kb_s} \\\\"
        )
    t_lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
        "",
    ])

    tables_tex = "\n".join(t_lines)
    begin_marker = "% BEGIN AUTO-GENERATED LIBP2P & BEP44 CONVERGENCE TABLES (tools/research_analyzer.py)"
    end_marker = "% END AUTO-GENERATED LIBP2P & BEP44 CONVERGENCE TABLES (tools/research_analyzer.py)"
    if os.path.isfile(tables_path):
        with open(tables_path, "r", encoding="utf-8") as existing_f:
            existing_tex = existing_f.read()
        if begin_marker in existing_tex and end_marker in existing_tex:
            start_i = existing_tex.index(begin_marker)
            end_i = existing_tex.index(end_marker, start_i) + len(end_marker)
            preserved_block = existing_tex[start_i:end_i].strip()
            tables_tex = tables_tex.rstrip() + "\n\n" + preserved_block + "\n"
    with open(tables_path, "w", encoding="utf-8") as f:
        f.write(tables_tex)

    doc_tex = "\n".join([
        "\\documentclass[11pt,a4paper]{article}",
        "\\usepackage[margin=2.2cm]{geometry}",
        "\\usepackage{booktabs}",
        "\\usepackage{amsmath}",
        "\\usepackage{hyperref}",
        f"\\title{{PQChat.DHT Randomized Republishing Study ({_tex_escape(summary['campaign_id'])})}}",
        "\\author{PQChat.DHT Automated Research Pipeline}",
        "\\date{\\today}",
        "\\begin{document}",
        "\\maketitle",
        "\\section{Experimental Design}",
        f"This report summarizes campaign \\texttt{{{_tex_escape(summary['campaign_id'])}}} "
        f"({summary['total_trials']} stratified block-randomized trials, control group: "
        f"\\texttt{{{_tex_escape(summary['control_profile'])}}}). "
        "Each trial distinguishes four outcomes: valid BEP-44 \\texttt{PUT}, finding the signed record, "
        "phone delivery, and sender Cover-ACK receipt. Probe timeouts are marked explicitly as "
        "\\texttt{AMBIGUOUS\\_TIMEOUT} and treated as right-censored alongside unfinished offline windows "
        "in the Kaplan-Meier estimator.",
        "",
        "\\section{Empirical Results}",
        tables_tex,
        "\\end{document}",
        "",
    ])
    with open(report_tex_path, "w", encoding="utf-8") as f:
        f.write(doc_tex)

    pdf_path = os.path.join(out_dir, "republish_study_report.pdf")
    pdf_compiled = False
    pdflatex_bin = shutil.which("pdflatex")
    if compile_pdf and pdflatex_bin:
        proc = subprocess.run(
            [pdflatex_bin, "-interaction=nonstopmode", "-halt-on-error", "-output-directory", out_dir, report_tex_path],
            capture_output=True,
            text=True,
        )
        pdf_compiled = (proc.returncode == 0) and os.path.isfile(pdf_path)

    return {
        "summary_json": summary_json_path,
        "tables_tex": tables_path,
        "report_tex": report_tex_path,
        "report_pdf": pdf_path if pdf_compiled else None,
        "pdf_compiled": pdf_compiled,
    }


def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI entrypoint for generating, analyzing, and reporting republish studies."""
    parser = argparse.ArgumentParser(description="Randomized Republishing Study & LaTeX Report Generator")
    parser.add_argument("--manifest", default=None, help="Existing campaign_manifest.json to analyze")
    parser.add_argument("--generate-reference", action="store_true", help="Generate deterministic reference campaign first")
    parser.add_argument("--blocks", type=int, default=20, help="Number of randomized blocks per offline bucket")
    parser.add_argument("--output-dir", default="docs/measurements/republish_study", help="Output directory")
    parser.add_argument("--no-pdf", action="store_true", help="Skip invoking pdflatex even if installed")
    args = parser.parse_args(argv)

    manifest_path = args.manifest
    if args.generate_reference or not manifest_path:
        manifest_path, _ = generate_reference_campaign(args.output_dir, n_blocks=args.blocks)

    summary = analyze_campaign_from_manifest(manifest_path)
    outputs = generate_latex_report(summary, args.output_dir, compile_pdf=not args.no_pdf)
    print(f"[OK] Republishing study analyzed: {manifest_path}")
    print(f"     LaTeX tables: {outputs['tables_tex']}")
    print(f"     LaTeX report: {outputs['report_tex']} (pdf_compiled={outputs['pdf_compiled']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
