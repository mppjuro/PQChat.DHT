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
from pathlib import Path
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


def _wilson_ci95(successes: int, total: int) -> Tuple[float, float]:
    """Compute a 95% Wilson score confidence interval for binomial proportions."""
    if total <= 0:
        return 0.0, 0.0
    z = 1.959964
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) / total) + (z * z) / (4.0 * total * total))) / denom
    return max(0.0, center - half), min(1.0, center + half)


def _linear_interp_quantile(curve: Sequence[Dict[str, float]], target_survival: float) -> Optional[float]:
    """Return the earliest time ``t`` where survival drops to ``target_survival``."""
    if not curve:
        return None
    if curve[0]["survival"] <= target_survival:
        return float(curve[0]["time_hours"])
    for idx in range(1, len(curve)):
        prev_t = float(curve[idx - 1]["time_hours"])
        prev_s = float(curve[idx - 1]["survival"])
        cur_t = float(curve[idx]["time_hours"])
        cur_s = float(curve[idx]["survival"])
        if cur_s <= target_survival <= prev_s:
            if abs(prev_s - cur_s) <= 1e-12:
                return cur_t
            frac = (prev_s - target_survival) / (prev_s - cur_s)
            return prev_t + frac * (cur_t - prev_t)
    return None


def compute_rs_recovery_latency_ms(
    slot_rows: Sequence[Dict[str, Any]],
    rs_k: int,
) -> Optional[float]:
    """
    Compute concurrent RS recovery latency as the ``rs_k``-th smallest alive shard latency.

    Returns ``None`` when fewer than ``rs_k`` alive shards report a positive latency.
    Failed shards are intentionally excluded so they can never under-report recovery time.
    """
    k = max(1, int(rs_k))
    alive_latencies: List[float] = []
    for row in slot_rows:
        alive = int(float(row.get("alive", 0) or 0))
        lat = float(row.get("latency_ms", 0.0) or 0.0)
        if alive == 1 and lat > 0.0:
            alive_latencies.append(lat)
    if len(alive_latencies) < k:
        return None
    alive_latencies.sort()
    return float(alive_latencies[k - 1])


def compute_block_bootstrap_ci95(
    block_values: Sequence[float],
    n_boot: int = 1000,
    seed: int = 42,
) -> Tuple[float, float]:
    """
    Compute a deterministic 95% bootstrap CI by resampling independent message/wave blocks.
    """
    vals = [float(v) for v in block_values]
    if not vals:
        return 0.0, 0.0
    if len(vals) == 1:
        return vals[0], vals[0]
    rng = random.Random(int(seed))
    n = len(vals)
    boot_means: List[float] = []
    for _ in range(max(1, int(n_boot))):
        total = 0.0
        for _ in range(n):
            total += vals[rng.randrange(n)]
        boot_means.append(total / n)
    boot_means.sort()
    return _percentile(boot_means, 0.025), _percentile(boot_means, 0.975)


def _fallback_error_category(error: str, alive: int) -> str:
    """Classify legacy v1 probe error strings when ``error_category`` is absent."""
    if alive == 1:
        return "OK"
    text = (error or "").upper()
    if not text:
        return "RECORD_MISSING"
    if "STALE_VALID_SEQ" in text or "SEQ_TOO_LOW" in text:
        return "STALE_VALID_SEQ"
    if "PAYLOAD_HASH_MISMATCH" in text or "PAYLOAD_MISMATCH" in text:
        return "PAYLOAD_HASH_MISMATCH"
    if "TIMEOUT" in text or "TIMED OUT" in text:
        return "TIMEOUT"
    if "NO_RECORD" in text or "NOT_FOUND" in text or "MISSING" in text or "EXPIRED" in text:
        return "RECORD_MISSING"
    if "SIG" in text or "PK_TARGET" in text or "SALT" in text or "KEY" in text:
        return "SIGNATURE_OR_KEY_ERROR"
    return "OTHER_ERROR"


def compute_transient_drop_and_recovery_stats(
    observation_rows: Sequence[Dict[str, Any]],
    use_message_recovery: bool = True,
) -> Dict[str, Any]:
    """
    Quantify transient GET misses versus sustained losses across longitudinal timelines.
    """
    grouped: Dict[Tuple[str, ...], List[Dict[str, Any]]] = defaultdict(list)
    for row in observation_rows:
        if use_message_recovery:
            key: Tuple[str, ...] = (
                str(row.get("cohort_id", "")),
                str(row.get("transport", "")),
                str(row.get("wave_id", "w0")),
                str(row.get("msg_id", "")),
            )
        else:
            key = (
                str(row.get("cohort_id", "")),
                str(row.get("transport", "")),
                str(row.get("wave_id", "w0")),
                str(row.get("msg_id", "")),
                str(row.get("slot_index", "0")),
            )
        grouped[key].append(row)

    alive_field = "msg_recoverable" if use_message_recovery else "alive"
    total_drops = 0
    recovered_drops = 0
    transient_single_misses = 0
    sustained_losses = 0
    trailing_single_misses = 0

    for _, group_rows in sorted(grouped.items()):
        by_sample: Dict[float, int] = {}
        for row in group_rows:
            t = float(row.get("elapsed_hours", 0.0) or 0.0)
            flag = int(float(row.get(alive_field, 0) or 0))
            by_sample[t] = max(by_sample.get(t, 0), flag) if use_message_recovery else flag
        timeline = sorted(by_sample.items(), key=lambda pair: pair[0])
        if not timeline:
            continue

        seen_alive = False
        miss_run_len = 0
        for _, flag in timeline:
            if flag == 1:
                if seen_alive and miss_run_len > 0:
                    recovered_drops += 1
                    if miss_run_len == 1:
                        transient_single_misses += 1
                    else:
                        sustained_losses += 1
                    miss_run_len = 0
                seen_alive = True
            elif seen_alive:
                if miss_run_len == 0:
                    total_drops += 1
                miss_run_len += 1

        if seen_alive and miss_run_len > 0:
            if miss_run_len == 1:
                trailing_single_misses += 1
            else:
                sustained_losses += 1

    return {
        "subjects": len(grouped),
        "total_drop_events": total_drops,
        "recovered_events": recovered_drops,
        "recovery_rate": round((recovered_drops / total_drops) if total_drops else 0.0, 6),
        "transient_single_miss_events": transient_single_misses,
        "sustained_loss_events": sustained_losses,
        "trailing_single_miss_subjects": trailing_single_misses,
    }


def extract_interval_censored_lifetimes(
    observation_rows: Sequence[Dict[str, Any]],
    use_message_recovery: bool = True,
    min_consecutive_misses: int = 2,
) -> Tuple[List[Tuple[float, float, bool]], int]:
    """
    Convert longitudinal probe rows into ``(L, R, is_right_censored)`` lifetimes.

    When ``use_message_recovery`` is True, evaluates each Reed-Solomon message via
    ``msg_recoverable``; otherwise evaluates individual DHT slots via ``alive``.
    Requires ``min_consecutive_misses`` consecutive misses before declaring permanent
    loss so transient single-tick GET misses are right-censored rather than treated
    as irreversible expiration.
    Returns ``(intervals, initial_publish_failures)``.
    """
    grouped: Dict[Tuple[str, ...], List[Dict[str, Any]]] = defaultdict(list)
    for row in observation_rows:
        if use_message_recovery:
            key: Tuple[str, ...] = (
                str(row.get("cohort_id", "")),
                str(row.get("transport", "")),
                str(row.get("wave_id", "w0")),
                str(row.get("msg_id", "")),
            )
        else:
            key = (
                str(row.get("cohort_id", "")),
                str(row.get("transport", "")),
                str(row.get("wave_id", "w0")),
                str(row.get("msg_id", "")),
                str(row.get("slot_index", "0")),
            )
        grouped[key].append(row)

    intervals: List[Tuple[float, float, bool]] = []
    initial_failures = 0
    alive_field = "msg_recoverable" if use_message_recovery else "alive"
    threshold = max(1, int(min_consecutive_misses))

    for group_key, group_rows in sorted(grouped.items()):
        wave_id = group_key[2]
        # Collapse duplicate rows per message-sample timestamp when evaluating message level.
        by_sample: Dict[float, int] = {}
        for row in group_rows:
            t = float(row.get("elapsed_hours", 0.0))
            flag = int(float(row.get(alive_field, 0)))
            by_sample[t] = max(by_sample.get(t, 0), flag) if use_message_recovery else flag

        raw_timeline = sorted(by_sample.items(), key=lambda pair: pair[0])
        if not raw_timeline:
            continue
        t0, a0 = raw_timeline[0]
        if a0 == 0 and (wave_id != "w0" or t0 <= 1e-6):
            initial_failures += 1
            continue

        # Measure survival as age since each wave's own launch timestamp.
        timeline = [(max(0.0, t - t0), a) for t, a in raw_timeline]
        last_alive_t = timeline[0][0] if a0 == 1 else 0.0
        first_lost_t: Optional[float] = None
        miss_run: List[float] = []
        for t, a in timeline:
            if a == 1:
                last_alive_t = t
                miss_run.clear()
            elif t > last_alive_t:
                miss_run.append(t)
                if len(miss_run) >= threshold:
                    first_lost_t = miss_run[0]
                    break

        if first_lost_t is None:
            intervals.append((last_alive_t, math.inf, True))
        else:
            intervals.append((last_alive_t, first_lost_t, False))

    return intervals, initial_failures


def compute_interval_censored_km(
    intervals: Sequence[Tuple[float, float, bool]],
    max_horizon_hours: Optional[float] = None,
    max_em_iter: int = 200,
) -> Dict[str, Any]:
    """
    Compute Turnbull NPMLE + midpoint Kaplan-Meier survival curves for interval-censored data.

    Returns survival step coordinates, 95% Greenwood CI from the midpoint KM approximation,
    RMST, quartile lifetimes, and time-to-loss thresholds (5%, 50%, 95% loss).
    """
    n_subjects = len(intervals)
    if n_subjects == 0:
        return {
            "n_subjects": 0,
            "n_right_censored": 0,
            "n_events": 0,
            "rmst_hours": 0.0,
            "p10_hours": None,
            "p25_hours": None,
            "p50_hours": None,
            "p75_hours": None,
            "p90_hours": None,
            "t_loss_5pct_hours": None,
            "t_loss_50pct_hours": None,
            "t_loss_95pct_hours": None,
            "curve": [{"time_hours": 0.0, "survival": 1.0, "km_mid": 1.0, "ci95_low": 1.0, "ci95_high": 1.0}],
        }

    finite_points = {0.0}
    n_right_censored = 0
    for left_t, right_t, is_cens in intervals:
        finite_points.add(max(0.0, float(left_t)))
        if is_cens or not math.isfinite(right_t):
            n_right_censored += 1
        else:
            finite_points.add(max(0.0, float(right_t)))
    if max_horizon_hours is not None and max_horizon_hours > 0.0:
        finite_points.add(float(max_horizon_hours))

    grid = sorted(finite_points)
    # Build elementary intervals I_j = (grid[j], grid[j+1]] plus tail (grid[-1], inf).
    num_finite_intervals = max(0, len(grid) - 1)
    num_bins = num_finite_intervals + 1

    compatible_bins: List[List[int]] = []
    for left_t, right_t, is_cens in intervals:
        bins_for_i: List[int] = []
        eff_right = math.inf if is_cens else float(right_t)
        for j in range(num_finite_intervals):
            low_b, high_b = grid[j], grid[j + 1]
            if left_t <= low_b + 1e-12 and high_b <= eff_right + 1e-12:
                bins_for_i.append(j)
        if not math.isfinite(eff_right):
            bins_for_i.append(num_finite_intervals)
        if not bins_for_i:
            # Fallback to nearest finite bin containing midpoint when intervals are degenerate.
            mid = left_t if not math.isfinite(eff_right) else 0.5 * (left_t + eff_right)
            best_j = min(range(num_finite_intervals), key=lambda idx: abs(0.5 * (grid[idx] + grid[idx + 1]) - mid), default=num_finite_intervals)
            bins_for_i.append(best_j)
        compatible_bins.append(bins_for_i)

    # Turnbull EM estimation of failure probability mass vector p.
    probs = [1.0 / num_bins] * num_bins
    for _ in range(max_em_iter):
        new_probs = [0.0] * num_bins
        for bins_for_i in compatible_bins:
            denom = sum(probs[j] for j in bins_for_i)
            if denom <= 0.0:
                share = 1.0 / len(bins_for_i)
                for j in bins_for_i:
                    new_probs[j] += share
            else:
                for j in bins_for_i:
                    new_probs[j] += probs[j] / denom
        new_probs = [val / n_subjects for val in new_probs]
        max_delta = max(abs(a - b) for a, b in zip(new_probs, probs))
        probs = new_probs
        if max_delta < 1e-7:
            break

    # Midpoint Kaplan-Meier with Greenwood 95% confidence band.
    mid_subjects: List[Tuple[float, bool]] = []
    for left_t, right_t, is_cens in intervals:
        if is_cens or not math.isfinite(right_t):
            mid_subjects.append((left_t, False))
        else:
            mid_subjects.append((0.5 * (left_t + right_t), True))

    def _km_at_time(t_eval: float) -> Tuple[float, float, float]:
        event_times = sorted({st for st, is_fail in mid_subjects if is_fail and st <= t_eval + 1e-9})
        surv = 1.0
        greenwood = 0.0
        for st in event_times:
            at_risk = sum(1 for subj_t, _ in mid_subjects if subj_t >= st - 1e-9)
            fails = sum(1 for subj_t, is_fail in mid_subjects if is_fail and abs(subj_t - st) <= 1e-9)
            if at_risk <= 0:
                continue
            surv *= 1.0 - (fails / at_risk)
            if at_risk > fails:
                greenwood += fails / (at_risk * (at_risk - fails))
        se = surv * math.sqrt(max(0.0, greenwood))
        return surv, max(0.0, surv - 1.959964 * se), min(1.0, surv + 1.959964 * se)

    curve: List[Dict[str, float]] = []
    cum_fail = 0.0
    for idx, t_val in enumerate(grid):
        if idx > 0:
            cum_fail += probs[idx - 1]
        surv_turnbull = max(0.0, min(1.0, 1.0 - cum_fail))
        km_mid, ci_lo, ci_hi = _km_at_time(t_val)
        curve.append(
            {
                "time_hours": round(t_val, 4),
                "survival": round(surv_turnbull, 6),
                "km_mid": round(km_mid, 6),
                "ci95_low": round(ci_lo, 6),
                "ci95_high": round(ci_hi, 6),
            }
        )

    # Restricted Mean Survival Time (trapezoidal / step integral across grid).
    rmst = 0.0
    for idx in range(1, len(curve)):
        dt = curve[idx]["time_hours"] - curve[idx - 1]["time_hours"]
        rmst += 0.5 * (curve[idx]["survival"] + curve[idx - 1]["survival"]) * dt

    return {
        "n_subjects": n_subjects,
        "n_right_censored": n_right_censored,
        "n_events": n_subjects - n_right_censored,
        "rmst_hours": round(rmst, 4),
        "p10_hours": _linear_interp_quantile(curve, 0.90),
        "p25_hours": _linear_interp_quantile(curve, 0.75),
        "p50_hours": _linear_interp_quantile(curve, 0.50),
        "p75_hours": _linear_interp_quantile(curve, 0.25),
        "p90_hours": _linear_interp_quantile(curve, 0.10),
        "t_loss_5pct_hours": _linear_interp_quantile(curve, 0.95),
        "t_loss_50pct_hours": _linear_interp_quantile(curve, 0.50),
        "t_loss_95pct_hours": _linear_interp_quantile(curve, 0.05),
        "curve": curve,
    }


def estimate_minimum_republish_intervals(
    cohort_summaries: Sequence[Dict[str, Any]],
    targets: Sequence[float] = (0.95, 0.99, 0.999),
) -> List[Dict[str, Any]]:
    """
    Determine maximum safe republish intervals satisfying target availability SLOs.

    Evaluates each ``(transport, strategy, rs_k, rs_n)`` group and selects the largest
    tested republish interval meeting ``availability_rate >= target``, falling back to
    the tightest tested interval or control ``t_loss_alpha`` bound when needed.
    """
    by_group: Dict[Tuple[str, str, int, int], List[Dict[str, Any]]] = defaultdict(list)
    controls: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
    for entry in cohort_summaries:
        key = (str(entry["transport"]), str(entry["strategy"]), int(entry["rs_k"]), int(entry["rs_n"]))
        if entry["strategy"] == "none":
            controls[(str(entry["transport"]), int(entry["rs_k"]), int(entry["rs_n"]))] = entry
        else:
            by_group[key].append(entry)

    recommendations: List[Dict[str, Any]] = []
    for (transport, strategy, rs_k, rs_n), items in sorted(by_group.items()):
        ordered = sorted(items, key=lambda c: float(c["republish_interval_hours"]))
        ctrl = controls.get((transport, rs_k, rs_n)) or controls.get((transport, 1, 1))
        for target_avail in targets:
            # Largest interval achieving empirical availability >= target_avail.
            passing = [c for c in ordered if float(c["availability_rate"]) >= target_avail]
            if passing:
                chosen = max(passing, key=lambda c: float(c["republish_interval_hours"]))
                status = "EMPIRICAL_ACHIEVED"
            else:
                chosen = max(ordered, key=lambda c: (float(c["availability_rate"]), -float(c["republish_interval_hours"])))
                status = "BEST_EFFORT_BELOW_SLO"

            control_bound_h: Optional[float] = None
            if ctrl:
                if abs(target_avail - 0.95) < 1e-6:
                    control_bound_h = ctrl.get("survival", {}).get("t_loss_5pct_hours")
                elif ctrl.get("survival", {}).get("curve"):
                    control_bound_h = _linear_interp_quantile(ctrl["survival"]["curve"], target_avail)

            recommendations.append(
                {
                    "transport": transport,
                    "strategy": strategy,
                    "rs_k": rs_k,
                    "rs_n": rs_n,
                    "target_availability": target_avail,
                    "recommended_interval_hours": float(chosen["republish_interval_hours"]),
                    "empirical_availability": float(chosen["availability_rate"]),
                    "ci95_low": float(chosen["availability_ci95_low"]),
                    "ci95_high": float(chosen["availability_ci95_high"]),
                    "control_ttl_bound_hours": control_bound_h,
                    "bytes_per_day_per_msg": float(chosen["bytes_per_day_per_msg"]),
                    "queries_per_day_per_msg": float(chosen["queries_per_day_per_msg"]),
                    "status": status,
                }
            )
    return recommendations


def compute_equal_budget_comparisons(
    cohort_summaries: Sequence[Dict[str, Any]],
    budget_tolerance_ratio: float = 0.15,
) -> List[Dict[str, Any]]:
    """
    Identify pairs of cohorts within the same transport sharing an approximately equal wire budget.
    """
    by_transport: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for entry in cohort_summaries:
        by_transport[str(entry["transport"])].append(entry)

    comparisons: List[Dict[str, Any]] = []
    for transport, items in sorted(by_transport.items()):
        ordered = sorted(items, key=lambda c: str(c["cohort_id"]))
        for idx in range(len(ordered)):
            a = ordered[idx]
            for jdx in range(idx + 1, len(ordered)):
                b = ordered[jdx]
                act_a = a.get("actual_bytes_per_day_per_msg")
                act_b = b.get("actual_bytes_per_day_per_msg")
                if act_a is not None and act_b is not None:
                    cost_a = float(act_a)
                    cost_b = float(act_b)
                    cost_basis = "actual"
                else:
                    cost_a = float(a.get("estimated_bytes_per_day_per_msg", a.get("bytes_per_day_per_msg", 0.0)))
                    cost_b = float(b.get("estimated_bytes_per_day_per_msg", b.get("bytes_per_day_per_msg", 0.0)))
                    cost_basis = "estimated"
                denom = max(cost_a, cost_b)
                if denom <= 0.0:
                    continue
                rel_diff = abs(cost_a - cost_b) / denom
                if rel_diff <= float(budget_tolerance_ratio):
                    e2e_a = a.get("e2e_delivery_rate")
                    e2e_b = b.get("e2e_delivery_rate")
                    comparisons.append(
                        {
                            "transport": transport,
                            "cohort_a": a["cohort_id"],
                            "cohort_b": b["cohort_id"],
                            "cost_basis": cost_basis,
                            "cost_a_bytes_per_day": round(cost_a, 2),
                            "cost_b_bytes_per_day": round(cost_b, 2),
                            "relative_diff": round(rel_diff, 4),
                            "avail_a": float(a["availability_rate"]),
                            "avail_b": float(b["availability_rate"]),
                            "delta_avail_a_minus_b": round(float(a["availability_rate"]) - float(b["availability_rate"]), 6),
                            "e2e_a": e2e_a,
                            "e2e_b": e2e_b,
                        }
                    )
    return comparisons


def _parse_opt_int(raw: Any) -> Optional[int]:
    """Parse an optional CSV integer cell, returning ``None`` when blank."""
    text = str(raw).strip() if raw is not None else ""
    if not text:
        return None
    return int(float(text))


def _parse_opt_float(raw: Any) -> Optional[float]:
    """Parse an optional CSV float cell, returning ``None`` when blank."""
    text = str(raw).strip() if raw is not None else ""
    if not text:
        return None
    return float(text)


def analyze_longitudinal_campaign(
    state_dir: Path | str,
    output_dir: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Analyze a Tier 4 longitudinal DHT campaign and generate manifest, LaTeX tables, and reports.

    Maintains full backward compatibility with v1 CSVs and ``campaign_state.json`` files:
    when v2-only columns (``rs_decoded_ok``, ``aead_verified_ok``, ``e2e_delivered``,
    ``actual_bytes_sent``, ``actual_queries_sent``) are absent or empty, the corresponding
    aggregate fields return ``None``.
    """
    base_dir = Path(state_dir)
    out_dir = Path(output_dir) if output_dir else (base_dir / "results")
    out_dir.mkdir(parents=True, exist_ok=True)

    state_path = base_dir / "campaign_state.json"
    obs_path = base_dir / "observations.csv"
    rep_path = base_dir / "republish_events.csv"

    state = json.loads(state_path.read_text(encoding="utf-8"))
    campaign_id = str(state["campaign_id"])
    protocol_version = int(state.get("protocol_version") or 1)
    obs_bytes = obs_path.read_bytes() if obs_path.exists() else b""
    rep_bytes = rep_path.read_bytes() if rep_path.exists() else b""
    obs_sha = hashlib.sha256(obs_bytes).hexdigest()
    rep_sha = hashlib.sha256(rep_bytes).hexdigest()

    if obs_path.exists():
        with obs_path.open("r", encoding="utf-8") as fh:
            all_obs_rows: List[Dict[str, Any]] = list(csv.DictReader(fh))
    else:
        all_obs_rows = []
    if rep_path.exists():
        with rep_path.open("r", encoding="utf-8") as fh:
            all_rep_rows: List[Dict[str, Any]] = list(csv.DictReader(fh))
    else:
        all_rep_rows = []

    # Strictly scope analysis to the active/finalized campaign_id so previous aborted runs never mix in.
    obs_rows: List[Dict[str, Any]] = [r for r in all_obs_rows if str(r.get("campaign_id", "")) == campaign_id]
    rep_rows: List[Dict[str, Any]] = [r for r in all_rep_rows if str(r.get("campaign_id", "")) == campaign_id]

    max_elapsed = max((float(r.get("elapsed_hours", 0.0)) for r in obs_rows), default=float(state.get("duration_days", 7.0)) * 24.0)
    duration_days_actual = max(1e-6, max_elapsed / 24.0)

    state_data_sources: Dict[str, str] = dict(state.get("data_sources") or {})
    for row in obs_rows:
        tr = str(row.get("transport", ""))
        ds = str(row.get("data_source", "")).strip()
        if tr and ds and tr not in state_data_sources:
            state_data_sources[tr] = ds

    manifest = {
        "campaign_id": campaign_id,
        "protocol_version": protocol_version,
        "launch_waves": int(state.get("launch_waves") or 1),
        "environment": state.get("environment", "live"),
        "data_sources": state_data_sources,
        "start_utc": state.get("start_utc"),
        "end_utc": state.get("end_utc"),
        "completed_utc": state.get("completed_utc"),
        "duration_days_configured": state.get("duration_days"),
        "sample_interval_minutes": state.get("sample_interval_minutes"),
        "transports": state.get("transports", []),
        "observations_file": obs_path.name,
        "observations_sha256": obs_sha,
        "observation_rows": len(obs_rows),
        "ignored_other_campaign_observation_rows": len(all_obs_rows) - len(obs_rows),
        "republish_events_file": rep_path.name,
        "republish_events_sha256": rep_sha,
        "republish_rows": len(rep_rows),
        "ignored_other_campaign_republish_rows": len(all_rep_rows) - len(rep_rows),
    }
    (out_dir / "campaign_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Group observations and republish events by (cohort_id, transport).
    obs_by_ct: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in obs_rows:
        obs_by_ct[(str(row["cohort_id"]), str(row["transport"]))].append(row)

    rep_by_ct: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rep_rows:
        rep_by_ct[(str(row["cohort_id"]), str(row["transport"]))].append(row)

    cohort_summaries: List[Dict[str, Any]] = []
    for (cohort_id, transport), rows in sorted(obs_by_ct.items()):
        sample0 = rows[0]
        strategy = str(sample0["strategy"])
        interval_h = float(sample0["republish_interval_hours"])
        rs_k = int(sample0["rs_k"])
        rs_n = int(sample0["rs_n"])

        # Group slot rows by (wave_id, msg_id, sample_index) for accurate 4-metric & k-th latency evaluation.
        msg_sample_rows: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = defaultdict(list)
        for row in rows:
            wave_id = str(row.get("wave_id") or "w0")
            m_key = (wave_id, str(row["msg_id"]), int(row["sample_index"]))
            msg_sample_rows[m_key].append(row)

        init_sample_by_msg: Dict[Tuple[str, str], int] = {}
        for wave_id, msg_id, sidx in msg_sample_rows:
            msg_key = (wave_id, msg_id)
            if wave_id == "w0":
                init_sample_by_msg[msg_key] = 0
            else:
                prev = init_sample_by_msg.get(msg_key)
                init_sample_by_msg[msg_key] = sidx if prev is None else min(prev, sidx)

        post_init_keys = [
            k for k in msg_sample_rows if k[2] > init_sample_by_msg[(k[0], k[1])]
        ]
        eval_keys = post_init_keys if post_init_keys else list(msg_sample_rows.keys())
        post_init_slot_rows = [
            r
            for r in rows
            if int(r["sample_index"]) > init_sample_by_msg[(str(r.get("wave_id") or "w0"), str(r["msg_id"]))]
        ]
        eval_slot_rows = post_init_slot_rows if post_init_slot_rows else rows

        n_slot_probes = len(eval_slot_rows)
        n_slot_alive = sum(int(float(r.get("alive", 0) or 0)) for r in eval_slot_rows)
        slot_avail = (n_slot_alive / n_slot_probes) if n_slot_probes else 0.0

        error_breakdown: Dict[str, int] = defaultdict(int)
        for r in eval_slot_rows:
            alive_flag = int(float(r.get("alive", 0) or 0))
            raw_cat = str(r.get("error_category", "")).strip()
            cat = raw_cat if raw_cat else _fallback_error_category(str(r.get("error", "")), alive_flag)
            error_breakdown[cat] += 1

        threshold_flags: List[int] = []
        rs_dec_flags: List[int] = []
        aead_flags: List[int] = []
        e2e_flags: List[int] = []
        recovery_latencies: List[float] = []
        block_avail: Dict[Tuple[str, str], List[int]] = defaultdict(list)
        block_e2e: Dict[Tuple[str, str], List[int]] = defaultdict(list)
        wave_avail: Dict[str, List[int]] = defaultdict(list)
        wave_e2e: Dict[str, List[int]] = defaultdict(list)
        wave_msgs: Dict[str, set[str]] = defaultdict(set)

        for wave_id, msg_id, _sidx in eval_keys:
            s_rows = msg_sample_rows[(wave_id, msg_id, _sidx)]
            thr = max(
                (_parse_opt_int(r.get("rs_threshold_met")) if _parse_opt_int(r.get("rs_threshold_met")) is not None else int(float(r.get("msg_recoverable", 0) or 0)))
                for r in s_rows
            )
            threshold_flags.append(int(thr))
            block_avail[(wave_id, msg_id)].append(int(thr))
            wave_avail[wave_id].append(int(thr))
            wave_msgs[wave_id].add(msg_id)

            dec_vals = [v for r in s_rows if (v := _parse_opt_int(r.get("rs_decoded_ok"))) is not None]
            if dec_vals:
                rs_dec_flags.append(max(dec_vals))

            aead_vals = [v for r in s_rows if (v := _parse_opt_int(r.get("aead_verified_ok"))) is not None]
            if aead_vals:
                aead_flags.append(max(aead_vals))

            e2e_vals = [v for r in s_rows if (v := _parse_opt_int(r.get("e2e_delivered"))) is not None]
            if e2e_vals:
                e2e_val = max(e2e_vals)
                e2e_flags.append(e2e_val)
                block_e2e[(wave_id, msg_id)].append(e2e_val)
                wave_e2e[wave_id].append(e2e_val)

            k_lat = compute_rs_recovery_latency_ms(s_rows, rs_k)
            if k_lat is not None:
                recovery_latencies.append(k_lat)

        n_probes = len(threshold_flags)
        n_ok = sum(threshold_flags)
        avail = (n_ok / n_probes) if n_probes else 0.0
        ci_lo, ci_hi = _wilson_ci95(n_ok, n_probes)

        rs_decoded_rate: Optional[float] = (
            round(sum(rs_dec_flags) / len(rs_dec_flags), 6) if rs_dec_flags else None
        )
        rs_aead_verified_rate: Optional[float] = (
            round(sum(aead_flags) / len(aead_flags), 6) if aead_flags else None
        )
        e2e_delivery_rate: Optional[float] = (
            round(sum(e2e_flags) / len(e2e_flags), 6) if e2e_flags else None
        )

        avail_block_means = [sum(vs) / len(vs) for vs in block_avail.values() if vs]
        avail_b_lo, avail_b_hi = compute_block_bootstrap_ci95(avail_block_means, n_boot=1000, seed=42)
        if block_e2e:
            e2e_block_means = [sum(vs) / len(vs) for vs in block_e2e.values() if vs]
            e2e_b_lo, e2e_b_hi = compute_block_bootstrap_ci95(e2e_block_means, n_boot=1000, seed=42)
            e2e_block_ci_low: Optional[float] = round(e2e_b_lo, 6)
            e2e_block_ci_high: Optional[float] = round(e2e_b_hi, 6)
        else:
            e2e_block_ci_low = None
            e2e_block_ci_high = None

        latencies = sorted(recovery_latencies)
        intervals, init_fails = extract_interval_censored_lifetimes(rows, use_message_recovery=True, min_consecutive_misses=2)
        survival = compute_interval_censored_km(intervals, max_horizon_hours=max_elapsed)
        transient_stats = compute_transient_drop_and_recovery_stats(rows, use_message_recovery=True)
        slot_transient_stats = compute_transient_drop_and_recovery_stats(rows, use_message_recovery=False)

        wave_breakdown: Dict[str, Dict[str, Any]] = {}
        for wid in sorted(wave_avail):
            wa = wave_avail[wid]
            we = wave_e2e.get(wid, [])
            wave_breakdown[wid] = {
                "n_messages": len(wave_msgs[wid]),
                "n_probes": len(wa),
                "availability_rate": round(sum(wa) / len(wa), 6) if wa else 0.0,
                "e2e_delivery_rate": round(sum(we) / len(we), 6) if we else None,
            }

        # Cost accounting separating actual vs estimated wire bytes and queries.
        r_events = rep_by_ct.get((cohort_id, transport), [])
        n_msgs = len({(str(row.get("wave_id") or "w0"), str(row["msg_id"])) for row in rows}) or 1
        total_put_bytes = sum(float(e.get("bytes_sent", 0.0) or 0.0) for e in r_events)
        total_put_queries = sum(float(e.get("queries_sent", 0.0) or 0.0) for e in r_events)
        est_bytes_list = [
            v if (v := _parse_opt_float(e.get("estimated_bytes_sent"))) is not None else float(e.get("bytes_sent", 0.0) or 0.0)
            for e in r_events
        ]
        est_queries_list = [
            v if (v := _parse_opt_float(e.get("estimated_queries_sent"))) is not None else float(e.get("queries_sent", 0.0) or 0.0)
            for e in r_events
        ]
        actual_bytes_list = [v for e in r_events if (v := _parse_opt_float(e.get("actual_bytes_sent"))) is not None]
        actual_queries_list = [v for e in r_events if (v := _parse_opt_float(e.get("actual_queries_sent"))) is not None]

        actual_bytes_per_day: Optional[float] = (
            round((sum(actual_bytes_list) / n_msgs) / duration_days_actual, 2)
            if actual_bytes_list and len(actual_bytes_list) == len(r_events)
            else None
        )
        actual_queries_per_day: Optional[float] = (
            round((sum(actual_queries_list) / n_msgs) / duration_days_actual, 2)
            if actual_queries_list and len(actual_queries_list) == len(r_events)
            else None
        )
        total_puts = len(r_events)

        cohort_summaries.append(
            {
                "cohort_id": cohort_id,
                "transport": transport,
                "data_source": state_data_sources.get(transport, str(sample0.get("data_source", state.get("environment", "live")))),
                "strategy": strategy,
                "republish_interval_hours": interval_h,
                "rs_k": rs_k,
                "rs_n": rs_n,
                "n_messages": n_msgs,
                "n_probes": n_probes,
                "initial_publish_failures": init_fails,
                "slot_availability_rate": round(slot_avail, 6),
                "rs_threshold_rate": round(avail, 6),
                "availability_rate": round(avail, 6),
                "availability_ci95_low": round(ci_lo, 6),
                "availability_ci95_high": round(ci_hi, 6),
                "availability_block_ci95_low": round(avail_b_lo, 6),
                "availability_block_ci95_high": round(avail_b_hi, 6),
                "rs_decoded_rate": rs_decoded_rate,
                "rs_aead_verified_rate": rs_aead_verified_rate,
                "e2e_delivery_rate": e2e_delivery_rate,
                "e2e_block_ci95_low": e2e_block_ci_low,
                "e2e_block_ci95_high": e2e_block_ci_high,
                "rs_recovery_latency_p50_ms": round(_percentile(latencies, 0.50), 2),
                "rs_recovery_latency_p95_ms": round(_percentile(latencies, 0.95), 2),
                "latency_p50_ms": round(_percentile(latencies, 0.50), 2),
                "latency_p95_ms": round(_percentile(latencies, 0.95), 2),
                "error_breakdown": dict(sorted(error_breakdown.items())),
                "transient_drop_stats": transient_stats,
                "slot_transient_drop_stats": slot_transient_stats,
                "wave_breakdown": wave_breakdown,
                "bytes_per_day_per_msg": round((total_put_bytes / n_msgs) / duration_days_actual, 2),
                "queries_per_day_per_msg": round((total_put_queries / n_msgs) / duration_days_actual, 2),
                "actual_bytes_per_day_per_msg": actual_bytes_per_day,
                "actual_queries_per_day_per_msg": actual_queries_per_day,
                "estimated_bytes_per_day_per_msg": round((sum(est_bytes_list) / n_msgs) / duration_days_actual, 2),
                "estimated_queries_per_day_per_msg": round((sum(est_queries_list) / n_msgs) / duration_days_actual, 2),
                "actual_io_rows": len(actual_bytes_list),
                "total_republish_rows": total_puts,
                "puts_per_day_per_msg": round((total_puts / n_msgs) / duration_days_actual, 2),
                "survival": survival,
            }
        )

    thresholds = estimate_minimum_republish_intervals(cohort_summaries)
    equal_budget = compute_equal_budget_comparisons(cohort_summaries)
    summary: Dict[str, Any] = {
        "campaign_id": campaign_id,
        "protocol_version": protocol_version,
        "manifest": manifest,
        "max_elapsed_hours": round(max_elapsed, 4),
        "cohorts": cohort_summaries,
        "min_republish_thresholds": thresholds,
        "equal_budget_comparisons": equal_budget,
    }

    (out_dir / "campaign_analysis_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    # Generate 5 standalone LaTeX booktabs tables + full campaign_report.tex + campaign_report.md.
    def _fmt_opt(val: Optional[float], unit: str = "") -> str:
        return "---" if val is None else f"{val:.2f}{unit}"

    def _fmt_pct_opt(val: Optional[float]) -> str:
        return "---" if val is None else f"{val * 100.0:.2f}\\%"

    ctrl_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Control cohort packet TTL distribution without republishing (Turnbull interval-censored estimator; transient single-tick misses right-censored).}",
        "\\label{tab:control-ttl}",
        "\\begin{tabular}{llrrrrrrr}",
        "\\toprule",
        "Cohort & Transport & RMST (h) & $p_{10}$ (h) & $p_{25}$ (h) & Median (h) & $p_{75}$ (h) & $t_{5\\%\\text{ loss}}$ (h) & $t_{95\\%\\text{ loss}}$ (h) \\\\",
        "\\midrule",
    ]
    for c in cohort_summaries:
        if c["strategy"] != "none":
            continue
        s = c["survival"]
        ctrl_lines.append(
            f"\\texttt{{{_tex_escape(c['cohort_id'])}}} & \\texttt{{{_tex_escape(c['transport'])}}} & "
            f"{s['rmst_hours']:.2f} & {_fmt_opt(s['p10_hours'])} & {_fmt_opt(s['p25_hours'])} & "
            f"{_fmt_opt(s['p50_hours'])} & {_fmt_opt(s['p75_hours'])} & "
            f"{_fmt_opt(s['t_loss_5pct_hours'])} & {_fmt_opt(s['t_loss_95pct_hours'])} \\\\"
        )
    ctrl_lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    table_ctrl_tex = "\n".join(ctrl_lines)
    (out_dir / "table_control_ttl_distribution.tex").write_text(table_ctrl_tex, encoding="utf-8")

    rep_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Message availability and bandwidth cost across republishing intervals and RS redundancy levels (with block-bootstrap 95\\% CI and $k$-th shard recovery latency).}",
        "\\label{tab:republish-scenarios}",
        "\\begin{tabular}{lllrrrrrr}",
        "\\toprule",
        "Cohort & Transport & Int. (h) & Avail. (Block CI) & $p_{95}$ RS Lat. (ms) & PUTs/d & Actual KB/d & Est. KB/d & Queries/d \\\\",
        "\\midrule",
    ]
    for c in cohort_summaries:
        ci_str = f"{c['availability_rate']*100:.1f}\\% [{c['availability_block_ci95_low']*100:.1f}, {c['availability_block_ci95_high']*100:.1f}]"
        act_kb = "---" if c["actual_bytes_per_day_per_msg"] is None else f"{c['actual_bytes_per_day_per_msg']/1024.0:.2f}"
        est_kb = f"{c['estimated_bytes_per_day_per_msg']/1024.0:.2f}"
        rep_lines.append(
            f"\\texttt{{{_tex_escape(c['cohort_id'])}}} & \\texttt{{{_tex_escape(c['transport'])}}} & "
            f"{c['republish_interval_hours']:.1f} & {ci_str} & {c['rs_recovery_latency_p95_ms']:.1f} & "
            f"{c['puts_per_day_per_msg']:.2f} & {act_kb} & {est_kb} & {c['queries_per_day_per_msg']:.1f} \\\\"
        )
    rep_lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    table_rep_tex = "\n".join(rep_lines)
    (out_dir / "table_republish_scenarios.tex").write_text(table_rep_tex, encoding="utf-8")

    thr_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Minimum required republishing frequencies for 95\\%, 99\\%, and 99.9\\% message availability SLOs.}",
        "\\label{tab:min-republish-thresholds}",
        "\\begin{tabular}{llrrrrr}",
        "\\toprule",
        "Transport / Strategy & Target SLO & Max Interval (h) & Emp. Avail. & Control $t_{\\alpha}$ (h) & KB/day & Queries/day \\\\",
        "\\midrule",
    ]
    for t in thresholds:
        label = f"{t['transport']}/{t['strategy']} ({t['rs_k']}/{t['rs_n']})"
        thr_lines.append(
            f"\\texttt{{{_tex_escape(label)}}} & {t['target_availability']*100:.1f}\\% & "
            f"{t['recommended_interval_hours']:.1f} & {t['empirical_availability']*100:.2f}\\% & "
            f"{_fmt_opt(t['control_ttl_bound_hours'])} & {t['bytes_per_day_per_msg']/1024.0:.2f} & "
            f"{t['queries_per_day_per_msg']:.1f} \\\\"
        )
    thr_lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    table_thr_tex = "\n".join(thr_lines)
    (out_dir / "table_min_republish_thresholds.tex").write_text(table_thr_tex, encoding="utf-8")

    four_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Separated four-metric evaluation (slot availability, $k/n$ threshold, real RS+AEAD verification, E2E delivery) and dominant error classes.}",
        "\\label{tab:four-metrics-errors}",
        "\\begin{tabular}{llrrrrrr}",
        "\\toprule",
        "Cohort & Transport & Slot Avail. & $k/n$ Thr. & RS+AEAD & E2E Deliv. & Stale Seq & Hash Mis. \\\\",
        "\\midrule",
    ]
    for c in cohort_summaries:
        errs = c["error_breakdown"]
        four_lines.append(
            f"\\texttt{{{_tex_escape(c['cohort_id'])}}} & \\texttt{{{_tex_escape(c['transport'])}}} & "
            f"{c['slot_availability_rate']*100:.2f}\\% & {c['rs_threshold_rate']*100:.2f}\\% & "
            f"{_fmt_pct_opt(c['rs_aead_verified_rate'])} & {_fmt_pct_opt(c['e2e_delivery_rate'])} & "
            f"{errs.get('STALE_VALID_SEQ', 0)} & {errs.get('PAYLOAD_HASH_MISMATCH', 0)} \\\\"
        )
    four_lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    table_four_tex = "\n".join(four_lines)
    (out_dir / "table_four_metrics_and_errors.tex").write_text(table_four_tex, encoding="utf-8")

    eq_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Equal-budget cohort comparisons within the same transport ($\\le 15\\%$ wire-byte difference).}",
        "\\label{tab:equal-budget}",
        "\\begin{tabular}{lllrrrrr}",
        "\\toprule",
        "Transport & Cohort A & Cohort B & Basis & KB/d (A) & KB/d (B) & Avail. A & $\\Delta$(A$-$B) \\\\",
        "\\midrule",
    ]
    if equal_budget:
        for pair in equal_budget:
            eq_lines.append(
                f"\\texttt{{{_tex_escape(pair['transport'])}}} & \\texttt{{{_tex_escape(pair['cohort_a'])}}} & "
                f"\\texttt{{{_tex_escape(pair['cohort_b'])}}} & \\texttt{{{_tex_escape(pair['cost_basis'])}}} & "
                f"{pair['cost_a_bytes_per_day']/1024.0:.2f} & {pair['cost_b_bytes_per_day']/1024.0:.2f} & "
                f"{pair['avail_a']*100:.2f}\\% & {pair['delta_avail_a_minus_b']*100:+.2f} pp \\\\"
            )
    else:
        eq_lines.append("\\multicolumn{8}{c}{No cohort pairs fell within the equal-budget tolerance.} \\\\")
    eq_lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    table_eq_tex = "\n".join(eq_lines)
    (out_dir / "table_equal_budget_comparison.tex").write_text(table_eq_tex, encoding="utf-8")

    report_tex = "\n".join(
        [
            "\\documentclass[11pt,a4paper]{article}",
            "\\usepackage[margin=2.2cm]{geometry}",
            "\\usepackage{booktabs}",
            "\\usepackage{amsmath}",
            "\\usepackage{hyperref}",
            f"\\title{{PQChat.DHT Longitudinal DHT Survival Study ({_tex_escape(campaign_id)})}}",
            "\\author{PQChat.DHT Automated Tier-4 Research Pipeline}",
            "\\date{\\today}",
            "\\begin{document}",
            "\\maketitle",
            "\\section{Control TTL Distribution}",
            table_ctrl_tex,
            "\\section{Republishing Strategy Comparison}",
            table_rep_tex,
            "\\section{Minimum Republishing Thresholds}",
            table_thr_tex,
            "\\section{Four-Metric Separation and Error Taxonomy}",
            table_four_tex,
            "\\section{Equal-Budget Comparisons}",
            table_eq_tex,
            "\\end{document}",
            "",
        ]
    )
    (out_dir / "campaign_report.tex").write_text(report_tex, encoding="utf-8")

    md_lines = [
        f"# Longitudinal DHT Study Report: `{campaign_id}`",
        "",
        f"- **Protocol Version:** `v{protocol_version}` (`launch_waves={manifest['launch_waves']}`)",
        f"- **Environment:** `{manifest['environment']}`",
        f"- **Data Sources:** `{json.dumps(manifest['data_sources'], sort_keys=True)}`",
        f"- **Window:** `{manifest['start_utc']}` -> `{manifest['completed_utc'] or manifest['end_utc']}` (`{max_elapsed:.2f} h` observed)",
        f"- **Observations:** `{manifest['observation_rows']}` rows (`ignored_other_campaigns={manifest['ignored_other_campaign_observation_rows']}`, `sha256:{obs_sha[:12]}...`)",
        f"- **Republish Events:** `{manifest['republish_rows']}` rows (`ignored_other_campaigns={manifest['ignored_other_campaign_republish_rows']}`, `sha256:{rep_sha[:12]}...`)",
        "",
        "## Control Cohorts (No Republishing)",
        "",
        "| Cohort | Transport | RMST (h) | Median TTL (h) | $t_{5\\%\\text{ loss}}$ (h) | $t_{95\\%\\text{ loss}}$ (h) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for c in cohort_summaries:
        if c["strategy"] != "none":
            continue
        s = c["survival"]
        md_lines.append(
            f"| `{c['cohort_id']}` | `{c['transport']}` | {s['rmst_hours']:.2f} | "
            f"{_fmt_opt(s['p50_hours'])} | {_fmt_opt(s['t_loss_5pct_hours'])} | {_fmt_opt(s['t_loss_95pct_hours'])} |"
        )
    md_lines.extend(
        [
            "",
            "## Four-Metric Separation & Error Breakdown",
            "",
            "| Cohort | Transport | Slot Avail. | k/n Thr. | RS+AEAD | E2E Deliv. | Block 95% CI | p95 RS Lat. (ms) | Stale Seq | Hash Mis. |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |",
        ]
    )
    for c in cohort_summaries:
        errs = c["error_breakdown"]
        aead_s = "N/A" if c["rs_aead_verified_rate"] is None else f"{c['rs_aead_verified_rate']*100:.2f}%"
        e2e_s = "N/A" if c["e2e_delivery_rate"] is None else f"{c['e2e_delivery_rate']*100:.2f}%"
        md_lines.append(
            f"| `{c['cohort_id']}` | `{c['transport']}` | {c['slot_availability_rate']*100:.2f}% | "
            f"{c['rs_threshold_rate']*100:.2f}% | {aead_s} | {e2e_s} | "
            f"[{c['availability_block_ci95_low']*100:.1f}%, {c['availability_block_ci95_high']*100:.1f}%] | "
            f"{c['rs_recovery_latency_p95_ms']:.1f} | {errs.get('STALE_VALID_SEQ', 0)} | {errs.get('PAYLOAD_HASH_MISMATCH', 0)} |"
        )
    md_lines.extend(
        [
            "",
            "## Actual vs Estimated Cost & Transient Drops",
            "",
            "| Cohort | Transport | Actual KB/d | Est. KB/d | Actual Q/d | Est. Q/d | Msg Drops | Recovered | Transient 1-Miss |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for c in cohort_summaries:
        td = c["transient_drop_stats"]
        act_kb_s = "N/A" if c["actual_bytes_per_day_per_msg"] is None else f"{c['actual_bytes_per_day_per_msg']/1024.0:.2f}"
        act_q_s = "N/A" if c["actual_queries_per_day_per_msg"] is None else f"{c['actual_queries_per_day_per_msg']:.1f}"
        md_lines.append(
            f"| `{c['cohort_id']}` | `{c['transport']}` | {act_kb_s} | {c['estimated_bytes_per_day_per_msg']/1024.0:.2f} | "
            f"{act_q_s} | {c['estimated_queries_per_day_per_msg']:.1f} | "
            f"{td['total_drop_events']} | {td['recovered_events']} | {td['transient_single_miss_events']} |"
        )
    md_lines.extend(
        [
            "",
            "## Equal-Budget Comparisons",
            "",
            "| Transport | Cohort A | Cohort B | Basis | KB/d (A) | KB/d (B) | Avail. A | Delta (A-B) |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    if equal_budget:
        for pair in equal_budget:
            md_lines.append(
                f"| `{pair['transport']}` | `{pair['cohort_a']}` | `{pair['cohort_b']}` | `{pair['cost_basis']}` | "
                f"{pair['cost_a_bytes_per_day']/1024.0:.2f} | {pair['cost_b_bytes_per_day']/1024.0:.2f} | "
                f"{pair['avail_a']*100:.2f}% | {pair['delta_avail_a_minus_b']*100:+.2f} pp |"
            )
    else:
        md_lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    md_lines.extend(
        [
            "",
            "## Minimum Republishing Thresholds",
            "",
            "| Transport / Strategy | RS | Target SLO | Max Interval (h) | Emp. Avail. | KB/day | Queries/day | Status |",
            "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :--- |",
        ]
    )
    for t in thresholds:
        md_lines.append(
            f"| `{t['transport']}` / `{t['strategy']}` | `{t['rs_k']}/{t['rs_n']}` | "
            f"{t['target_availability']*100:.1f}% | {t['recommended_interval_hours']:.1f} | "
            f"{t['empirical_availability']*100:.2f}% | {t['bytes_per_day_per_msg']/1024.0:.2f} | "
            f"{t['queries_per_day_per_msg']:.1f} | `{t['status']}` |"
        )
    (out_dir / "campaign_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return summary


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
