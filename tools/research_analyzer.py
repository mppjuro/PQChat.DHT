#!/usr/bin/env python3
"""
tools/research_analyzer.py - Academic Research Telemetry Analyzer for Master's Thesis.

Fetches exported telemetry bundles from Firebase Cloud Firestore or local ZIP/CSV/JSON files,
reassembles chunked bundles (<= 550 KB parts), verifies SHA-256 integrity, computes rigorous
statistical metrics with 95% confidence intervals, and generates publication-ready LaTeX
booktabs tables and vector PDF + 300 DPI PNG plots.

Metrics evaluated:
1. BEP 44 Replica Survival & Churn Resilience:
   - Replica survival distribution (k_alive / K) at 15m, 1h, 6h, 12h, 24h, 48h, and 72h
     partitioned by NO_REPUBLISH, OWN_REPUBLISH, and CROWD_REPUBLISH (Blind Cooperative Republishing)
   - Kaplan-Meier product-limit survival estimator S(t) with Greenwood 95% confidence bands
2. Poisson Traffic Shaping & Traffic-Analysis Resistance:
   - Empirical vs theoretical inter-packet intervals (mean, 95% CI, variance, CV)
   - Empirical Kullback-Leibler divergence D_KL(P_emp || Exp(lambda))
   - Anderson-Darling (A^2, A*^2, p-value) and Kolmogorov-Smirnov (D_KS, p-value) vs Exp(lambda)
   - Android Doze / AlarmManager wake-up jitter
   - DHT target Shannon entropy (byte-0 and nibble-level) and packet role entropy
3. Group Messaging Anonymity & Scalability:
   - Group Masking Coefficient (recipient slot decorrelation, cover padding, N-recipient correlation)
   - Fan-out latency by group size M with 95% CI, skew, and key rotation convergence
4. Kademlia Convergence, Adversarial Mitigation & Energy Overhead:
   - Put/Get latency percentiles, /24 subnet entropy, PreWarming & FastTermination metrics
   - Energy overhead (uAh per 1 delivered real message) and privacy vs battery trade-off curves
"""

from __future__ import annotations

import argparse
import base64
import csv
import getpass
import hashlib
import io
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

#: Whether matplotlib is available for generating PDF and PNG plots.
HAS_MATPLOTLIB: bool
#: Optional matplotlib.pyplot module handle when matplotlib is installed.
plt: Any

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAS_MATPLOTLIB = True
except ImportError:
    plt = None  # type: ignore[assignment]
    HAS_MATPLOTLIB = False


#: Two-sided 95% Student-t critical values indexed by (degrees_of_freedom - 1) for df = 1..30.
STUDENT_T_95_TABLE = [
    12.7062, 4.3027, 3.1824, 2.7764, 2.5706, 2.4469, 2.3646, 2.3060, 2.2622, 2.2281,
    2.2010, 2.1788, 2.1604, 2.1448, 2.1314, 2.1199, 2.1098, 2.1009, 2.0930, 2.0860,
    2.0796, 2.0739, 2.0687, 2.0639, 2.0595, 2.0555, 2.0518, 2.0484, 2.0452, 2.0423,
]

#: Canonical offline retention evaluation horizons as (label, nominal_hours, min_hours, max_hours).
CANONICAL_HORIZONS: List[Tuple[str, float, float, float]] = [
    ("15m", 0.25, 0.0, 0.625),
    ("1h", 1.0, 0.625, 1.5),
    ("2h", 2.0, 1.5, 3.5),
    ("6h", 6.0, 3.5, 9.0),
    ("12h", 12.0, 9.0, 18.0),
    ("24h", 24.0, 18.0, 36.0),
    ("48h", 48.0, 36.0, 60.0),
    ("72h", 72.0, 60.0, float("inf")),
]

#: Supported BEP 44 republishing modes compared in survival and churn analyses.
REPUBLISH_MODES: List[str] = ["NO_REPUBLISH", "OWN_REPUBLISH", "CROWD_REPUBLISH"]

#: Fixed padded payload size in bytes for every BEP 44 DHT frame.
BEP44_FRAME_BYTES: int = 900

#: Payload size tiers as (label, min_bytes, max_bytes) for chunked transfer analysis.
PACKET_SIZE_TIERS: List[Tuple[str, int, int]] = [
    ("<=0.9 KB (1 chunk)", 0, 900),
    ("0.9-3.6 KB (2-4 chunks)", 901, 3600),
    ("3.6-14.4 KB (5-16 chunks)", 3601, 14400),
    (">14.4 KB (>16 chunks)", 14401, 10**9),
]

#: Chunk counts evaluated in libp2p vs BEP 44 convergence latency tables.
CONVERGENCE_CHUNK_COUNTS: List[int] = [1, 2, 4, 8, 16, 32]

#: Opening marker comment delimiting auto-generated convergence tables in LaTeX outputs.
REPUBLISH_TABLES_BEGIN = "% BEGIN AUTO-GENERATED LIBP2P & BEP44 CONVERGENCE TABLES (tools/research_analyzer.py)"
#: Closing marker comment delimiting auto-generated convergence tables in LaTeX outputs.
REPUBLISH_TABLES_END = "% END AUTO-GENERATED LIBP2P & BEP44 CONVERGENCE TABLES (tools/research_analyzer.py)"


def student_t_critical_95(degrees_of_freedom: int) -> float:
    """Returns two-sided 95% Student-t critical value for the given degrees of freedom."""
    if degrees_of_freedom <= 0:
        return 1.959964
    if degrees_of_freedom <= len(STUDENT_T_95_TABLE):
        return STUDENT_T_95_TABLE[degrees_of_freedom - 1]
    return 1.959964


def compute_mean_ci95(values: List[float]) -> Dict[str, float]:
    """Computes count, mean, standard deviation, standard error, and 95% t-confidence interval."""
    n = len(values)
    if n == 0:
        return {
            "count": 0,
            "mean": 0.0,
            "std": 0.0,
            "se": 0.0,
            "ci95_half": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
        }
    mean_val = sum(values) / n
    if n == 1:
        return {
            "count": 1,
            "mean": mean_val,
            "std": 0.0,
            "se": 0.0,
            "ci95_half": 0.0,
            "ci95_low": mean_val,
            "ci95_high": mean_val,
        }
    var_val = sum((x - mean_val) ** 2 for x in values) / (n - 1)
    std_val = math.sqrt(var_val)
    se = std_val / math.sqrt(n)
    t_crit = student_t_critical_95(n - 1)
    half = t_crit * se
    return {
        "count": n,
        "mean": mean_val,
        "std": std_val,
        "se": se,
        "ci95_half": half,
        "ci95_low": mean_val - half,
        "ci95_high": mean_val + half,
    }


def compute_wilson_ci95(successes: int, total: int) -> Dict[str, float]:
    """Computes proportion and Wilson score 95% confidence interval in [0.0, 1.0]."""
    if total <= 0:
        return {
            "count": 0,
            "successes": 0,
            "rate": 0.0,
            "ci95_half": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
        }
    z = 1.959964
    z2 = z * z
    p = max(0.0, min(1.0, successes / total))
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    low = max(0.0, center - half)
    high = min(1.0, center + half)
    return {
        "count": total,
        "successes": successes,
        "rate": p,
        "ci95_half": (high - low) / 2.0,
        "ci95_low": low,
        "ci95_high": high,
    }


def _ks_asymptotic_pvalue(d_stat: float, n: int) -> float:
    """Computes standard asymptotic Kolmogorov-Smirnov p-value for a known (non-estimated) distribution."""
    if n <= 0 or d_stat <= 0.0:
        return 1.0
    sqrt_n = math.sqrt(n)
    z = (sqrt_n + 0.12 + 0.11 / sqrt_n) * d_stat
    if z <= 0.0:
        return 1.0
    if z >= 3.0:
        return 0.0
    p_sum = 0.0
    for k in range(1, 16):
        sign = 1.0 if (k % 2 == 1) else -1.0
        p_sum += sign * math.exp(-2.0 * k * k * z * z)
    return max(0.0, min(1.0, 2.0 * p_sum))


def _ks_d_exponential_estimated(samples: List[float]) -> float:
    """Computes KS D statistic against Exp(lambda_hat) where lambda_hat = 1 / mean(samples)."""
    n = len(samples)
    if n < 2:
        return 0.0
    mean_val = sum(samples) / n
    if mean_val <= 0.0:
        return 0.0
    rate_hat = 1.0 / mean_val
    sorted_samples = sorted(samples)
    max_d = 0.0
    for i, x in enumerate(sorted_samples):
        f_theo = 1.0 - math.exp(-rate_hat * x)
        d_plus = abs((i + 1) / n - f_theo)
        d_minus = abs(f_theo - i / n)
        if d_plus > max_d:
            max_d = d_plus
        if d_minus > max_d:
            max_d = d_minus
    return max_d


def compute_lilliefors_exp_pvalue(
    d_obs: float,
    n: int,
    n_sim: int = 500,
    seed: int = 42,
) -> float:
    """
    Computes Lilliefors-calibrated p-value for the exponential KS test when lambda
    is estimated from the sample (lambda_hat = 1 / sample_mean).

    Uses deterministic parametric Monte Carlo calibration for n <= 400 and
    Stephens' modified exponential critical-value interpolation for larger n.
    """
    if n < 2 or d_obs <= 0.0:
        return 1.0
    if n <= 400:
        rng = random.Random(seed + n)
        exceed = 0
        for _ in range(n_sim):
            draw = [rng.expovariate(1.0) for _ in range(n)]
            if _ks_d_exponential_estimated(draw) >= d_obs:
                exceed += 1
        return (exceed + 1.0) / (n_sim + 1.0)

    # Stephens (1974) modified statistic for Exp(lambda_hat) with estimated rate
    d_star = (d_obs - 0.2 / n) * (math.sqrt(n) + 0.26 + 0.5 / math.sqrt(n))
    # Table of (D*, p) for Exponential with estimated rate (Stephens 1974, Table 1A)
    table = [
        (0.0, 1.0),
        (0.736, 0.25),
        (0.816, 0.15),
        (0.860, 0.10),
        (0.926, 0.05),
        (0.990, 0.025),
        (1.094, 0.01),
        (1.257, 0.002),
        (1.308, 0.001),
    ]
    if d_star <= table[1][0]:
        # Smooth upper-tail interpolation between 0 and 0.736
        return max(0.25, min(1.0, 1.0 - 0.75 * (d_star / table[1][0]) ** 2))
    for i in range(1, len(table) - 1):
        x0, p0 = table[i]
        x1, p1 = table[i + 1]
        if x0 <= d_star <= x1:
            t = (d_star - x0) / (x1 - x0)
            return math.exp(math.log(p0) * (1.0 - t) + math.log(p1) * t)
    # Exponential tail beyond D* = 1.308
    return max(0.0, min(0.001, 0.001 * math.exp(-5.0 * (d_star - 1.308))))


def compute_ks_exponential(
    samples: List[float],
    reference_lambda: Optional[float] = None,
    lilliefors_sims: int = 500,
    seed: int = 42,
) -> Tuple[float, float, float, float, float]:
    """
    Computes empirical mean, variance, CV, Kolmogorov-Smirnov D statistic,
    and p-value against an exponential distribution F(x) = 1 - exp(-lambda * x).

    When reference_lambda is None (lambda estimated from the sample as 1 / mean),
    the p-value is Lilliefors-calibrated for estimated lambda rather than using
    the uncalibrated known-parameter KS formula.
    """
    n = len(samples)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0, 1.0
    mean_val = sum(samples) / n
    if n < 2 or mean_val <= 0.0:
        return mean_val, 0.0, 0.0, 0.0, 1.0

    var_val = sum((x - mean_val) ** 2 for x in samples) / (n - 1)
    std_val = math.sqrt(var_val)
    cv = std_val / mean_val if mean_val > 0.0 else 0.0

    estimated_lambda = reference_lambda is None or reference_lambda <= 0.0 or not math.isfinite(reference_lambda)
    rate_hat = (1.0 / mean_val) if estimated_lambda else float(reference_lambda)
    sorted_samples = sorted(samples)

    max_d = 0.0
    for i, x in enumerate(sorted_samples):
        f_theo = 1.0 - math.exp(-rate_hat * x)
        fn_upper = (i + 1) / n
        fn_lower = i / n
        d_plus = abs(fn_upper - f_theo)
        d_minus = abs(f_theo - fn_lower)
        max_d = max(max_d, d_plus, d_minus)

    if estimated_lambda:
        p_val = compute_lilliefors_exp_pvalue(max_d, n, n_sim=lilliefors_sims, seed=seed)
    else:
        p_val = _ks_asymptotic_pvalue(max_d, n)

    return mean_val, var_val, cv, max_d, p_val


def compute_session_bootstrap_ci95(
    session_samples: Dict[str, List[float]],
    n_bootstrap: int = 1000,
    seed: int = 42,
    stat_fn: Optional[Callable[[List[float]], float]] = None,
) -> Dict[str, Any]:
    """
    Computes a cluster bootstrap 95% confidence interval by resampling whole sessions
    with replacement (respecting within-session dependence).
    """
    non_empty = {sid: vals for sid, vals in session_samples.items() if vals}
    session_ids = sorted(non_empty.keys())
    k_sessions = len(session_ids)
    all_vals = [v for sid in session_ids for v in non_empty[sid]]

    if stat_fn is None:
        stat_fn = lambda xs: (sum(xs) / len(xs)) if xs else 0.0

    if not all_vals:
        return {
            "session_count": 0,
            "sample_count": 0,
            "estimate": 0.0,
            "se": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
            "bootstrap_degenerate": True,
        }

    point_est = stat_fn(all_vals)
    if k_sessions < 2:
        return {
            "session_count": k_sessions,
            "sample_count": len(all_vals),
            "estimate": point_est,
            "se": 0.0,
            "ci95_low": point_est,
            "ci95_high": point_est,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
            "bootstrap_degenerate": True,
        }

    rng = random.Random(seed)
    replicates: List[float] = []
    for _ in range(n_bootstrap):
        sampled_vals: List[float] = []
        for _ in range(k_sessions):
            chosen_sid = session_ids[rng.randrange(k_sessions)]
            sampled_vals.extend(non_empty[chosen_sid])
        replicates.append(stat_fn(sampled_vals))

    replicates.sort()
    low_idx = max(0, min(len(replicates) - 1, int(0.025 * len(replicates))))
    high_idx = max(0, min(len(replicates) - 1, int(0.975 * len(replicates))))
    ci_low = replicates[low_idx]
    ci_high = replicates[high_idx]
    boot_mean = sum(replicates) / len(replicates)
    boot_var = sum((r - boot_mean) ** 2 for r in replicates) / max(1, len(replicates) - 1)
    return {
        "session_count": k_sessions,
        "sample_count": len(all_vals),
        "estimate": point_est,
        "se": math.sqrt(boot_var),
        "ci95_low": ci_low,
        "ci95_high": ci_high,
        "ci95_half": (ci_high - ci_low) / 2.0,
        "bootstrap_replicates": len(replicates),
        "bootstrap_degenerate": False,
    }


def _median_sorted(sorted_vals: List[float]) -> float:
    """Returns the median of a pre-sorted list of values (0.0 if empty)."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2 == 1:
        return sorted_vals[mid]
    return 0.5 * (sorted_vals[mid - 1] + sorted_vals[mid])


def compute_bootstrap_ci95(
    values: List[float],
    n_bootstrap: int = 2000,
    seed: int = 42,
    stat_fn: Optional[Callable[[List[float]], float]] = None,
) -> Dict[str, Any]:
    """Computes a deterministic percentile 95% bootstrap confidence interval."""
    clean = [float(v) for v in values if math.isfinite(v)]
    n = len(clean)
    if stat_fn is None:
        stat_fn = lambda xs: (sum(xs) / len(xs)) if xs else 0.0
    if n == 0:
        return {
            "count": 0,
            "estimate": 0.0,
            "se": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
        }
    point_est = float(stat_fn(clean))
    if n == 1 or n_bootstrap <= 0:
        return {
            "count": n,
            "estimate": point_est,
            "se": 0.0,
            "ci95_low": point_est,
            "ci95_high": point_est,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
        }
    rng = random.Random(seed)
    replicates: List[float] = []
    for _ in range(n_bootstrap):
        sample = [clean[rng.randrange(n)] for _ in range(n)]
        replicates.append(float(stat_fn(sample)))
    replicates.sort()
    low_idx = max(0, min(len(replicates) - 1, int(0.025 * len(replicates))))
    high_idx = max(0, min(len(replicates) - 1, int(0.975 * len(replicates))))
    ci_low = replicates[low_idx]
    ci_high = replicates[high_idx]
    b_mean = sum(replicates) / len(replicates)
    b_var = sum((r - b_mean) ** 2 for r in replicates) / max(1, len(replicates) - 1)
    return {
        "count": n,
        "estimate": point_est,
        "se": math.sqrt(b_var),
        "ci95_low": ci_low,
        "ci95_high": ci_high,
        "ci95_half": (ci_high - ci_low) / 2.0,
        "bootstrap_replicates": len(replicates),
    }


def compute_bootstrap_diff_ci95(
    sample_a: List[float],
    sample_b: List[float],
    n_bootstrap: int = 2000,
    seed: int = 42,
    stat_fn: Optional[Callable[[List[float]], float]] = None,
) -> Dict[str, Any]:
    """Computes a 95% bootstrap confidence interval for the difference stat(A) - stat(B)."""
    clean_a = [float(v) for v in sample_a if math.isfinite(v)]
    clean_b = [float(v) for v in sample_b if math.isfinite(v)]
    na = len(clean_a)
    nb = len(clean_b)
    if stat_fn is None:
        stat_fn = lambda xs: (sum(xs) / len(xs)) if xs else 0.0
    if na == 0 or nb == 0:
        return {
            "n_a": na,
            "n_b": nb,
            "diff_estimate": 0.0,
            "se": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
        }
    est_diff = float(stat_fn(clean_a)) - float(stat_fn(clean_b))
    if (na < 2 and nb < 2) or n_bootstrap <= 0:
        return {
            "n_a": na,
            "n_b": nb,
            "diff_estimate": est_diff,
            "se": 0.0,
            "ci95_low": est_diff,
            "ci95_high": est_diff,
            "ci95_half": 0.0,
            "bootstrap_replicates": 0,
        }
    rng = random.Random(seed)
    diffs: List[float] = []
    for _ in range(n_bootstrap):
        draw_a = [clean_a[rng.randrange(na)] for _ in range(na)]
        draw_b = [clean_b[rng.randrange(nb)] for _ in range(nb)]
        diffs.append(float(stat_fn(draw_a)) - float(stat_fn(draw_b)))
    diffs.sort()
    low_idx = max(0, min(len(diffs) - 1, int(0.025 * len(diffs))))
    high_idx = max(0, min(len(diffs) - 1, int(0.975 * len(diffs))))
    ci_low = diffs[low_idx]
    ci_high = diffs[high_idx]
    d_mean = sum(diffs) / len(diffs)
    d_var = sum((d - d_mean) ** 2 for d in diffs) / max(1, len(diffs) - 1)
    return {
        "n_a": na,
        "n_b": nb,
        "diff_estimate": est_diff,
        "se": math.sqrt(d_var),
        "ci95_low": ci_low,
        "ci95_high": ci_high,
        "ci95_half": (ci_high - ci_low) / 2.0,
        "bootstrap_replicates": len(diffs),
    }


def compute_mann_whitney_u(
    sample_a: List[float],
    sample_b: List[float],
    alpha: float = 0.05,
) -> Dict[str, Any]:
    """
    Computes the two-sided non-parametric Mann-Whitney U test with exact average-rank
    tie handling, tie-corrected variance, continuity correction, normal-approximation
    p-value, rank-biserial correlation r, and Cliff's delta effect size.
    """
    clean_a = sorted(float(v) for v in sample_a if math.isfinite(v))
    clean_b = sorted(float(v) for v in sample_b if math.isfinite(v))
    n1 = len(clean_a)
    n2 = len(clean_b)
    if n1 == 0 or n2 == 0:
        return {
            "n_a": n1,
            "n_b": n2,
            "u_stat": 0.0,
            "u_a": 0.0,
            "u_b": 0.0,
            "z_score": 0.0,
            "p_value": 1.0,
            "rank_biserial_r": 0.0,
            "cliffs_delta": 0.0,
            "alpha": alpha,
            "reject_h0": False,
            "median_a": _median_sorted(clean_a),
            "median_b": _median_sorted(clean_b),
        }

    combined = [(v, 0) for v in clean_a] + [(v, 1) for v in clean_b]
    combined.sort(key=lambda item: item[0])
    n = n1 + n2
    rank_sum_a = 0.0
    tie_term = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        t_size = j - i
        if t_size > 1:
            tie_term += float(t_size ** 3 - t_size)
        avg_rank = 0.5 * ((i + 1) + j)
        a_count = sum(1 for k in range(i, j) if combined[k][1] == 0)
        rank_sum_a += a_count * avg_rank
        i = j

    u_a = rank_sum_a - (n1 * (n1 + 1)) / 2.0
    u_b = (n1 * n2) - u_a
    u_stat = min(u_a, u_b)
    mu_u = (n1 * n2) / 2.0

    denom_ties = n * (n - 1)
    tie_corr = (tie_term / denom_ties) if denom_ties > 0 else 0.0
    var_u = (n1 * n2 / 12.0) * max(0.0, (n + 1.0) - tie_corr)
    if var_u <= 0.0:
        z_score = 0.0
        p_value = 1.0
    else:
        sigma_u = math.sqrt(var_u)
        diff = abs(u_a - mu_u)
        z_mag = max(0.0, diff - 0.5) / sigma_u
        z_score = z_mag if u_a >= mu_u else -z_mag
        p_value = max(0.0, min(1.0, math.erfc(z_mag / math.sqrt(2.0))))

    rank_biserial_r = 1.0 - (2.0 * u_stat) / (n1 * n2)
    cliffs_delta = (u_a - u_b) / (n1 * n2)
    return {
        "n_a": n1,
        "n_b": n2,
        "u_stat": u_stat,
        "u_a": u_a,
        "u_b": u_b,
        "z_score": z_score,
        "p_value": p_value,
        "rank_biserial_r": rank_biserial_r,
        "cliffs_delta": cliffs_delta,
        "alpha": alpha,
        "reject_h0": bool(p_value < alpha),
        "median_a": _median_sorted(clean_a),
        "median_b": _median_sorted(clean_b),
    }


def run_ks_exponential_hypothesis_test(
    samples: List[float],
    reference_lambda: Optional[float] = None,
    alpha: float = 0.05,
    lilliefors_sims: int = 500,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Runs a structured Kolmogorov-Smirnov goodness-of-fit hypothesis test for
    inter-packet intervals against Exp(lambda), with Lilliefors calibration when
    lambda is sample-estimated, plus a 95% bootstrap CI on the mean interval.
    """
    clean = [float(x) for x in samples if math.isfinite(x) and x >= 0.0]
    mean_v, var_v, cv_v, d_stat, p_val = compute_ks_exponential(
        clean,
        reference_lambda=reference_lambda,
        lilliefors_sims=lilliefors_sims,
        seed=seed,
    )
    estimated = reference_lambda is None or reference_lambda <= 0.0 or not math.isfinite(reference_lambda)
    lam_hat = (1.0 / mean_v) if mean_v > 0.0 else 0.0
    reject_h0 = bool(len(clean) >= 2 and p_val < alpha)
    decision = (
        "Reject H0 (deviates from Exp(lambda))"
        if reject_h0
        else "Fail to reject H0 (consistent with Exp(lambda))"
    )
    return {
        "n": len(clean),
        "mean": mean_v,
        "variance": var_v,
        "cv": cv_v,
        "lambda_hat": lam_hat,
        "reference_lambda": None if estimated else float(reference_lambda),
        "d_statistic": d_stat,
        "p_value": p_val,
        "alpha": alpha,
        "calibration": "lilliefors_estimated_lambda" if estimated else "asymptotic_known_lambda",
        "reject_h0": reject_h0,
        "decision": decision,
        "mean_bootstrap_ci95": compute_bootstrap_ci95(clean, n_bootstrap=1000, seed=seed),
    }


def compute_roc_auc(
    y_true: List[int],
    y_scores: List[float],
    n_bootstrap: int = 300,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Computes exact tie-aware ROC curve (FPR, TPR, thresholds), trapezoidal AUC,
    Youden's J statistic, TPR at FPR=5%/10%, and stratified 95% bootstrap CI for AUC.
    """
    if len(y_true) != len(y_scores):
        raise ValueError("y_true and y_scores must have identical length")
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return {
            "n_samples": len(y_true),
            "n_pos": n_pos,
            "n_neg": n_neg,
            "fpr": [0.0, 1.0],
            "tpr": [0.0, 1.0],
            "thresholds": [float("inf"), 0.0],
            "auc": 0.5,
            "auc_ci95_low": 0.5,
            "auc_ci95_high": 0.5,
            "auc_ci95_half": 0.0,
            "youden_j": 0.0,
            "optimal_threshold": 0.5,
            "tpr_at_fpr_05": 0.05,
            "tpr_at_fpr_10": 0.10,
        }

    paired = sorted(zip(y_scores, y_true), key=lambda x: x[0], reverse=True)
    fpr: List[float] = [0.0]
    tpr: List[float] = [0.0]
    thresholds: List[float] = [float("inf")]
    tp = 0
    fp = 0
    idx = 0
    n = len(paired)
    while idx < n:
        cur_score = paired[idx][0]
        while idx < n and paired[idx][0] == cur_score:
            if paired[idx][1] == 1:
                tp += 1
            else:
                fp += 1
            idx += 1
        fpr.append(fp / n_neg)
        tpr.append(tp / n_pos)
        thresholds.append(float(cur_score))

    auc = 0.0
    for k in range(1, len(fpr)):
        auc += (fpr[k] - fpr[k - 1]) * (tpr[k] + tpr[k - 1]) * 0.5
    auc = max(0.0, min(1.0, auc))

    best_j = -1.0
    best_thresh = thresholds[0]
    for f_val, t_val, th_val in zip(fpr, tpr, thresholds):
        j_val = t_val - f_val
        if j_val > best_j:
            best_j = j_val
            best_thresh = th_val

    def _interp_tpr(target_fpr: float) -> float:
        for k in range(1, len(fpr)):
            if fpr[k] >= target_fpr:
                if fpr[k] == fpr[k - 1]:
                    return tpr[k]
                frac = (target_fpr - fpr[k - 1]) / (fpr[k] - fpr[k - 1])
                return tpr[k - 1] + frac * (tpr[k] - tpr[k - 1])
        return tpr[-1]

    def _auc_rank(pos_s: List[float], neg_s: List[float]) -> float:
        comb = [(s, 1) for s in pos_s] + [(s, 0) for s in neg_s]
        comb.sort(key=lambda item: item[0])
        m = len(comb)
        r_sum = 0.0
        p_i = 0
        while p_i < m:
            p_j = p_i + 1
            while p_j < m and comb[p_j][0] == comb[p_i][0]:
                p_j += 1
            avg_r = 0.5 * ((p_i + 1) + p_j)
            r_sum += sum(comb[kk][1] for kk in range(p_i, p_j)) * avg_r
            p_i = p_j
        u_p = r_sum - (len(pos_s) * (len(pos_s) + 1)) / 2.0
        return max(0.0, min(1.0, u_p / (len(pos_s) * len(neg_s))))

    pos_scores = [s for y, s in zip(y_true, y_scores) if y == 1]
    neg_scores = [s for y, s in zip(y_true, y_scores) if y == 0]
    ci_low = auc
    ci_high = auc
    if n_bootstrap > 0 and n_pos >= 2 and n_neg >= 2:
        rng = random.Random(seed)
        b_pos = pos_scores if n_pos <= 600 else rng.sample(pos_scores, 600)
        b_neg = neg_scores if n_neg <= 2400 else rng.sample(neg_scores, 2400)
        mp = len(b_pos)
        mn = len(b_neg)
        b_aucs = [
            _auc_rank(
                [b_pos[rng.randrange(mp)] for _ in range(mp)],
                [b_neg[rng.randrange(mn)] for _ in range(mn)],
            )
            for _ in range(n_bootstrap)
        ]
        b_aucs.sort()
        ci_low = b_aucs[max(0, min(len(b_aucs) - 1, int(0.025 * len(b_aucs))))]
        ci_high = b_aucs[max(0, min(len(b_aucs) - 1, int(0.975 * len(b_aucs))))]

    return {
        "n_samples": len(y_true),
        "n_pos": n_pos,
        "n_neg": n_neg,
        "fpr": fpr,
        "tpr": tpr,
        "thresholds": thresholds,
        "auc": auc,
        "auc_ci95_low": ci_low,
        "auc_ci95_high": ci_high,
        "auc_ci95_half": (ci_high - ci_low) / 2.0,
        "youden_j": max(0.0, best_j),
        "optimal_threshold": best_thresh,
        "tpr_at_fpr_05": _interp_tpr(0.05),
        "tpr_at_fpr_10": _interp_tpr(0.10),
    }


def compute_kl_divergence_exponential(
    samples: List[float],
    reference_lambda: Optional[float] = None,
) -> float:
    """
    Computes empirical Kullback-Leibler divergence D_KL(P_emp || Exp(lambda)) in nats
    using equiprobable quantile binning under the theoretical exponential distribution.
    """
    valid = [x for x in samples if math.isfinite(x) and x >= 0.0]
    n = len(valid)
    if n < 5:
        return 0.0
    mean_val = sum(valid) / n
    if reference_lambda is not None and reference_lambda > 0.0 and math.isfinite(reference_lambda):
        lam = reference_lambda
    elif mean_val > 0.0:
        lam = 1.0 / mean_val
    else:
        return 0.0

    bin_count = max(5, min(20, int(math.sqrt(n))))
    counts = [0] * bin_count
    for x in valid:
        u = 1.0 - math.exp(-lam * x)
        bin_idx = max(0, min(bin_count - 1, int(u * bin_count)))
        counts[bin_idx] += 1

    q = 1.0 / bin_count
    dkl = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            dkl += p * math.log(p / q)
    return max(0.0, dkl)


def compute_anderson_darling_exp_pvalue(a2_star: float) -> float:
    """Computes continuous Stephens-calibrated p-value for exponential Anderson-Darling A*^2."""
    if not math.isfinite(a2_star) or a2_star <= 0.12:
        return 1.0
    if a2_star < 0.30:
        dx = a2_star - 0.12
        p = math.exp(-5.8 * dx * dx)
    elif a2_star < 0.60:
        p = math.exp(0.28370357 - 1.04706567 * a2_star - 1.82138258 * a2_star * a2_star)
    else:
        x = min(a2_star, 13.0)
        p = math.exp(0.72367984 - 2.93819843 * x + 0.11173838 * x * x)
    return max(0.0, min(1.0, p))


def compute_anderson_darling_exponential(samples: List[float]) -> Tuple[float, float, float]:
    """
    Computes Anderson-Darling A^2, Stephens-modified A*^2, and asymptotic p-value
    against Exp(lambda_hat) with estimated rate lambda_hat = 1 / mean.
    """
    sorted_s = sorted(x for x in samples if math.isfinite(x) and x >= 0.0)
    n = len(sorted_s)
    if n < 3:
        return 0.0, 0.0, 1.0
    mean_val = sum(sorted_s) / n
    if mean_val <= 0.0:
        return 0.0, 0.0, 1.0

    lam_hat = 1.0 / mean_val
    acc = 0.0
    for i in range(n):
        w_i = max(1e-15, lam_hat * sorted_s[i])
        w_rev = max(0.0, lam_hat * sorted_s[n - 1 - i])
        log_cdf = math.log(-math.expm1(-w_i)) if w_i < 35.0 else 0.0
        log_sf = -w_rev
        acc += (2 * i + 1) * (log_cdf + log_sf)

    a2 = max(0.0, -n - acc / n)
    a2_star = a2 * (1.0 + 0.6 / n)
    p_val = compute_anderson_darling_exp_pvalue(a2_star)
    return a2, a2_star, p_val


def compute_shannon_entropy_from_counts(counts: Dict[Any, int], total: int) -> float:
    """Computes Shannon entropy in bits from categorical counts."""
    if total <= 0:
        return 0.0
    entropy = 0.0
    for _, c in counts.items():
        if c > 0:
            p = c / total
            entropy -= p * math.log2(p)
    return entropy


def compute_shannon_entropy_prefixes(target_prefixes: List[str]) -> Tuple[float, float]:
    """Computes Shannon entropy of target ID prefix distribution over the first byte (0..255)."""
    counts: Dict[int, int] = defaultdict(int)
    total = 0
    for p in target_prefixes:
        if len(p) >= 2:
            try:
                byte_val = int(p[:2], 16)
                counts[byte_val] += 1
                total += 1
            except ValueError:
                pass
    if total == 0:
        return 0.0, 0.0

    entropy = compute_shannon_entropy_from_counts(counts, total)
    normalized_pct = (entropy / 8.0) * 100.0
    return entropy, normalized_pct


def compute_shannon_entropy_nibbles(target_prefixes: List[str]) -> Tuple[float, float]:
    """Computes Shannon entropy across all hexadecimal nibbles (0..15) of target prefixes."""
    counts: Dict[int, int] = defaultdict(int)
    total = 0
    for p in target_prefixes:
        for ch in p.strip():
            try:
                val = int(ch, 16)
                counts[val] += 1
                total += 1
            except ValueError:
                pass
    if total == 0:
        return 0.0, 0.0
    entropy = compute_shannon_entropy_from_counts(counts, total)
    return entropy, (entropy / 4.0) * 100.0


def compute_percentiles(values: List[float]) -> Dict[str, float]:
    """Computes count, min, max, avg, 95% CI, p50, p90, p95, and p99 for numeric samples."""
    if not values:
        return {
            "count": 0,
            "min": 0.0,
            "max": 0.0,
            "avg": 0.0,
            "ci95_half": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "p50": 0.0,
            "p90": 0.0,
            "p95": 0.0,
            "p99": 0.0,
        }
    sorted_v = sorted(values)
    n = len(sorted_v)
    ci = compute_mean_ci95(sorted_v)
    return {
        "count": n,
        "min": sorted_v[0],
        "max": sorted_v[-1],
        "avg": ci["mean"],
        "ci95_half": ci["ci95_half"],
        "ci95_low": ci["ci95_low"],
        "ci95_high": ci["ci95_high"],
        "p50": sorted_v[min(int(n * 0.50), n - 1)],
        "p90": sorted_v[min(int(n * 0.90), n - 1)],
        "p95": sorted_v[min(int(n * 0.95), n - 1)],
        "p99": sorted_v[min(int(n * 0.99), n - 1)],
    }


def compute_pearson_correlation(xs: List[float], ys: List[float]) -> Dict[str, float]:
    """Computes Pearson correlation coefficient, R-squared, OLS slope in ms/KB, and two-sided p-value."""
    pairs = [(float(x), float(y)) for x, y in zip(xs, ys) if math.isfinite(x) and math.isfinite(y)]
    n = len(pairs)
    if n < 2:
        return {
            "n": n,
            "r": 0.0,
            "r_squared": 0.0,
            "slope_ms_per_kb": 0.0,
            "intercept_ms": float(pairs[0][1]) if n == 1 else 0.0,
            "t_stat": 0.0,
            "p_value": 1.0,
        }

    mean_x = sum(x for x, _ in pairs) / n
    mean_y = sum(y for _, y in pairs) / n
    sxx = sum((x - mean_x) ** 2 for x, _ in pairs)
    syy = sum((y - mean_y) ** 2 for _, y in pairs)
    sxy = sum((x - mean_x) * (y - mean_y) for x, y in pairs)

    if sxx <= 1e-12:
        return {
            "n": n,
            "r": 0.0,
            "r_squared": 0.0,
            "slope_ms_per_kb": 0.0,
            "intercept_ms": mean_y,
            "t_stat": 0.0,
            "p_value": 1.0,
        }

    slope_per_byte = sxy / sxx
    intercept_ms = mean_y - slope_per_byte * mean_x
    slope_ms_per_kb = slope_per_byte * 1024.0
    if syy <= 1e-12:
        return {
            "n": n,
            "r": 0.0,
            "r_squared": 0.0,
            "slope_ms_per_kb": slope_ms_per_kb,
            "intercept_ms": intercept_ms,
            "t_stat": 0.0,
            "p_value": 1.0,
        }

    r = max(-1.0, min(1.0, sxy / math.sqrt(sxx * syy)))
    r_sq = r * r
    if n >= 3 and abs(r) >= 1.0 - 1e-12:
        t_stat = float("inf") if r > 0 else float("-inf")
        p_val = 0.0
    elif n >= 3:
        t_stat = r * math.sqrt((n - 2) / max(1e-15, 1.0 - r_sq))
        p_val = max(0.0, min(1.0, math.erfc(abs(t_stat) / math.sqrt(2.0))))
    else:
        t_stat = 0.0
        p_val = 1.0

    return {
        "n": n,
        "r": r,
        "r_squared": r_sq,
        "slope_ms_per_kb": slope_ms_per_kb,
        "intercept_ms": intercept_ms,
        "t_stat": t_stat if math.isfinite(t_stat) else 999.0,
        "p_value": p_val,
    }


def _rank_with_ties(values: List[float]) -> List[float]:
    """Assigns average 1-based ranks for Spearman rank correlation."""
    n = len(values)
    indexed = sorted(enumerate(values), key=lambda item: item[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def compute_spearman_correlation(xs: List[float], ys: List[float]) -> Dict[str, float]:
    """Computes Spearman rank correlation rho and approximate two-sided p-value."""
    pairs = [(float(x), float(y)) for x, y in zip(xs, ys) if math.isfinite(x) and math.isfinite(y)]
    n = len(pairs)
    if n < 2:
        return {"n": n, "rho": 0.0, "p_value": 1.0}
    rx = _rank_with_ties([x for x, _ in pairs])
    ry = _rank_with_ties([y for _, y in pairs])
    res = compute_pearson_correlation(rx, ry)
    return {"n": n, "rho": res["r"], "p_value": res["p_value"]}


def compute_empirical_cdf_curve(
    values: List[float],
    thresholds_ms: Optional[List[float]] = None,
) -> List[Dict[str, float]]:
    """Computes empirical latency convergence CDF fractions at fixed millisecond thresholds."""
    grid = thresholds_ms or [50.0, 100.0, 200.0, 350.0, 500.0, 750.0, 1000.0, 1500.0, 2500.0, 5000.0, 10000.0]
    clean = sorted(float(v) for v in values if math.isfinite(v) and v >= 0.0)
    n = len(clean)
    curve: List[Dict[str, float]] = []
    for t in grid:
        if n == 0:
            frac = 0.0
        else:
            cnt = sum(1 for v in clean if v <= t)
            frac = cnt / n
        curve.append({
            "threshold_ms": float(t),
            "converged_fraction": frac,
            "converged_pct": frac * 100.0,
            "sample_count": n,
        })
    return curve


def _parse_bool(val: Any, default: bool = False) -> bool:
    """Parses string or boolean value reliably."""
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("true", "1", "yes")


def _safe_float(val: Any, default: float = 0.0) -> float:
    """Converts value to finite float, returning default if empty or invalid."""
    if val is None or val == "":
        return default
    try:
        out = float(val)
        return out if math.isfinite(out) else default
    except (ValueError, TypeError):
        return default


def _safe_int(val: Any, default: int = 0) -> int:
    """Converts numeric or string value to int, returning default if empty or invalid."""
    if val is None or val == "":
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


def _format_ci95(mean: float, half: float, precision: int = 2, unit: str = "") -> str:
    """Formats mean plus-minus 95% CI string for LaTeX tables."""
    suffix = f" {unit}".rstrip() if unit else ""
    return f"${mean:.{precision}f} \\pm {half:.{precision}f}$" + (f" {suffix}" if suffix else "")


def _decode_firestore_value(val_obj: Dict[str, Any]) -> Any:
    """Recursively decodes a Cloud Firestore REST API typed Value object into Python primitives."""
    if "nullValue" in val_obj:
        return None
    if "booleanValue" in val_obj:
        return bool(val_obj["booleanValue"])
    if "integerValue" in val_obj:
        return int(val_obj["integerValue"])
    if "doubleValue" in val_obj:
        return float(val_obj["doubleValue"])
    if "stringValue" in val_obj:
        return str(val_obj["stringValue"])
    if "timestampValue" in val_obj:
        return str(val_obj["timestampValue"])
    if "arrayValue" in val_obj:
        arr = val_obj["arrayValue"].get("values", [])
        return [_decode_firestore_value(item) for item in arr]
    if "mapValue" in val_obj:
        fields = val_obj["mapValue"].get("fields", {})
        return {k: _decode_firestore_value(v) for k, v in fields.items()}
    return val_obj


def decode_firestore_document(doc_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Decodes a Cloud Firestore REST API Document JSON object into a flat Python dictionary."""
    if "fields" in doc_obj and isinstance(doc_obj["fields"], dict):
        decoded = {k: _decode_firestore_value(v) for k, v in doc_obj["fields"].items()}
        if "name" in doc_obj:
            decoded["_documentName"] = doc_obj["name"]
            decoded["_documentId"] = str(doc_obj["name"]).rsplit("/", 1)[-1]
        return decoded
    return doc_obj


def _b64url_encode(data: bytes) -> str:
    """Encodes bytes using URL-safe Base64 without padding (RFC 7515)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class FirebaseResearchFetcher:
    """
    Fetches exported PQChat research telemetry documents from Cloud Firestore via the REST API.

    Supports service-account JWT exchange (via google-auth, cryptography, or openssl CLI),
    explicit OAuth2 access tokens (e.g. gcloud auth print-access-token), or a local
    Firebase Firestore Emulator endpoint.
    """

    #: OAuth2 scope required for Cloud Firestore REST API access.
    FIRESTORE_SCOPE = "https://www.googleapis.com/auth/datastore"

    def __init__(
        self,
        project_id: Optional[str] = None,
        credentials_path: Optional[str] = None,
        access_token: Optional[str] = None,
        collection: str = "research_sessions",
        emulator_host: Optional[str] = None,
    ):
        """Initializes the Firestore fetcher with project, credentials, and endpoint settings."""
        #: Path to a Google service-account JSON key file.
        self.credentials_path = credentials_path or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        #: Explicit OAuth2 bearer access token, if provided.
        self.access_token = access_token or os.environ.get("FIREBASE_ACCESS_TOKEN")
        #: Target Firestore collection name containing exported research sessions.
        self.collection = collection
        #: Optional host:port override pointing to a local Firestore Emulator.
        self.emulator_host = emulator_host or os.environ.get("FIRESTORE_EMULATOR_HOST")
        #: Resolved Firebase / GCP project identifier.
        self.project_id = self._resolve_project_id(project_id)

    def _resolve_project_id(self, explicit_project: Optional[str]) -> str:
        """Resolves the Firebase project ID from arguments, environment, credentials, or google-services.json."""
        if explicit_project:
            return explicit_project.strip()
        env_proj = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
        if env_proj:
            return env_proj
        if self.credentials_path and os.path.isfile(self.credentials_path):
            try:
                with open(self.credentials_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("project_id"):
                    return str(data["project_id"]).strip()
            except Exception:
                pass
        for candidate in ("app/google-services.json", "google-services.json"):
            if os.path.isfile(candidate):
                try:
                    with open(candidate, "r", encoding="utf-8") as f:
                        gs = json.load(f)
                    pid = (gs.get("project_info") or {}).get("project_id", "")
                    if pid:
                        return str(pid).strip()
                except Exception:
                    pass
        raise ValueError(
            "Unable to resolve Firebase project ID. Pass --firebase-project or set FIREBASE_PROJECT_ID."
        )

    def _obtain_access_token(self) -> str:
        """Obtains a Firestore bearer token via emulator bypass, explicit token, or service-account JWT exchange."""
        if self.emulator_host:
            return "owner"
        if self.access_token:
            return self.access_token
        if not self.credentials_path or not os.path.isfile(self.credentials_path):
            raise RuntimeError(
                "Firebase read access requires --firebase-token, --firebase-credentials (service account JSON), "
                "or --firestore-emulator."
            )

        with open(self.credentials_path, "r", encoding="utf-8") as f:
            sa = json.load(f)

        # Strategy 1: google-auth if installed
        try:
            from google.oauth2 import service_account  # type: ignore
            from google.auth.transport.requests import Request  # type: ignore

            creds = service_account.Credentials.from_service_account_info(
                sa, scopes=[self.FIRESTORE_SCOPE]
            )
            creds.refresh(Request())
            if creds.token:
                return str(creds.token)
        except ImportError:
            pass

        client_email = sa["client_email"]
        private_key_pem = sa["private_key"]
        token_uri = sa.get("token_uri", "https://oauth2.googleapis.com/token")
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT"}
        claims = {
            "iss": client_email,
            "scope": self.FIRESTORE_SCOPE,
            "aud": token_uri,
            "iat": now,
            "exp": now + 3600,
        }
        signing_input = (
            f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
            f"{_b64url_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
        ).encode("ascii")

        signature: Optional[bytes] = None
        # Strategy 2: cryptography library if installed
        try:
            from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
            from cryptography.hazmat.primitives.asymmetric import padding  # type: ignore

            key_obj = serialization.load_pem_private_key(
                private_key_pem.encode("utf-8"), password=None
            )
            signature = key_obj.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr]
        except ImportError:
            pass

        # Strategy 3: openssl CLI fallback with zero external Python packages
        if signature is None:
            openssl_bin = shutil.which("openssl")
            if openssl_bin:
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as kf:
                    kf.write(private_key_pem)
                    key_path = kf.name
                try:
                    proc = subprocess.run(
                        [openssl_bin, "dgst", "-sha256", "-sign", key_path],
                        input=signing_input,
                        capture_output=True,
                        check=True,
                    )
                    signature = proc.stdout
                finally:
                    try:
                        os.unlink(key_path)
                    except OSError:
                        pass

        if signature is None:
            raise RuntimeError(
                "Could not sign OAuth2 service-account JWT (install 'google-auth' or 'cryptography', "
                "ensure 'openssl' is on PATH, or pass --firebase-token)."
            )

        assertion = f"{signing_input.decode('ascii')}.{_b64url_encode(signature)}"
        body = urllib.parse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            token_uri,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            tok_data = json.loads(resp.read().decode("utf-8"))
        return str(tok_data["access_token"])

    def fetch_documents(
        self,
        session_filter: Optional[str] = None,
        page_size: int = 100,
    ) -> List[Dict[str, Any]]:
        """Fetches and decodes all documents from Firestore collection, following pagination."""
        token = self._obtain_access_token()
        if self.emulator_host:
            scheme_host = self.emulator_host
            if not scheme_host.startswith("http"):
                scheme_host = f"http://{scheme_host}"
            base_url = (
                f"{scheme_host.rstrip('/')}/v1/projects/{urllib.parse.quote(self.project_id)}"
                f"/databases/(default)/documents/{urllib.parse.quote(self.collection)}"
            )
        else:
            base_url = (
                f"https://firestore.googleapis.com/v1/projects/{urllib.parse.quote(self.project_id)}"
                f"/databases/(default)/documents/{urllib.parse.quote(self.collection)}"
            )

        all_docs: List[Dict[str, Any]] = []
        page_token: Optional[str] = None
        while True:
            params: Dict[str, Any] = {"pageSize": page_size}
            if page_token:
                params["pageToken"] = page_token
            url = f"{base_url}?{urllib.parse.urlencode(params)}"
            req = urllib.request.Request(
                url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))

            for raw_doc in payload.get("documents", []):
                decoded = decode_firestore_document(raw_doc)
                if session_filter and decoded.get("sessionId") != session_filter:
                    continue
                all_docs.append(decoded)

            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        return all_docs


class LocalArchiveError(ValueError):
    """An encrypted input could not be authenticated or read."""


class DatasetIntegrityError(ValueError):
    """Raised when manifest consistency or SHA-256 checksum verification fails."""


#: Canonical telemetry observation layers for traffic-shaping analysis.
OBSERVATION_TYPES = ("SCHEDULED_TICK", "PUT_EMISSION", "KRPC_DATAGRAM")
#: Packet roles classified under the PUT_EMISSION observation layer.
PUT_EMISSION_ROLES = {
    "FIRST_SEND",
    "GROUP_FAN_OUT",
    "OWN_REPUBLISH",
    "CROWD_REPUBLISH",
    "TOMBSTONE_SENT",
    "COVER_ACK_SENT",
    "COVER_DUMMY_SENT",
}
#: Packet roles classified under the KRPC_DATAGRAM observation layer.
KRPC_DATAGRAM_ROLES = {
    "KRPC_DATAGRAM",
    "KRPC_FIND_NODE",
    "KRPC_GET",
    "KRPC_PUT",
    "POLL_BATCH_REAL",
    "POLL_BATCH_DECOY",
    "DECOY_GET",
}
#: Packet roles classified under the SCHEDULED_TICK observation layer.
SCHEDULED_TICK_ROLES = {
    "SCHEDULED_TICK",
    "POISSON_TICK",
    "PLANNED_TICK",
}


def classify_observation_type(row: Dict[str, Any]) -> Optional[str]:
    """Classifies a packet/event row into SCHEDULED_TICK, PUT_EMISSION, or KRPC_DATAGRAM."""
    explicit = (
        row.get("observation_type")
        or row.get("observationType")
        or row.get("layer")
        or ""
    ).strip().upper()
    if explicit in OBSERVATION_TYPES:
        return explicit
    if explicit in ("PLANNED_TICK", "POISSON_TICK", "TICK"):
        return "SCHEDULED_TICK"
    if explicit in ("PUT", "EMISSION", "BEP44_PUT"):
        return "PUT_EMISSION"
    if explicit in ("KRPC", "UDP_DATAGRAM", "DATAGRAM"):
        return "KRPC_DATAGRAM"

    role = (row.get("role") or row.get("packet_role") or "").strip().upper()
    if role in SCHEDULED_TICK_ROLES:
        return "SCHEDULED_TICK"
    if role in PUT_EMISSION_ROLES:
        return "PUT_EMISSION"
    if role in KRPC_DATAGRAM_ROLES:
        return "KRPC_DATAGRAM"
    return None


def read_archive_password(path: str) -> bytes:
    """Read a ZIP password from the environment or prompt without echoing it."""
    password = os.environ.get("PQCHAT_ARCHIVE_PASSWORD")
    if not password:
        if not sys.stdin.isatty():
            raise LocalArchiveError("Set PQCHAT_ARCHIVE_PASSWORD for noninteractive use")
        password = getpass.getpass(f"Password for {os.path.basename(path)}: ")
    return password.encode("utf-8")


class ResearchDataset:
    """In-memory repository of parsed research telemetry tables, manifests, and Firebase bundles."""

    def __init__(self, password_provider: Optional[Callable[[str], bytes]] = None):
        """Initializes empty telemetry tables, integrity trackers, and optional archive password callback."""
        #: Optional callback returning the password bytes for an encrypted ZIP path.
        self.password_provider = password_provider
        #: Parsed packet event telemetry rows.
        self.packet_events: List[Dict[str, Any]] = []
        #: Parsed DHT TTL survival probe sample rows.
        self.ttl_samples: List[Dict[str, Any]] = []
        #: Parsed group messaging event telemetry rows.
        self.group_events: List[Dict[str, Any]] = []
        #: Parsed republish analysis summary rows.
        self.republish_summaries: List[Dict[str, Any]] = []
        #: Parsed device battery, CPU, and memory resource profile samples.
        self.resource_samples: List[Dict[str, Any]] = []
        #: Parsed Poisson traffic inter-packet interval rows.
        self.traffic_intervals: List[Dict[str, Any]] = []
        #: Parsed Kademlia lookup convergence telemetry rows.
        self.kademlia_convergence: List[Dict[str, Any]] = []
        #: Parsed adversarial defense and anomaly telemetry event rows.
        self.adversarial_events: List[Dict[str, Any]] = []
        #: Parsed DHT loopback benchmark measurement rows.
        self.loopback_rows: List[Dict[str, Any]] = []
        #: Parsed testbed correlation evaluation rows.
        self.testbed_correlation_rows: List[Dict[str, Any]] = []
        #: Parsed adversarial simulation result rows.
        self.adversarial_sim_rows: List[Dict[str, Any]] = []
        #: Parsed summary retention rows (e.g. retention_measured.csv).
        self.retention_summary_rows: List[Dict[str, Any]] = []
        #: Parsed dual-stack summary benchmark rows (dual_stack_benchmark.csv).
        self.dual_stack_summary_rows: List[Dict[str, Any]] = []
        #: Parsed transport comparison and dual-stack benchmark rows.
        self.transport_benchmarks: List[Dict[str, Any]] = []
        #: Parsed libp2p correlation log entries.
        self.libp2p_correlation_logs: List[Dict[str, Any]] = []
        #: Parsed transport republish calibration rows.
        self.transport_republish_calibrations: List[Dict[str, Any]] = []
        #: Parsed offline republish observation rows.
        self.republish_observations: List[Dict[str, Any]] = []
        #: Parsed threat-model simulator posture rows (metrics_threat_sim.csv).
        self.threat_sim_rows: List[Dict[str, Any]] = []
        #: Parsed blinded private-DHT inference rows (blinded_private_dht_experiment.csv).
        self.blinded_experiment_rows: List[Dict[str, Any]] = []
        #: Parsed JSON reports containing dhtRetentionAndConvergence statistics.
        self.dht_retention_stats_reports: List[Dict[str, Any]] = []
        #: Most recently loaded session manifest JSON object, if any.
        self.manifest: Optional[Dict[str, Any]] = None
        #: All loaded session manifest JSON objects.
        self.manifests: List[Dict[str, Any]] = []
        #: All loaded chunk manifest JSON objects from bundle archives.
        self.chunk_manifests: List[Dict[str, Any]] = []
        #: First or primary Firestore session metrics dictionary, if loaded.
        self.firebase_metrics: Optional[Dict[str, Any]] = None
        #: All decoded Cloud Firestore research session documents.
        self.firebase_sessions: List[Dict[str, Any]] = []
        #: Recorded SHA-256 verification failure descriptions.
        self.checksum_failures: List[str] = []
        #: Recorded manifest consistency and archive integrity error messages.
        self.integrity_errors: List[str] = []
        #: Per-table deduplication key sets tracking already ingested rows.
        self._seen_keys: Dict[str, set] = defaultdict(set)
        #: Map of ingested file basenames to their lowercase SHA-256 hex digests.
        self._raw_file_hashes: Dict[str, str] = {}

    def load_from_directory_or_zip(self, path: str):
        """Loads telemetry from a .zip archive, .json document, .csv file, or directory tree."""
        if os.path.isfile(path):
            if path.endswith(".zip"):
                self._load_from_zip(path)
            elif path.endswith(".json"):
                self._load_from_json_file(path)
            elif path.endswith(".csv"):
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    self._parse_file_content(os.path.basename(path), f.read())
        elif os.path.isdir(path):
            self._load_from_dir(path)
        else:
            raise ValueError(f"Invalid input path: {path} (must be directory, .zip, .csv, or .json file)")

    def load_from_firestore_documents(
        self,
        documents: List[Dict[str, Any]],
        download_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Loads decoded Cloud Firestore research_sessions documents, extracts single and chunked
        Base64 ZIP bundles, verifies chunk completeness and SHA-256 digests, and optionally
        persists downloaded artifacts to download_dir.
        """
        if download_dir:
            os.makedirs(download_dir, exist_ok=True)

        chunk_groups: Dict[str, List[Tuple[int, int, Dict[str, Any]]]] = defaultdict(list)
        loaded_docs = 0
        extracted_zips = 0

        for raw_doc in documents:
            doc = decode_firestore_document(raw_doc)
            loaded_docs += 1
            self.firebase_sessions.append(doc)
            metrics = doc.get("metrics")
            if not isinstance(metrics, dict):
                continue

            if self.firebase_metrics is None or metrics.get("bundleChunkIndex", 1) == 1:
                self.firebase_metrics = metrics

            if download_dir:
                doc_id = doc.get("_documentId") or f"{doc.get('sessionId', 'session')}_{doc.get('timestamp', loaded_docs)}"
                out_json = os.path.join(download_dir, f"{doc_id}.json")
                with open(out_json, "w", encoding="utf-8") as jf:
                    json.dump(doc, jf, indent=2)

            b64 = metrics.get("bundleZipBase64")
            if not b64 or b64 in ("OMITTED_EXCEEDS_600KB", "EMPTY"):
                continue

            group_id = str(metrics.get("bundleGroupId") or doc.get("sessionId") or f"doc_{loaded_docs}")
            chunk_idx = int(metrics.get("bundleChunkIndex") or 1)
            total_chunks = int(metrics.get("bundleTotalChunks") or 1)
            chunk_groups[group_id].append((chunk_idx, total_chunks, doc))

        incomplete_groups: List[str] = []
        for group_id, parts in chunk_groups.items():
            parts.sort(key=lambda item: item[0])
            expected_total = max(p[1] for p in parts)
            seen_indices = {p[0] for p in parts}
            if len(seen_indices) < expected_total:
                msg = f"Incomplete chunked bundle '{group_id}': got {len(seen_indices)}/{expected_total} chunks"
                incomplete_groups.append(f"{group_id} ({len(seen_indices)}/{expected_total})")
                self.integrity_errors.append(msg)

            for chunk_idx, total_chunks, doc in parts:
                b64 = doc["metrics"]["bundleZipBase64"]
                zip_bytes = base64.b64decode(b64)
                expected_zip_sha = doc["metrics"].get("bundleSha256") or doc["metrics"].get("sha256")
                if expected_zip_sha:
                    actual_zip_sha = hashlib.sha256(zip_bytes).hexdigest()
                    if actual_zip_sha.lower() != str(expected_zip_sha).lower():
                        err = f"bundle '{group_id}' chunk {chunk_idx}: expected {expected_zip_sha}, got {actual_zip_sha}"
                        self.checksum_failures.append(err)
                        self.integrity_errors.append(f"SHA-256 mismatch for {err}")
                if download_dir:
                    zip_name = (
                        f"pqchat_research_{group_id}.zip"
                        if total_chunks == 1
                        else f"pqchat_research_{group_id}_part{chunk_idx:03d}_of_{total_chunks:03d}.zip"
                    )
                    with open(os.path.join(download_dir, zip_name), "wb") as zf_out:
                        zf_out.write(zip_bytes)
                self._load_from_zip_bytes(zip_bytes)
                extracted_zips += 1

        return {
            "documents_loaded": loaded_docs,
            "zip_bundles_extracted": extracted_zips,
            "chunk_groups": len(chunk_groups),
            "incomplete_groups": incomplete_groups,
        }

    def _load_from_zip(self, zip_path: str):
        """Opens a plain or AES-encrypted ZIP archive and ingests its telemetry entries."""
        with zipfile.ZipFile(zip_path, "r") as z:
            if not any(entry.flag_bits & 1 for entry in z.infolist()):
                self._ingest_zipfile(z)
                return
        if self.password_provider is None:
            raise LocalArchiveError("An archive password is required")
        try:
            import pyzipper
        except ImportError as error:
            raise LocalArchiveError("Install scripts/requirements-research.txt to read AES ZIP files") from error
        try:
            with pyzipper.AESZipFile(zip_path) as encrypted:
                encrypted.setpassword(self.password_provider(zip_path))
                self._ingest_zipfile(encrypted)
        except Exception as error:
            raise LocalArchiveError(f"Could not open encrypted archive {zip_path}. Check its password and integrity.") from error

    def _load_from_zip_bytes(self, zip_bytes: bytes):
        """Loads and ingests telemetry entries from an in-memory ZIP byte buffer."""
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as z:
            self._ingest_zipfile(z)

    def _ingest_zipfile(self, z: zipfile.ZipFile):
        """Verifies manifest checksums inside an open ZIP archive and parses its contained files."""
        names = z.namelist()
        raw_map: Dict[str, bytes] = {}
        for name in names:
            raw_map[name] = z.read(name)

        # Verify chunk_manifest.json checksums and structure if present
        chunk_session_id: Optional[str] = None
        if "chunk_manifest.json" in raw_map:
            try:
                cm = json.loads(raw_map["chunk_manifest.json"].decode("utf-8"))
                if not isinstance(cm, dict):
                    raise ValueError("chunk_manifest.json root must be a JSON object")
                self.chunk_manifests.append(cm)
                chunk_session_id = cm.get("sessionId") or cm.get("session_id")
                entry_checksums = cm.get("entryChecksums")
                if isinstance(entry_checksums, dict):
                    for entry_name, expected_sha in entry_checksums.items():
                        if entry_name not in raw_map:
                            err = f"chunk_manifest.json references missing entry '{entry_name}'"
                            self.integrity_errors.append(err)
                            continue
                        if expected_sha:
                            actual = hashlib.sha256(raw_map[entry_name]).hexdigest()
                            if actual.lower() != str(expected_sha).lower():
                                err = f"{entry_name}: expected {expected_sha}, got {actual}"
                                self.checksum_failures.append(err)
                                self.integrity_errors.append(f"SHA-256 mismatch for {err}")
            except Exception as exc:
                self.integrity_errors.append(f"Invalid chunk_manifest.json: {exc}")

        if "session_manifest.json" in raw_map:
            try:
                sm = json.loads(raw_map["session_manifest.json"].decode("utf-8"))
                if not isinstance(sm, dict):
                    raise ValueError("session_manifest.json root must be a JSON object")
                sm_session_id = sm.get("sessionId") or sm.get("session_id")
                if chunk_session_id and sm_session_id and str(chunk_session_id) != str(sm_session_id):
                    self.integrity_errors.append(
                        f"Manifest sessionId mismatch: chunk_manifest={chunk_session_id}, session_manifest={sm_session_id}"
                    )
                sm_checksums = sm.get("entryChecksums") or sm.get("fileChecksums") or sm.get("checksums")
                if isinstance(sm_checksums, dict):
                    for entry_name, expected_sha in sm_checksums.items():
                        if entry_name not in raw_map:
                            self.integrity_errors.append(
                                f"session_manifest.json references missing entry '{entry_name}'"
                            )
                            continue
                        if expected_sha:
                            actual = hashlib.sha256(raw_map[entry_name]).hexdigest()
                            if actual.lower() != str(expected_sha).lower():
                                err = f"{entry_name}: expected {expected_sha}, got {actual}"
                                self.checksum_failures.append(err)
                                self.integrity_errors.append(f"SHA-256 mismatch for {err}")
            except Exception as exc:
                self.integrity_errors.append(f"Invalid session_manifest.json: {exc}")

        for name, data_bytes in raw_map.items():
            self._raw_file_hashes[os.path.basename(name)] = hashlib.sha256(data_bytes).hexdigest()
            if name == "chunk_manifest.json":
                continue
            content = data_bytes.decode("utf-8", errors="replace")
            self._parse_file_content(name, content)

    def _ingest_json_object(self, filename: str, data: Any) -> bool:
        """Ingests structured offline telemetry JSON objects such as libp2p correlation logs and retention stats."""
        if not isinstance(data, dict):
            return False
        handled = False
        if "correlationLogs" in data and isinstance(data["correlationLogs"], list):
            for entry in data["correlationLogs"]:
                if isinstance(entry, dict):
                    self._append_unique(
                        "libp2p_correlation_logs",
                        self.libp2p_correlation_logs,
                        entry,
                        ("eventId", "event_id"),
                    )
                    self._append_unique(
                        "transport_benchmarks",
                        self.transport_benchmarks,
                        entry,
                        ("eventId", "event_id"),
                    )
            handled = True
        if "dhtRetentionAndConvergence" in data:
            self.dht_retention_stats_reports.append(data)
            handled = True
        return handled

    def _load_from_json_file(self, json_path: str):
        """Loads telemetry, Firestore documents, or a session manifest from a local JSON file."""
        with open(json_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        try:
            data = json.loads(content)
            if self._ingest_json_object(os.path.basename(json_path), data):
                return
            if isinstance(data, dict) and "documents" in data and isinstance(data["documents"], list):
                self.load_from_firestore_documents(data["documents"])
                return
            if isinstance(data, list):
                self.load_from_firestore_documents(data)
                return
            if isinstance(data, dict) and "fields" in data:
                self.load_from_firestore_documents([data])
                return
            if isinstance(data, dict) and "metrics" in data:
                self.load_from_firestore_documents([data])
                return
            if isinstance(data, dict) and "sessionId" in data and "totalEvents" in data:
                self.manifest = data
                self.manifests.append(data)
        except Exception as e:
            print(f"Warning: could not parse json file {json_path}: {e}", file=sys.stderr)

    def _load_from_dir(self, dir_path: str):
        """Recursively walks dir_path and ingests all .zip, .json, and .csv telemetry files."""
        for root, _, files in os.walk(dir_path):
            for file in sorted(files):
                file_path = os.path.join(root, file)
                try:
                    if file.endswith(".zip"):
                        self._load_from_zip(file_path)
                    elif file.endswith(".json"):
                        self._load_from_json_file(file_path)
                    elif file.endswith(".csv"):
                        with open(file_path, "rb") as fb:
                            raw_bytes = fb.read()
                        self._raw_file_hashes[file] = hashlib.sha256(raw_bytes).hexdigest()
                        self._parse_file_content(file, raw_bytes.decode("utf-8", errors="replace"))
                except LocalArchiveError:
                    raise
                except Exception as e:
                    print(f"Warning: could not read {file_path}: {e}", file=sys.stderr)

    def _append_unique(self, table_name: str, target_list: List[Dict[str, Any]], row: Dict[str, Any], key_fields: Tuple[str, ...]):
        """Appends row to target_list if its derived deduplication key has not been seen for table_name."""
        key_parts = []
        for k in key_fields:
            v = row.get(k)
            if v is not None and v != "":
                key_parts.append(str(v))
                break
        if not key_parts:
            key_str = json.dumps(row, sort_keys=True)
        else:
            key_str = "|".join(key_parts)
        if key_str not in self._seen_keys[table_name]:
            self._seen_keys[table_name].add(key_str)
            target_list.append(row)

    def validate_integrity(self) -> None:
        """
        Validates manifest consistency and SHA-256 checksums across all loaded files.
        Raises DatasetIntegrityError on any checksum mismatch or manifest inconsistency.
        """
        errors = list(self.integrity_errors)
        if self.checksum_failures:
            for fail in self.checksum_failures:
                msg = f"SHA-256 verification failure: {fail}"
                if msg not in errors:
                    errors.append(msg)

        for m in self.manifests:
            if not isinstance(m, dict):
                errors.append("Malformed session manifest: expected JSON object")
                continue
            # Check file checksums declared in standalone session_manifest.json loaded from directory
            file_checksums = m.get("entryChecksums") or m.get("fileChecksums") or m.get("checksums")
            if isinstance(file_checksums, dict):
                for entry_name, expected_sha in file_checksums.items():
                    base = os.path.basename(entry_name)
                    if base not in self._raw_file_hashes:
                        msg = f"Manifest references missing file '{entry_name}'"
                        if msg not in errors:
                            errors.append(msg)
                    elif expected_sha and self._raw_file_hashes[base].lower() != str(expected_sha).lower():
                        msg = (
                            f"SHA-256 mismatch for '{entry_name}': "
                            f"expected {expected_sha}, got {self._raw_file_hashes[base]}"
                        )
                        if msg not in errors:
                            errors.append(msg)

            # Check declared event counts if a single manifest covers the dataset
            if len(self.manifests) == 1:
                if "packetEventsCount" in m and m["packetEventsCount"] is not None:
                    expected_pkts = _safe_int(m["packetEventsCount"], -1)
                    if expected_pkts >= 0 and len(self.packet_events) != expected_pkts:
                        errors.append(
                            f"Manifest packetEventsCount mismatch: expected {expected_pkts}, got {len(self.packet_events)}"
                        )
                if "totalEvents" in m and m["totalEvents"] is not None:
                    expected_total = _safe_int(m["totalEvents"], -1)
                    actual_total = (
                        len(self.packet_events)
                        + len(self.ttl_samples)
                        + len(self.group_events)
                        + len(self.traffic_intervals)
                        + len(self.kademlia_convergence)
                        + len(self.adversarial_events)
                    )
                    if expected_total >= 0 and actual_total != expected_total:
                        errors.append(
                            f"Manifest totalEvents mismatch: expected {expected_total}, got {actual_total}"
                        )

        if errors:
            raise DatasetIntegrityError("; ".join(errors))

    def _parse_file_content(self, filename: str, content: str):
        """Dispatches decoded JSON or CSV file content into the corresponding dataset table."""
        if filename == "session_manifest.json":
            try:
                m = json.loads(content)
                if not isinstance(m, dict):
                    self.integrity_errors.append("session_manifest.json must be a JSON object")
                else:
                    self.manifest = m
                    self.manifests.append(m)
            except Exception as exc:
                self.integrity_errors.append(f"Invalid session_manifest.json: {exc}")
            return

        if filename.endswith(".json"):
            try:
                data = json.loads(content)
                self._ingest_json_object(filename, data)
            except Exception as exc:
                self.integrity_errors.append(f"Invalid JSON file {filename}: {exc}")
            return

        lines = content.strip().splitlines()
        if not lines:
            return
        reader = csv.DictReader(lines)

        if "traffic_intervals" in filename:
            for row in reader:
                self._append_unique("traffic_intervals", self.traffic_intervals, row, ("event_id", "eventId"))
        elif "kademlia_convergence" in filename:
            for row in reader:
                self._append_unique("kademlia_convergence", self.kademlia_convergence, row, ("event_id", "eventId"))
        elif "adversarial_events" in filename:
            for row in reader:
                self._append_unique("adversarial_events", self.adversarial_events, row, ("event_id", "eventId"))
        elif "packet_events" in filename:
            for row in reader:
                self._append_unique("packet_events", self.packet_events, row, ("event_id", "eventId"))
        elif "ttl_samples" in filename:
            for row in reader:
                self._append_unique("ttl_samples", self.ttl_samples, row, ("sample_id", "sampleId"))
        elif "group_events" in filename:
            for row in reader:
                self._append_unique("group_events", self.group_events, row, ("event_id", "eventId"))
        elif "republish_analysis" in filename:
            for row in reader:
                key = f"{row.get('session_id', '')}|{row.get('message_prefix', '')}|{row.get('initial_sent_epoch_ms', '')}"
                if key not in self._seen_keys["republish_analysis"]:
                    self._seen_keys["republish_analysis"].add(key)
                    self.republish_summaries.append(row)
        elif "resource_profile" in filename:
            for row in reader:
                key = f"{row.get('session_label', '')}|{row.get('timestamp_epoch_ms', '')}|{row.get('sample_index', '')}"
                if key not in self._seen_keys["resource_profile"]:
                    self._seen_keys["resource_profile"].add(key)
                    self.resource_samples.append(row)
        elif "metrics_dht_loopback_measured" in filename or "loopback_all" in filename:
            for idx, row in enumerate(reader):
                key = (
                    f"{row.get('data_source', '')}|{row.get('network_environment', '')}|"
                    f"{row.get('timestamp_epoch_ms', '')}|{row.get('measurement_id') or row.get('iteration') or idx}"
                )
                if key not in self._seen_keys["loopback_rows"]:
                    self._seen_keys["loopback_rows"].add(key)
                    self.loopback_rows.append(row)
        elif "retention_measured" in filename or "metrics_dht_retention_measured" in filename:
            for idx, row in enumerate(reader):
                key = (
                    f"{row.get('horizon_hours') or row.get('retention_hours', '')}|"
                    f"{row.get('republish_enabled', '')}|{row.get('data_source', '')}|{idx if 'measurement_id' in row else ''}"
                )
                if key not in self._seen_keys["retention_summary_rows"]:
                    self._seen_keys["retention_summary_rows"].add(key)
                    self.retention_summary_rows.append(row)
        elif "metrics_testbed_correlation" in filename:
            for idx, row in enumerate(reader):
                key = (
                    f"{row.get('posture', '')}|{row.get('trial_id') or row.get('seed') or row.get('run_id') or idx}|"
                    f"{row.get('top1_accuracy', '')}|{row.get('entropy_ratio', '')}"
                )
                if key not in self._seen_keys["testbed_correlation_rows"]:
                    self._seen_keys["testbed_correlation_rows"].add(key)
                    self.testbed_correlation_rows.append(row)
        elif "adversarial_simulation_results" in filename:
            for idx, row in enumerate(reader):
                key = f"{row.get('metric_category', '')}|{row.get('attack_parameter', '')}|{row.get('value', idx)}"
                if key not in self._seen_keys["adversarial_sim_rows"]:
                    self._seen_keys["adversarial_sim_rows"].add(key)
                    self.adversarial_sim_rows.append(row)
        elif "dual_stack_benchmark" in filename:
            for idx, row in enumerate(reader):
                if row.get("backend") and row.get("optimal_republish_min") is not None:
                    key = f"{row.get('backend', '')}|{row.get('environment', '')}|{row.get('total_ops', idx)}"
                    if key not in self._seen_keys["dual_stack_summary_rows"]:
                        self._seen_keys["dual_stack_summary_rows"].add(key)
                        self.dual_stack_summary_rows.append(row)
                elif row.get("event_id") or row.get("eventId"):
                    self._append_unique("transport_benchmarks", self.transport_benchmarks, row, ("event_id", "eventId"))
        elif "transport_benchmark" in filename or "transport_comparison" in filename or "dual_stack" in filename:
            for idx, row in enumerate(reader):
                if row.get("event_id") or row.get("eventId"):
                    self._append_unique("transport_benchmarks", self.transport_benchmarks, row, ("event_id", "eventId"))
                else:
                    key = f"{row.get('transportBackend') or row.get('transport_backend', '')}|{row.get('operation', '')}|{row.get('timestampEpochMs') or row.get('timestamp_epoch_ms') or idx}"
                    if key not in self._seen_keys["transport_benchmarks"]:
                        self._seen_keys["transport_benchmarks"].add(key)
                        self.transport_benchmarks.append(row)
        elif "transport_republish_calibration" in filename:
            for idx, row in enumerate(reader):
                key = (
                    f"{row.get('session_id') or row.get('sessionId', '')}|"
                    f"{row.get('target_prefix') or row.get('targetPrefix', '')}|"
                    f"{row.get('transport_backend') or row.get('transportBackend', '')}|"
                    f"{row.get('initial_sent_epoch_ms') or row.get('initialSentEpochMs', idx)}"
                )
                if key not in self._seen_keys["transport_republish_calibrations"]:
                    self._seen_keys["transport_republish_calibrations"].add(key)
                    self.transport_republish_calibrations.append(row)
        elif "republish_observations" in filename:
            for idx, row in enumerate(reader):
                key = (
                    f"{row.get('trial_id', idx)}|{row.get('block_id', '')}|"
                    f"{row.get('profile', '')}|{row.get('offline_hours', '')}"
                )
                if key not in self._seen_keys["republish_observations"]:
                    self._seen_keys["republish_observations"].add(key)
                    self.republish_observations.append(row)
        elif "metrics_threat_sim" in filename:
            for idx, row in enumerate(reader):
                key = f"{row.get('data_source', '')}|{row.get('posture_name', idx)}"
                if key not in self._seen_keys["threat_sim_rows"]:
                    self._seen_keys["threat_sim_rows"].add(key)
                    self.threat_sim_rows.append(row)
        elif "blinded_private_dht_experiment" in filename:
            for idx, row in enumerate(reader):
                key = f"{row.get('regime', '')}|{row.get('policy', '')}|{row.get('perspective', '')}|{row.get('task', idx)}"
                if key not in self._seen_keys["blinded_experiment_rows"]:
                    self._seen_keys["blinded_experiment_rows"].add(key)
                    self.blinded_experiment_rows.append(row)
        elif "master" in filename:
            for row in reader:
                rec_type = row.get("record_type", "")
                if rec_type == "PACKET_EVENT":
                    self._append_unique("packet_events", self.packet_events, row, ("record_id", "event_id"))
                elif rec_type in ("TTL_SAMPLE", "TTL_PROBE"):
                    self._append_unique("ttl_samples", self.ttl_samples, row, ("record_id", "sample_id"))
                elif rec_type == "GROUP_EVENT":
                    self._append_unique("group_events", self.group_events, row, ("record_id", "event_id"))
                elif rec_type == "TRANSPORT_BENCHMARK":
                    meta = row.get("error_or_status") or ""
                    parsed_row = dict(row)
                    for part in meta.split(";"):
                        if "=" in part:
                            mk, mv = part.split("=", 1)
                            if mk == "backend":
                                parsed_row["transport_backend"] = mv
                            elif mk == "direct":
                                parsed_row["used_direct_stream"] = mv
                            elif mk == "pktType":
                                parsed_row["packet_type"] = mv
                            elif mk == "chunks":
                                parsed_row["chunk_count"] = mv
                    parsed_row.setdefault("operation", row.get("packet_role", ""))
                    self._append_unique("transport_benchmarks", self.transport_benchmarks, parsed_row, ("record_id", "event_id"))


class ResearchAnalyzer:
    """Computes Master's Thesis empirical metrics, 95% CIs, booktabs LaTeX tables, and PDF/PNG plots."""

    def __init__(self, dataset: ResearchDataset, output_dir: str):
        """Initializes the analyzer with a loaded dataset and ensures output_dir exists."""
        #: Loaded telemetry dataset to analyze.
        self.dataset = dataset
        #: Output directory path for generated metrics JSON, LaTeX tables, and figures.
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def analyze_traffic_shaping(self) -> Dict[str, Any]:
        """
        Analyzes inter-packet intervals separately per (session_id, device_id, lambda_epoch, observation_type),
        strictly separating SCHEDULED_TICK, PUT_EMISSION, and KRPC_DATAGRAM layers.

        Computes Lilliefors-calibrated KS goodness-of-fit for sample-estimated lambda,
        Anderson-Darling, D_KL, session-level cluster bootstrap 95% CIs, jitter, and entropies.
        """
        role_counts: Dict[str, int] = defaultdict(int)
        configured_lambdas: List[float] = []
        prefixes: List[str] = []

        # Map (session_id, device_id, lambda_epoch, observation_type) -> list of timestamps (ms)
        timestamps_by_stratum: Dict[Tuple[str, str, str, str], List[int]] = defaultdict(list)
        # Map (session_id, device_id, lambda_epoch, observation_type) -> list of direct interval durations (sec)
        direct_intervals_by_stratum: Dict[Tuple[str, str, str, str], List[float]] = defaultdict(list)
        # Map (session_id, device_id, lambda_epoch, observation_type) -> set of traffic_interval timestamps (ms)
        direct_timestamps_by_stratum: Dict[Tuple[str, str, str, str], Set[int]] = defaultdict(set)
        # Map (session_id, device_id) -> set of all traffic_interval timestamps (ms) to deduplicate fallback lambda epochs
        direct_timestamps_by_session_dev: Dict[Tuple[str, str], Set[int]] = defaultdict(set)

        def _extract_stratum(row: Dict[str, Any], obs_type: str) -> Tuple[str, str, str, str]:
            sid = str(
                row.get("session_id")
                or row.get("sessionId")
                or row.get("session_label")
                or "default_session"
            ).strip()
            did = str(
                row.get("device_id")
                or row.get("deviceId")
                or row.get("device_hash")
                or row.get("deviceHash")
                or "default_device"
            ).strip()
            raw_epoch = row.get("lambda_epoch") or row.get("lambdaEpoch")
            lam = _safe_float(row.get("poissonLambda") or row.get("poisson_lambda"), 0.0)
            if raw_epoch not in (None, ""):
                lam_epoch = str(raw_epoch).strip()
            elif lam > 0.0:
                lam_epoch = f"lambda_{lam:.6g}"
            else:
                lam_epoch = "lambda_default"
            return (sid, did, lam_epoch, obs_type)

        for p in self.dataset.packet_events:
            obs_type = classify_observation_type(p)
            if obs_type is None:
                continue
            role = (p.get("role") or p.get("packet_role") or obs_type).strip()
            role_counts[role] += 1
            ts = _safe_int(p.get("timestampEpochMs") or p.get("timestamp_epoch_ms"), -1)
            lam = _safe_float(p.get("poissonLambda") or p.get("poisson_lambda"), 0.0)
            if lam > 0.0:
                configured_lambdas.append(lam)
            prefix = p.get("targetPrefix") or p.get("target_prefix") or ""
            if prefix:
                prefixes.append(prefix)
            if ts >= 0:
                key = _extract_stratum(p, obs_type)
                timestamps_by_stratum[key].append(ts)

        jitters: List[float] = []
        sched_intervals: List[float] = []
        act_intervals: List[float] = []
        jitter_by_state: Dict[str, List[float]] = defaultdict(list)
        for ti in self.dataset.traffic_intervals:
            j = _safe_float(ti.get("wakeUpJitterMs") or ti.get("wake_up_jitter_ms"), -1.0)
            s = _safe_float(ti.get("scheduledDelayMs") or ti.get("scheduled_delay_ms"), -1.0)
            a = _safe_float(ti.get("actualDelayMs") or ti.get("actual_delay_ms"), -1.0)
            st = ti.get("pollingState") or ti.get("polling_state") or "UNKNOWN"
            lam = _safe_float(ti.get("poissonLambda") or ti.get("poisson_lambda"), 0.0)
            if lam > 0.0:
                configured_lambdas.append(lam)
            if j >= 0.0:
                jitters.append(j)
                jitter_by_state[st].append(j)
            if s >= 0.0:
                sched_intervals.append(s)
                direct_intervals_by_stratum[_extract_stratum(ti, "SCHEDULED_TICK")].append(s / 1000.0)
            if a >= 0.0:
                act_intervals.append(a)
                ti_key = _extract_stratum(ti, "PUT_EMISSION")
                direct_intervals_by_stratum[ti_key].append(a / 1000.0)
                ti_ts = _safe_int(ti.get("timestampEpochMs") or ti.get("timestamp_epoch_ms"), -1)
                if ti_ts >= 0:
                    direct_timestamps_by_stratum[ti_key].add(ti_ts)
                    direct_timestamps_by_session_dev[(ti_key[0], ti_key[1])].add(ti_ts)

        # Compute within-stratum intervals ONLY (never crossing session, device, lambda epoch, or layer)
        intervals_by_stratum: Dict[Tuple[str, str, str, str], List[float]] = {}
        all_strata_keys = sorted(set(timestamps_by_stratum.keys()) | set(direct_intervals_by_stratum.keys()))
        for key in all_strata_keys:
            sid, did, _, obs_type = key
            ts_list = sorted(timestamps_by_stratum.get(key, []))
            # If traffic_intervals already recorded direct actual_delay_ms for the exact same
            # (session, device) emission timestamps under a different/default lambda_epoch,
            # avoid double-counting those identical emissions across two PUT_EMISSION strata.
            if (
                obs_type == "PUT_EMISSION"
                and ts_list
                and key not in direct_intervals_by_stratum
                and (sid, did) in direct_timestamps_by_session_dev
            ):
                ti_ts_set = direct_timestamps_by_session_dev[(sid, did)]
                if ti_ts_set and set(ts_list).issubset(ti_ts_set):
                    continue
            if len(ts_list) >= 2:
                stratum_dts = [
                    float(ts_list[i] - ts_list[i - 1]) / 1000.0
                    for i in range(1, len(ts_list))
                    if ts_list[i] >= ts_list[i - 1]
                ]
            else:
                stratum_dts = []
            if not stratum_dts and key in direct_intervals_by_stratum:
                stratum_dts = list(direct_intervals_by_stratum[key])
            intervals_by_stratum[key] = stratum_dts

        def _summarize_layer(obs_type: str) -> Dict[str, Any]:
            layer_intervals: List[float] = []
            session_map: Dict[str, List[float]] = defaultdict(list)
            strata_entries: List[Dict[str, Any]] = []
            for key, dts in intervals_by_stratum.items():
                if key[3] != obs_type:
                    continue
                sid, did, lam_ep, _ = key
                layer_intervals.extend(dts)
                session_map[sid].extend(dts)
                s_mean, s_var, s_cv, s_ks_d, s_ks_p = compute_ks_exponential(dts)
                strata_entries.append(
                    {
                        "session_id": sid,
                        "device_id": did,
                        "lambda_epoch": lam_ep,
                        "observation_type": obs_type,
                        "sample_count": len(dts),
                        "mean_interval_sec": s_mean,
                        "variance_interval_sec": s_var,
                        "cv": s_cv,
                        "kolmogorov_smirnov_d": s_ks_d,
                        "kolmogorov_smirnov_p_value": s_ks_p,
                    }
                )
            mean_s, var_s, cv_s, ks_d_s, ks_p_s = compute_ks_exponential(layer_intervals)
            ad_a2_s, ad_a2_star_s, ad_p_s = compute_anderson_darling_exponential(layer_intervals)
            kl_s = compute_kl_divergence_exponential(layer_intervals)
            boot_ci = compute_session_bootstrap_ci95(session_map)
            return {
                "observation_type": obs_type,
                "sample_intervals_count": len(layer_intervals),
                "strata_count": len(strata_entries),
                "mean_interval_sec": mean_s,
                "variance_interval_sec": var_s,
                "cv": cv_s,
                "kolmogorov_smirnov_d": ks_d_s,
                "kolmogorov_smirnov_p_value": ks_p_s,
                "ks_calibrated_for_estimated_lambda": True,
                "kl_divergence_nats": kl_s,
                "anderson_darling_a2": ad_a2_s,
                "anderson_darling_a2_star": ad_a2_star_s,
                "anderson_darling_p_value": ad_p_s,
                "session_bootstrap_ci95": boot_ci,
                "strata": strata_entries,
                "intervals_sec": layer_intervals,
            }

        by_observation_type = {obs: _summarize_layer(obs) for obs in OBSERVATION_TYPES}
        by_stratum = [
            entry
            for obs in OBSERVATION_TYPES
            for entry in by_observation_type[obs]["strata"]
        ]

        # Primary layer for top-level Poisson summary: PUT_EMISSION -> SCHEDULED_TICK -> KRPC_DATAGRAM
        primary_obs = "PUT_EMISSION"
        if by_observation_type["PUT_EMISSION"]["sample_intervals_count"] == 0:
            if by_observation_type["SCHEDULED_TICK"]["sample_intervals_count"] > 0:
                primary_obs = "SCHEDULED_TICK"
            elif by_observation_type["KRPC_DATAGRAM"]["sample_intervals_count"] > 0:
                primary_obs = "KRPC_DATAGRAM"

        primary = by_observation_type[primary_obs]
        intervals_sec = list(primary["intervals_sec"])
        mean_sec = primary["mean_interval_sec"]
        var_sec = primary["variance_interval_sec"]
        cv = primary["cv"]
        ks_d = primary["kolmogorov_smirnov_d"]
        ks_p = primary["kolmogorov_smirnov_p_value"]
        interval_ci = compute_mean_ci95(intervals_sec)
        session_boot_ci = primary["session_bootstrap_ci95"]

        avg_cfg_lambda = (sum(configured_lambdas) / len(configured_lambdas)) if configured_lambdas else None
        kl_nats = primary["kl_divergence_nats"]
        kl_cfg_nats = (
            compute_kl_divergence_exponential(intervals_sec, reference_lambda=avg_cfg_lambda)
            if avg_cfg_lambda is not None and intervals_sec
            else kl_nats
        )
        ad_a2 = primary["anderson_darling_a2"]
        ad_a2_star = primary["anderson_darling_a2_star"]
        ad_p = primary["anderson_darling_p_value"]

        total_out = sum(role_counts.values())
        mix_pct = {
            role: (count / total_out * 100.0) if total_out > 0 else 0.0
            for role, count in role_counts.items()
        }
        role_entropy = compute_shannon_entropy_from_counts(role_counts, total_out)

        entropy_bits, entropy_norm = compute_shannon_entropy_prefixes(prefixes)
        nibble_bits, nibble_norm = compute_shannon_entropy_nibbles(prefixes)
        unique_prefixes = len(set(prefixes))
        unique_ratio = (unique_prefixes / len(prefixes)) if prefixes else 0.0

        return {
            "primary_observation_type": primary_obs,
            "total_outbound": total_out,
            "sample_intervals_count": len(intervals_sec),
            "mean_interval_sec": mean_sec,
            "interval_ci95": interval_ci,
            "session_bootstrap_ci95": session_boot_ci,
            "variance_interval_sec": var_sec,
            "cv": cv,
            "kolmogorov_smirnov_d": ks_d,
            "kolmogorov_smirnov_p_value": ks_p,
            "ks_calibrated_for_estimated_lambda": True,
            "hypothesis_test_ks": run_ks_exponential_hypothesis_test(
                intervals_sec,
                reference_lambda=avg_cfg_lambda,
            ),
            "kl_divergence_nats": kl_nats,
            "kl_divergence_configured_nats": kl_cfg_nats,
            "anderson_darling_a2": ad_a2,
            "anderson_darling_a2_star": ad_a2_star,
            "anderson_darling_p_value": ad_p,
            "by_observation_type": {
                obs: {k: v for k, v in data.items() if k != "intervals_sec"}
                for obs, data in by_observation_type.items()
            },
            "by_stratum": by_stratum,
            "wake_up_jitter": compute_percentiles(jitters),
            "jitter_by_state": {st: compute_percentiles(j_list) for st, j_list in jitter_by_state.items()},
            "scheduled_vs_actual": {
                "avg_scheduled_ms": (sum(sched_intervals) / len(sched_intervals)) if sched_intervals else 0.0,
                "avg_actual_ms": (sum(act_intervals) / len(act_intervals)) if act_intervals else (mean_sec * 1000.0),
            },
            "role_counts": dict(role_counts),
            "role_entropy_bits": role_entropy,
            "mix_percentage": mix_pct,
            "entropy_bits": entropy_bits,
            "entropy_normalized_pct": entropy_norm,
            "nibble_entropy_bits": nibble_bits,
            "nibble_entropy_normalized_pct": nibble_norm,
            "unique_target_prefixes": unique_prefixes,
            "target_unique_ratio": unique_ratio,
            "intervals_sec": intervals_sec,
            "jitters_ms": jitters,
        }

    def analyze_kademlia_convergence(self) -> Dict[str, Any]:
        """Analyzes Put/Get latency percentiles with 95% CIs, timeout rates, pre-warming, and /24 subnet entropy."""
        puts: List[float] = []
        gets: List[float] = []
        nodes_queried: List[float] = []
        timeouts_count = 0
        total_ops = 0
        pre_warming_hits = 0
        pre_warming_total = 0
        fast_term_count = 0
        subnets_24: Dict[str, int] = defaultdict(int)

        for c in self.dataset.kademlia_convergence:
            op = (c.get("operation") or "").upper()
            rtt = _safe_float(c.get("rttMs") or c.get("rtt_ms"), 0.0)
            nq = _safe_int(c.get("nodesQueried") or c.get("nodes_queried"), 0)
            to = _safe_int(c.get("timeouts"), 0)
            pw = _parse_bool(c.get("preWarmingHit") or c.get("pre_warming_hit"), False)
            ft = _parse_bool(c.get("fastTerminated") or c.get("fast_terminated"), False)
            subnet_count = _safe_int(c.get("uniqueSubnets24Count") or c.get("unique_subnets_24_count"), 1)

            total_ops += 1
            if op == "PUT" and rtt > 0:
                puts.append(rtt)
            elif op in ("GET", "LOOKUP", "PROBE") and rtt > 0:
                gets.append(rtt)

            if nq > 0:
                nodes_queried.append(float(nq))
            timeouts_count += to
            pre_warming_total += 1
            if pw:
                pre_warming_hits += 1
            if ft:
                fast_term_count += 1
            prefix = c.get("targetPrefix") or c.get("target_prefix") or ""
            if prefix:
                subnets_24[prefix[:4]] += max(1, subnet_count)

        total_subnet_samples = sum(subnets_24.values())
        if total_ops == 0 and self.dataset.loopback_rows:
            for row in self.dataset.loopback_rows:
                if str(row.get("data_source", "MEASURED")).upper() != "MEASURED":
                    continue
                total_ops += 1
                put_rtt = _safe_float(row.get("rtt_put_ms"), 0.0)
                get_rtt = _safe_float(row.get("rtt_get_ms"), 0.0)
                if put_rtt > 0.0:
                    puts.append(put_rtt)
                if get_rtt > 0.0:
                    gets.append(get_rtt)
                nq = _safe_int(row.get("nodes_queried"), 0)
                if nq > 0:
                    nodes_queried.append(float(nq))
                err = str(row.get("error_code") or "NONE").upper()
                if not _parse_bool(row.get("delivery_success"), True) or "TIMEOUT" in err:
                    timeouts_count += 1

        subnet_entropy = compute_shannon_entropy_from_counts(subnets_24, total_subnet_samples)
        prewarm_ci = compute_wilson_ci95(pre_warming_hits, pre_warming_total)
        fast_ci = compute_wilson_ci95(fast_term_count, total_ops)

        return {
            "total_ops": total_ops,
            "put_latency": compute_percentiles(puts),
            "get_latency": compute_percentiles(gets),
            "nodes_queried": compute_percentiles(nodes_queried),
            "krpc_timeout_rate_pct": (timeouts_count / total_ops * 100.0) if total_ops > 0 else 0.0,
            "pre_warming_hit_rate_pct": prewarm_ci["rate"] * 100.0,
            "pre_warming_ci95": prewarm_ci,
            "fast_termination_savings_pct": fast_ci["rate"] * 100.0,
            "fast_termination_ci95": fast_ci,
            "subnet_24_entropy_bits": subnet_entropy,
        }

    def analyze_adversarial_threats(self) -> Dict[str, Any]:
        """Analyzes anomaly counters and adversarial mitigation telemetry."""
        counts: Dict[str, int] = defaultdict(int)
        for a in self.dataset.adversarial_events:
            anomaly = a.get("anomalyType") or a.get("anomaly_type") or "UNKNOWN"
            counts[anomaly] += 1

        total = sum(counts.values())
        sim_mitigated = sum(
            1 for r in self.dataset.adversarial_sim_rows
            if _parse_bool(r.get("mitigated"), False)
        )
        return {
            "total_adversarial_events": total,
            "counts_by_anomaly": dict(counts),
            "bad_ed25519_signatures": counts.get("BAD_ED25519_SIG", 0) + counts.get("INVALID_SIGNATURE", 0),
            "bad_aead_tags": counts.get("BAD_AEAD_TAG", 0) + counts.get("AEAD_BAD_TAG", 0),
            "seq_rollback_attempts": counts.get("SEQ_ROLLBACK", 0) + counts.get("SEQUENCE_ROLLBACK", 0),
            "sliding_window_duplicates": counts.get("BITMAP_DUPLICATE", 0) + counts.get("REPLAY_ATTACK", 0),
            "prevented_tor_cold_start_leaks": counts.get("BLOCKED_TOR_LEAK", 0) + counts.get("TOR_COLD_START_LEAK", 0),
            "simulated_adversarial_mitigated_checks": sim_mitigated,
            "simulated_adversarial_total_checks": len(self.dataset.adversarial_sim_rows),
        }

    def analyze_network_rtt(self) -> Dict[str, Dict[str, float]]:
        """Analyzes RTT percentiles and 95% CIs partitioned by physical network environment."""
        by_network: Dict[str, List[float]] = defaultdict(list)
        for p in self.dataset.packet_events:
            net = p.get("networkType") or p.get("network_type") or "UNKNOWN"
            rtt = _safe_float(p.get("rttMs") or p.get("rtt_ms"), 0.0)
            if rtt > 0.0:
                by_network[net].append(rtt)

        if not by_network and self.dataset.loopback_rows:
            for row in self.dataset.loopback_rows:
                if row.get("data_source", "MEASURED").upper() != "MEASURED":
                    continue
                if not _parse_bool(row.get("delivery_success"), False):
                    continue
                net = row.get("network_environment") or "UNKNOWN"
                rtt = _safe_float(row.get("rtt_total_ms"), 0.0)
                if rtt > 0.0:
                    by_network[net].append(rtt)

        return {net: compute_percentiles(rtts) for net, rtts in by_network.items()}

    def analyze_transport_comparison(
        self,
        bep44_delivery_ms: Optional[List[float]] = None,
        libp2p_delivery_ms: Optional[List[float]] = None,
        bep44_retention_pct: Optional[List[float]] = None,
        libp2p_retention_pct: Optional[List[float]] = None,
        n_bootstrap: int = 2000,
        seed: int = 42,
    ) -> Dict[str, Any]:
        """
        Compares BitTorrent Mainline DHT (BEP-44) vs libp2p Kademlia on delivery latency
        and retention using the non-parametric Mann-Whitney U test and 95% Bootstrap CIs.
        """
        bep_del = list(bep44_delivery_ms) if bep44_delivery_ms is not None else []
        lib_del = list(libp2p_delivery_ms) if libp2p_delivery_ms is not None else []
        bep_ret = list(bep44_retention_pct) if bep44_retention_pct is not None else []
        lib_ret = list(libp2p_retention_pct) if libp2p_retention_pct is not None else []

        if (not bep_del or not lib_del) and self.dataset.transport_benchmarks:
            for row in self.dataset.transport_benchmarks:
                backend = str(row.get("transportBackend") or row.get("transport_backend") or "").upper()
                rtt = _safe_float(row.get("rttMs") or row.get("rtt_ms"), 0.0)
                succ = _parse_bool(row.get("success"), True)
                if rtt > 0.0 and succ:
                    if "MAINLINE" in backend or "BEP44" in backend or "BEP_44" in backend:
                        bep_del.append(rtt)
                    elif "LIBP2P" in backend:
                        lib_del.append(rtt)
                ret_v = row.get("retentionPct") or row.get("retention_pct") or row.get("survival_rate_percent")
                if ret_v not in (None, ""):
                    rv = _safe_float(ret_v, -1.0)
                    if rv >= 0.0:
                        if "MAINLINE" in backend or "BEP44" in backend or "BEP_44" in backend:
                            bep_ret.append(rv)
                        elif "LIBP2P" in backend:
                            lib_ret.append(rv)

        if not bep_del and self.dataset.loopback_rows:
            for row in self.dataset.loopback_rows:
                if row.get("data_source", "MEASURED").upper() == "MEASURED" and _parse_bool(row.get("delivery_success"), False):
                    rtt = _safe_float(row.get("rtt_total_ms"), 0.0)
                    if rtt > 0.0:
                        bep_del.append(rtt)

        del_mwu = compute_mann_whitney_u(bep_del, lib_del)
        del_bep_ci = compute_bootstrap_ci95(bep_del, n_bootstrap=n_bootstrap, seed=seed)
        del_lib_ci = compute_bootstrap_ci95(lib_del, n_bootstrap=n_bootstrap, seed=seed + 1)
        del_diff_ci = compute_bootstrap_diff_ci95(bep_del, lib_del, n_bootstrap=n_bootstrap, seed=seed + 2)

        ret_mwu = compute_mann_whitney_u(bep_ret, lib_ret)
        ret_bep_ci = compute_bootstrap_ci95(bep_ret, n_bootstrap=n_bootstrap, seed=seed + 3)
        ret_lib_ci = compute_bootstrap_ci95(lib_ret, n_bootstrap=n_bootstrap, seed=seed + 4)
        ret_diff_ci = compute_bootstrap_diff_ci95(bep_ret, lib_ret, n_bootstrap=n_bootstrap, seed=seed + 5)

        return {
            "delivery_ms": {
                "bep44_bootstrap_ci95": del_bep_ci,
                "libp2p_bootstrap_ci95": del_lib_ci,
                "diff_bep44_minus_libp2p_ci95": del_diff_ci,
                "mann_whitney_u": del_mwu,
            },
            "retention_pct": {
                "bep44_bootstrap_ci95": ret_bep_ci,
                "libp2p_bootstrap_ci95": ret_lib_ci,
                "diff_bep44_minus_libp2p_ci95": ret_diff_ci,
                "mann_whitney_u": ret_mwu,
            },
        }

    def _extract_propagation_records(self) -> List[Dict[str, Any]]:
        """Extracts normalized multi-node packet propagation records across libp2p OOB, libp2p Kademlia, and BEP-44 DHT storage."""
        records: List[Dict[str, Any]] = []
        seen_ids = set()

        for row in self.dataset.transport_benchmarks:
            ev_id = str(row.get("event_id") or row.get("eventId") or "")
            if ev_id and ev_id in seen_ids:
                continue
            if ev_id:
                seen_ids.add(ev_id)

            if not _parse_bool(row.get("success"), True):
                continue
            rtt_ms = _safe_float(row.get("rtt_ms") or row.get("rttMs"), 0.0)
            if rtt_ms <= 0.0:
                continue

            backend = str(row.get("transport_backend") or row.get("transportBackend") or "").upper()
            op = str(row.get("operation") or "").upper()
            used_direct = _parse_bool(row.get("used_direct_stream") or row.get("usedDirectStream"), False)
            used_relay = _parse_bool(row.get("used_circuit_relay") or row.get("usedCircuitRelay"), False)
            payload_bytes = max(1, _safe_int(row.get("payload_bytes") or row.get("payloadBytes"), BEP44_FRAME_BYTES))
            chunk_count = max(
                1,
                _safe_int(
                    row.get("chunk_count") or row.get("chunkCount"),
                    math.ceil(payload_bytes / float(BEP44_FRAME_BYTES)),
                ),
            )
            node_id = str(
                row.get("node_id")
                or row.get("nodeId")
                or row.get("cohort_tag")
                or row.get("cohortTag")
                or row.get("session_id")
                or row.get("sessionId")
                or "node_default"
            )

            if used_direct or op.startswith("DIRECT_"):
                layer = "LIBP2P_OOB"
            elif "LIBP2P" in backend:
                layer = "LIBP2P_KADEMLIA"
            elif "MAINLINE" in backend or "BEP44" in backend or "BEP_44" in backend:
                layer = "BEP44_DHT_FRAGMENTATION"
            else:
                continue

            records.append({
                "layer": layer,
                "node_id": node_id,
                "payload_bytes": payload_bytes,
                "chunk_count": chunk_count,
                "latency_ms": rtt_ms,
                "used_direct_stream": used_direct,
                "used_circuit_relay": used_relay,
                "packet_type": str(row.get("packet_type") or row.get("packetType") or "SMALL_TEXT"),
                "source": "transport_benchmarks",
            })

        for row in self.dataset.packet_events:
            ev_id = str(row.get("event_id") or row.get("eventId") or "")
            if ev_id and ev_id in seen_ids:
                continue
            if not _parse_bool(row.get("success"), True):
                continue
            rtt_ms = _safe_float(row.get("rtt_ms") or row.get("rttMs"), 0.0)
            if rtt_ms <= 0.0:
                continue
            payload_bytes = max(1, _safe_int(row.get("payload_bytes") or row.get("payloadBytes"), BEP44_FRAME_BYTES))
            chunk_count = max(1, math.ceil(payload_bytes / float(BEP44_FRAME_BYTES)))
            node_id = str(
                row.get("node_id")
                or row.get("nodeId")
                or row.get("session_id")
                or row.get("sessionId")
                or "node_default"
            )
            records.append({
                "layer": "BEP44_DHT_FRAGMENTATION",
                "node_id": node_id,
                "payload_bytes": payload_bytes,
                "chunk_count": chunk_count,
                "latency_ms": rtt_ms,
                "used_direct_stream": False,
                "used_circuit_relay": False,
                "packet_type": str(row.get("role") or "PACKET_EVENT"),
                "source": "packet_events",
            })

        for row in self.dataset.republish_observations:
            if not _parse_bool(row.get("phone_delivered"), False):
                continue
            lat = _safe_float(row.get("delivery_latency_ms"), 0.0)
            net_bytes = _safe_int(row.get("network_cost_bytes"), 0)
            if lat <= 0.0 or net_bytes <= 0:
                continue
            block_id = str(row.get("block_id") or "0")
            records.append({
                "layer": "LOCAL_TESTBED_REPUBLISH",
                "node_id": f"testbed_block_{block_id}",
                "payload_bytes": net_bytes,
                "chunk_count": max(1, math.ceil(net_bytes / float(BEP44_FRAME_BYTES))),
                "latency_ms": lat,
                "used_direct_stream": False,
                "used_circuit_relay": False,
                "packet_type": str(row.get("profile") or "REPUBLISH_TRIAL"),
                "source": "republish_observations",
            })

        for row in self.dataset.loopback_rows:
            if str(row.get("data_source", "MEASURED")).upper() != "MEASURED":
                continue
            if not _parse_bool(row.get("delivery_success"), False):
                continue
            lat = _safe_float(row.get("rtt_total_ms"), 0.0)
            if lat <= 0.0:
                continue
            env = str(row.get("network_environment") or "UNKNOWN")
            # Keep single-frame public Mainline DHT loopback separate from local testbed chunk transfers
            # to avoid Simpson's paradox in chunk-size regression and scaling curves.
            records.append({
                "layer": "BEP44_PUBLIC_LOOPBACK",
                "node_id": f"loopback_{env}",
                "payload_bytes": BEP44_FRAME_BYTES,
                "chunk_count": 1,
                "latency_ms": lat,
                "used_direct_stream": False,
                "used_circuit_relay": False,
                "packet_type": "LOOPBACK_PUT_GET",
                "source": "loopback_measured",
            })

        return records

    def analyze_chunk_propagation_correlation(self) -> Dict[str, Any]:
        """Computes multi-node correlation between chunk propagation latency and packet payload size across transport layers."""
        records = self._extract_propagation_records()
        all_sizes = [float(r["payload_bytes"]) for r in records]
        all_lats = [float(r["latency_ms"]) for r in records]
        distinct_nodes = sorted({r["node_id"] for r in records})

        node_means = []
        by_node_all: Dict[str, List[float]] = defaultdict(list)
        for r in records:
            by_node_all[r["node_id"]].append(float(r["latency_ms"]))
        for vals in by_node_all.values():
            if vals:
                node_means.append(sum(vals) / len(vals))
        if len(node_means) >= 2:
            nm_avg = sum(node_means) / len(node_means)
            nm_var = sum((m - nm_avg) ** 2 for m in node_means) / (len(node_means) - 1)
            inter_node_cv = (math.sqrt(nm_var) / nm_avg) if nm_avg > 0.0 else 0.0
            inter_node_spread = max(node_means) - min(node_means)
        else:
            inter_node_cv = 0.0
            inter_node_spread = 0.0

        layers_order = ["LIBP2P_OOB", "LIBP2P_KADEMLIA", "BEP44_DHT_FRAGMENTATION", "LOCAL_TESTBED_REPUBLISH", "BEP44_PUBLIC_LOOPBACK"]
        by_layer: Dict[str, Dict[str, Any]] = {}

        for layer in layers_order:
            l_recs = [r for r in records if r["layer"] == layer]
            l_sizes = [float(r["payload_bytes"]) for r in l_recs]
            l_lats = [float(r["latency_ms"]) for r in l_recs]
            l_nodes = sorted({r["node_id"] for r in l_recs})
            pct = compute_percentiles(l_lats)
            pearson = compute_pearson_correlation(l_sizes, l_lats)
            spearman = compute_spearman_correlation(l_sizes, l_lats)
            total_bits = sum(r["payload_bytes"] * 8.0 for r in l_recs)
            total_sec = sum(r["latency_ms"] / 1000.0 for r in l_recs)
            throughput_kbps = (total_bits / 1000.0 / total_sec) if total_sec > 0.0 else 0.0

            per_node_summary: Dict[str, Dict[str, Any]] = {}
            node_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for r in l_recs:
                node_groups[r["node_id"]].append(r)
            for nid, n_recs in sorted(node_groups.items()):
                n_lats = [float(x["latency_ms"]) for x in n_recs]
                n_sizes = [float(x["payload_bytes"]) for x in n_recs]
                n_pct = compute_percentiles(n_lats)
                per_node_summary[nid] = {
                    "sample_count": len(n_recs),
                    "mean_payload_bytes": sum(n_sizes) / len(n_sizes),
                    "mean_latency_ms": n_pct["avg"],
                    "ci95_half_ms": n_pct["ci95_half"],
                    "p50_ms": n_pct["p50"],
                    "p95_ms": n_pct["p95"],
                }

            size_buckets: List[Dict[str, Any]] = []
            for label, min_b, max_b in PACKET_SIZE_TIERS:
                b_recs = [r for r in l_recs if min_b <= r["payload_bytes"] <= max_b]
                b_lats = [float(r["latency_ms"]) for r in b_recs]
                b_sizes = [float(r["payload_bytes"]) for r in b_recs]
                b_chunks = [float(r["chunk_count"]) for r in b_recs]
                b_pct = compute_percentiles(b_lats)
                b_bits = sum(r["payload_bytes"] * 8.0 for r in b_recs)
                b_sec = sum(r["latency_ms"] / 1000.0 for r in b_recs)
                size_buckets.append({
                    "tier_label": label,
                    "min_bytes": min_b,
                    "max_bytes": max_b,
                    "sample_count": len(b_recs),
                    "distinct_nodes": len({r["node_id"] for r in b_recs}),
                    "mean_payload_bytes": (sum(b_sizes) / len(b_sizes)) if b_sizes else 0.0,
                    "mean_chunks": (sum(b_chunks) / len(b_chunks)) if b_chunks else 0.0,
                    "mean_latency_ms": b_pct["avg"],
                    "ci95_half_ms": b_pct["ci95_half"],
                    "p50_ms": b_pct["p50"],
                    "p95_ms": b_pct["p95"],
                    "throughput_kbps": (b_bits / 1000.0 / b_sec) if b_sec > 0.0 else 0.0,
                })

            by_layer[layer] = {
                "sample_count": len(l_recs),
                "distinct_nodes": len(l_nodes),
                "node_ids": l_nodes,
                "min_payload_bytes": int(min(l_sizes)) if l_sizes else 0,
                "max_payload_bytes": int(max(l_sizes)) if l_sizes else 0,
                "mean_payload_bytes": (sum(l_sizes) / len(l_sizes)) if l_sizes else 0.0,
                "mean_chunks": (sum(r["chunk_count"] for r in l_recs) / len(l_recs)) if l_recs else 0.0,
                "latency_percentiles": pct,
                "pearson": pearson,
                "spearman": spearman,
                "throughput_kbps": throughput_kbps,
                "per_node_summary": per_node_summary,
                "size_buckets": size_buckets,
            }

        return {
            "total_samples": len(records),
            "distinct_nodes": len(distinct_nodes),
            "node_ids": distinct_nodes,
            "inter_node_latency_cv": inter_node_cv,
            "inter_node_spread_ms": inter_node_spread,
            "overall_pearson": compute_pearson_correlation(all_sizes, all_lats),
            "overall_spearman": compute_spearman_correlation(all_sizes, all_lats),
            "by_layer": by_layer,
            "records": records,
        }

    def analyze_oob_vs_dht_convergence(
        self,
        chunk_corr: Optional[Dict[str, Any]] = None,
        n_bootstrap: int = 1000,
        seed: int = 42,
    ) -> Dict[str, Any]:
        """Generates latency convergence CDFs and chunk-scaling curves comparing libp2p out-of-band vs BEP-44 DHT fragmentation."""
        corr = chunk_corr if chunk_corr is not None else self.analyze_chunk_propagation_correlation()
        records = corr.get("records") or self._extract_propagation_records()

        oob_recs = [r for r in records if r["layer"] == "LIBP2P_OOB"]
        oob_effective_layer = "LIBP2P_OOB"
        if not oob_recs:
            oob_recs = [r for r in records if r["layer"] in ("LIBP2P_OOB", "LIBP2P_KADEMLIA")]
            if oob_recs:
                oob_effective_layer = "LIBP2P_KADEMLIA_FALLBACK"

        # Keep local chunk-transfer DHT data strictly separate from public Mainline 900B loopback
        # so convergence comparisons and chunk-scaling curves never mix environments.
        dht_recs = [r for r in records if r["layer"] == "BEP44_DHT_FRAGMENTATION"]
        dht_layer_key = "BEP44_DHT_FRAGMENTATION"

        oob_lats = [float(r["latency_ms"]) for r in oob_recs]
        dht_lats = [float(r["latency_ms"]) for r in dht_recs]

        oob_pct = compute_percentiles(oob_lats)
        dht_pct = compute_percentiles(dht_lats)

        def _milestones(pct: Dict[str, float], count: int) -> Dict[str, Any]:
            return {
                "sample_count": count,
                "data_source": "MEASURED" if count > 0 else "NO_SAMPLES",
                "t_conv_50_ms": pct["p50"],
                "t_conv_90_ms": pct["p90"],
                "t_conv_95_ms": pct["p95"],
                "t_conv_99_ms": pct["p99"],
                "mean_ms": pct["avg"],
                "ci95_half_ms": pct["ci95_half"],
            }

        mwu = compute_mann_whitney_u(dht_lats, oob_lats)
        diff_ci = compute_bootstrap_diff_ci95(dht_lats, oob_lats, n_bootstrap=n_bootstrap, seed=seed)

        def _ratio(num: float, den: float) -> float:
            return (num / den) if (num > 0.0 and den > 0.0) else 0.0

        # Chunk-count latency convergence scaling across N in {1, 2, 4, 8, 16, 32}
        oob_layer_stats = corr["by_layer"].get("LIBP2P_OOB", {})
        if not oob_layer_stats.get("sample_count"):
            oob_layer_stats = corr["by_layer"].get("LIBP2P_KADEMLIA", {})
        dht_layer_stats = corr["by_layer"].get(dht_layer_key, {})

        def _project_or_measure(layer_recs: List[Dict[str, Any]], layer_stats: Dict[str, Any], n_chunks: int) -> Dict[str, Any]:
            target_bytes = n_chunks * BEP44_FRAME_BYTES
            lo_b = int(target_bytes * 0.65)
            hi_b = int(target_bytes * 1.45)
            matched = [float(r["latency_ms"]) for r in layer_recs if lo_b <= r["payload_bytes"] <= hi_b]
            if matched:
                mp = compute_percentiles(matched)
                return {
                    "sample_count": len(matched),
                    "p50_ms": mp["p50"],
                    "p95_ms": mp["p95"],
                    "mean_ms": mp["avg"],
                    "ci95_half_ms": mp["ci95_half"],
                    "source": "MEASURED",
                }
            if not layer_recs:
                return {
                    "sample_count": 0,
                    "p50_ms": None,
                    "p95_ms": None,
                    "mean_ms": None,
                    "ci95_half_ms": None,
                    "source": "NO_SAMPLES",
                }
            distinct_payloads = {r["payload_bytes"] for r in layer_recs}
            pearson = layer_stats.get("pearson", {})
            slope_kb = float(pearson.get("slope_ms_per_kb", 0.0))
            if len(distinct_payloads) < 2 or slope_kb <= 0.0:
                return {
                    "sample_count": 0,
                    "p50_ms": None,
                    "p95_ms": None,
                    "mean_ms": None,
                    "ci95_half_ms": None,
                    "source": "NO_SAMPLES",
                }
            intercept = float(pearson.get("intercept_ms", 0.0))
            base_p50 = float(layer_stats.get("latency_percentiles", {}).get("p50", 0.0))
            base_p95 = float(layer_stats.get("latency_percentiles", {}).get("p95", 0.0))
            payload_kb = target_bytes / 1024.0
            est_mean = max(1.0, intercept + slope_kb * payload_kb)
            ratio_95 = (base_p95 / base_p50) if base_p50 > 0.0 else 1.5
            return {
                "sample_count": 0,
                "p50_ms": est_mean,
                "p95_ms": est_mean * ratio_95,
                "mean_ms": est_mean,
                "ci95_half_ms": 0.0,
                "source": "CALIBRATED_PROJECTION",
            }

        chunk_scaling_curve: List[Dict[str, Any]] = []
        for n_chunks in CONVERGENCE_CHUNK_COUNTS:
            payload_bytes = n_chunks * BEP44_FRAME_BYTES
            oob_pt = _project_or_measure(oob_recs, oob_layer_stats, n_chunks)
            dht_pt = _project_or_measure(dht_recs, dht_layer_stats, n_chunks)
            oob_p50 = oob_pt["p50_ms"]
            dht_p50 = dht_pt["p50_ms"]
            ratio = _ratio(dht_p50 or 0.0, oob_p50 or 0.0)
            chunk_scaling_curve.append({
                "chunk_count": n_chunks,
                "payload_bytes": payload_bytes,
                "payload_kb": payload_bytes / 1024.0,
                "libp2p_oob": oob_pt,
                "bep44_dht": dht_pt,
                "convergence_speedup_ratio": ratio,
            })

        thresholds = [50.0, 100.0, 200.0, 350.0, 500.0, 750.0, 1000.0, 1500.0, 2500.0, 5000.0, 10000.0]
        max_observed_ms = max([0.0] + oob_lats + dht_lats)
        for extra_t in (15000.0, 20000.0, 25000.0):
            if max_observed_ms > thresholds[-1]:
                thresholds.append(extra_t)
        return {
            "oob_effective_layer": oob_effective_layer,
            "cdf_curves": {
                "libp2p_oob": compute_empirical_cdf_curve(oob_lats, thresholds),
                "bep44_dht_fragmentation": compute_empirical_cdf_curve(dht_lats, thresholds),
            },
            "milestones": {
                "libp2p_oob": _milestones(oob_pct, len(oob_lats)),
                "bep44_dht_fragmentation": _milestones(dht_pct, len(dht_lats)),
            },
            "statistical_comparison": {
                "mann_whitney_u": mwu,
                "diff_bep44_minus_oob_ci95": diff_ci,
                "speedup_ratio_p50": _ratio(dht_pct["p50"], oob_pct["p50"]),
                "speedup_ratio_p90": _ratio(dht_pct["p90"], oob_pct["p90"]),
                "speedup_ratio_p95": _ratio(dht_pct["p95"], oob_pct["p95"]),
            },
            "chunk_scaling_curve": chunk_scaling_curve,
        }

    def export_convergence_artifacts(
        self,
        oob_conv: Dict[str, Any],
        chunk_corr: Dict[str, Any],
    ) -> Tuple[str, str]:
        """Exports latency convergence curves and multi-node chunk propagation correlation as CSV and JSON."""
        csv_path = os.path.join(self.output_dir, "convergence_curves_libp2p_vs_bep44.csv")
        json_path = os.path.join(self.output_dir, "convergence_curves_libp2p_vs_bep44.json")

        oob_cdf = oob_conv.get("cdf_curves", {}).get("libp2p_oob", [])
        dht_cdf = oob_conv.get("cdf_curves", {}).get("bep44_dht_fragmentation", [])
        dht_by_thresh = {pt["threshold_ms"]: pt for pt in dht_cdf}

        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "curve_type",
                "x_key",
                "x_value",
                "libp2p_oob_value",
                "libp2p_oob_p95_or_pct",
                "bep44_dht_value",
                "bep44_dht_p95_or_pct",
                "speedup_ratio",
                "data_source",
            ])
            for pt in oob_cdf:
                t_ms = pt["threshold_ms"]
                d_pt = dht_by_thresh.get(t_ms, {"converged_fraction": 0.0, "converged_pct": 0.0})
                writer.writerow([
                    "CDF",
                    "threshold_ms",
                    f"{t_ms:.1f}",
                    f"{pt['converged_fraction']:.6f}",
                    f"{pt['converged_pct']:.2f}",
                    f"{d_pt['converged_fraction']:.6f}",
                    f"{d_pt['converged_pct']:.2f}",
                    "",
                    "MEASURED",
                ])
            for pt in oob_conv.get("chunk_scaling_curve", []):
                oob_p = pt["libp2p_oob"]
                dht_p = pt["bep44_dht"]
                oob_v = f"{oob_p['p50_ms']:.3f}" if oob_p["p50_ms"] is not None else ""
                oob_p95 = f"{oob_p['p95_ms']:.3f}" if oob_p["p95_ms"] is not None else ""
                dht_v = f"{dht_p['p50_ms']:.3f}" if dht_p["p50_ms"] is not None else ""
                dht_p95 = f"{dht_p['p95_ms']:.3f}" if dht_p["p95_ms"] is not None else ""
                writer.writerow([
                    "CHUNK_SCALING",
                    "chunk_count",
                    str(pt["chunk_count"]),
                    oob_v,
                    oob_p95,
                    dht_v,
                    dht_p95,
                    f"{pt['convergence_speedup_ratio']:.3f}",
                    f"{oob_p['source']}|{dht_p['source']}",
                ])

        clean_corr = {k: v for k, v in chunk_corr.items() if k != "records"}
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(
                {
                    "chunk_propagation_correlation": clean_corr,
                    "oob_vs_dht_convergence": oob_conv,
                },
                jf,
                indent=2,
            )
        return csv_path, json_path

    def build_libp2p_bep44_latex_tables(
        self,
        chunk_corr: Dict[str, Any],
        oob_conv: Dict[str, Any],
    ) -> str:
        """Formats LaTeX booktabs tables for multi-node chunk propagation correlation and libp2p OOB vs BEP-44 convergence."""
        lines: List[str] = [
            REPUBLISH_TABLES_BEGIN,
            "\\begin{table}[htbp]",
            "\\centering\\small",
            "\\caption{Multi-Node Chunk Propagation Time vs. Packet Size Correlation (\\texttt{libp2p} and \\texttt{Bep44MutableStorage})}",
            "\\label{tab:chunk_propagation_correlation}",
            "\\begin{tabular}{llrrrrrrr}",
            "\\toprule",
            "Layer & Size Tier & Nodes & $N$ & Mean Size [KB] & $p_{50}$ [ms] & $p_{95}$ [ms] & Pearson $r$ & Slope [ms/KB] \\\\",
            "\\midrule",
        ]

        layer_labels = {
            "LIBP2P_OOB": "libp2p OOB",
            "LIBP2P_KADEMLIA": "libp2p Kademlia",
            "BEP44_DHT_FRAGMENTATION": "BEP-44 DHT Frag.",
            "LOCAL_TESTBED_REPUBLISH": "Local Testbed Republish (agg. cost)",
            "BEP44_PUBLIC_LOOPBACK": "BEP-44 Public DHT (900 B)",
        }
        has_rows = False
        for layer_key in ("LIBP2P_OOB", "LIBP2P_KADEMLIA", "BEP44_DHT_FRAGMENTATION", "LOCAL_TESTBED_REPUBLISH", "BEP44_PUBLIC_LOOPBACK"):
            l_stats = chunk_corr.get("by_layer", {}).get(layer_key, {})
            if not l_stats or l_stats.get("sample_count", 0) == 0:
                continue
            has_rows = True
            lp = l_stats["latency_percentiles"]
            pearson = l_stats["pearson"]
            spearman = l_stats["spearman"]
            lines.append(
                f"{layer_labels[layer_key]} & All sizes ($\\rho={spearman['rho']:.3f}$) & "
                f"{l_stats['distinct_nodes']} & {l_stats['sample_count']} & "
                f"{l_stats['mean_payload_bytes'] / 1024.0:.2f} & {lp['p50']:.1f} & {lp['p95']:.1f} & "
                f"{pearson['r']:.3f} & {pearson['slope_ms_per_kb']:.2f} \\\\"
            )
            for b in l_stats.get("size_buckets", []):
                if b["sample_count"] == 0:
                    continue
                safe_tier = b["tier_label"].replace("<=", "$\\le$").replace(">", "$>$")
                lines.append(
                    f"\\quad Tier & {safe_tier} & {b['distinct_nodes']} & {b['sample_count']} & "
                    f"{b['mean_payload_bytes'] / 1024.0:.2f} & {b['p50_ms']:.1f} & {b['p95_ms']:.1f} & -- & -- \\\\"
                )

        if not has_rows:
            lines.append("No propagation samples & -- & 0 & 0 & 0.00 & -- & -- & -- & -- \\\\")

        lines.extend([
            "\\bottomrule",
            "\\end{tabular}",
            "\\end{table}",
            "",
            "\\begin{table}[htbp]",
            "\\centering\\small",
            "\\caption{Latency Convergence Curves: \\texttt{libp2p} Out-of-Band Transfer vs. \\texttt{Bep44MutableStorage} DHT Fragmentation}",
            "\\label{tab:libp2p_oob_vs_dht_convergence}",
            "\\begin{tabular}{rrrrrrr}",
            "\\toprule",
            "Chunks ($N$) & Payload [KB] & libp2p OOB $p_{50}$ [ms] & libp2p OOB $p_{95}$ [ms] & BEP-44 DHT $p_{50}$ [ms] & BEP-44 DHT $p_{95}$ [ms] & Speedup \\\\",
            "\\midrule",
        ])

        for pt in oob_conv.get("chunk_scaling_curve", []):
            oob_p = pt["libp2p_oob"]
            dht_p = pt["bep44_dht"]
            oob_50 = f"{oob_p['p50_ms']:.1f}" if oob_p["p50_ms"] is not None else "--"
            oob_95 = f"{oob_p['p95_ms']:.1f}" if oob_p["p95_ms"] is not None else "--"
            dht_50 = f"{dht_p['p50_ms']:.1f}" if dht_p["p50_ms"] is not None else "--"
            dht_95 = f"{dht_p['p95_ms']:.1f}" if dht_p["p95_ms"] is not None else "--"
            ratio_s = f"{pt['convergence_speedup_ratio']:.2f}$\\times$" if pt["convergence_speedup_ratio"] > 0.0 else "--"
            lines.append(
                f"{pt['chunk_count']} & {pt['payload_kb']:.2f} & {oob_50} & {oob_95} & {dht_50} & {dht_95} & {ratio_s} \\\\"
            )

        m_oob = oob_conv.get("milestones", {}).get("libp2p_oob", {})
        m_dht = oob_conv.get("milestones", {}).get("bep44_dht_fragmentation", {})
        stat_cmp = oob_conv.get("statistical_comparison", {})
        mwu = stat_cmp.get("mann_whitney_u", {})
        oob_m_str = (
            f"$t_{{50}}={m_oob.get('t_conv_50_ms', 0.0):.1f}$, $t_{{90}}={m_oob.get('t_conv_90_ms', 0.0):.1f}$, $t_{{95}}={m_oob.get('t_conv_95_ms', 0.0):.1f}$ ms"
            if m_oob.get("sample_count", 0) > 0 else "No samples"
        )
        dht_m_str = (
            f"$t_{{50}}={m_dht.get('t_conv_50_ms', 0.0):.1f}$, $t_{{90}}={m_dht.get('t_conv_90_ms', 0.0):.1f}$, $t_{{95}}={m_dht.get('t_conv_95_ms', 0.0):.1f}$ ms"
            if m_dht.get("sample_count", 0) > 0 else "No samples"
        )
        lines.extend([
            "\\midrule",
            f"\\multicolumn{{7}}{{l}}{{Empirical CDF Milestones --- libp2p OOB ($n={m_oob.get('sample_count', 0)}$): {oob_m_str}}} \\\\",
            f"\\multicolumn{{7}}{{l}}{{Empirical CDF Milestones --- BEP-44 DHT ($n={m_dht.get('sample_count', 0)}$): {dht_m_str}; Mann-Whitney $p={mwu.get('p_value', 1.0):.4g}$}} \\\\",
            "\\bottomrule",
            "\\end{tabular}",
            "\\end{table}",
            REPUBLISH_TABLES_END,
            "",
        ])
        return "\n".join(lines)

    def export_republish_study_tables(
        self,
        target_tex_path: str,
        chunk_corr: Dict[str, Any],
        oob_conv: Dict[str, Any],
    ) -> str:
        """Idempotently injects or updates the libp2p and Bep44MutableStorage tables inside republish_study_tables.tex."""
        block = self.build_libp2p_bep44_latex_tables(chunk_corr, oob_conv)
        os.makedirs(os.path.dirname(os.path.abspath(target_tex_path)), exist_ok=True)
        existing = ""
        if os.path.isfile(target_tex_path):
            with open(target_tex_path, "r", encoding="utf-8") as f:
                existing = f.read()

        if REPUBLISH_TABLES_BEGIN in existing and REPUBLISH_TABLES_END in existing:
            start_idx = existing.index(REPUBLISH_TABLES_BEGIN)
            end_idx = existing.index(REPUBLISH_TABLES_END, start_idx) + len(REPUBLISH_TABLES_END)
            prefix = existing[:start_idx].rstrip()
            suffix = existing[end_idx:].lstrip()
            parts = [p for p in (prefix, block.strip(), suffix) if p]
            updated = "\n\n".join(parts) + "\n"
        elif existing.strip():
            updated = existing.rstrip() + "\n\n" + block.strip() + "\n"
        else:
            updated = block.strip() + "\n"

        with open(target_tex_path, "w", encoding="utf-8") as f:
            f.write(updated)
        return target_tex_path

    def analyze_adversary_roc(self, num_runs: int = 20, base_seed: int = 1000) -> List[Dict[str, Any]]:
        """Computes adversary classifier ROC curves and AUC metrics via threat_simulator."""
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from tools.threat_sim.threat_simulator import evaluate_posture_roc_auc
        return evaluate_posture_roc_auc(num_runs=num_runs, base_seed=base_seed)

    def _parse_ttl_samples(self) -> List[Dict[str, Any]]:
        """Normalizes raw TTL sample rows across current and legacy CSV/JSON formats."""
        parsed = []
        for s in self.dataset.ttl_samples:
            hours = _safe_float(s.get("elapsedHours") or s.get("elapsed_hours"), -1.0)
            if hours < 0.0:
                continue
            is_alive = _parse_bool(s.get("isAlive") or s.get("is_alive"), False)
            repub_active = _parse_bool(s.get("republishActive") or s.get("republish_active"), False)
            q_nodes = _safe_int(s.get("nodesQueried") or s.get("nodes_queried"), 0)
            r_nodes = _safe_int(s.get("nodesResponded") or s.get("nodes_responded"), 0)
            rep_k = max(1, _safe_int(s.get("replicationK") or s.get("replication_k"), 8))

            raw_mode = (s.get("republishMode") or s.get("republish_mode") or "").strip().upper()
            if not raw_mode:
                meta = str(s.get("error_or_status") or "")
                if "CROWD_REPUBLISH" in meta:
                    raw_mode = "CROWD_REPUBLISH"
                elif "OWN_REPUBLISH" in meta:
                    raw_mode = "OWN_REPUBLISH"
                elif "NO_REPUBLISH" in meta:
                    raw_mode = "NO_REPUBLISH"
                else:
                    raw_mode = "OWN_REPUBLISH" if repub_active else "NO_REPUBLISH"

            if raw_mode not in REPUBLISH_MODES:
                raw_mode = "OWN_REPUBLISH" if repub_active else "NO_REPUBLISH"

            raw_ratio = s.get("replicaSurvivalRatio") or s.get("replica_survival_ratio")
            if raw_ratio not in (None, ""):
                ratio = max(0.0, min(1.0, _safe_float(raw_ratio, 0.0)))
                k_alive = _safe_int(s.get("kAlive") or s.get("k_alive"), int(round(ratio * rep_k)))
            else:
                k_alive = min(rep_k, max(0, r_nodes)) if is_alive else 0
                if is_alive and k_alive == 0 and r_nodes == 0:
                    k_alive = 1
                ratio = k_alive / rep_k

            prefix = s.get("targetPrefix") or s.get("target_prefix") or ""
            parsed.append(
                {
                    "target_prefix": prefix,
                    "elapsed_hours": hours,
                    "is_alive": is_alive,
                    "republish_active": raw_mode != "NO_REPUBLISH",
                    "republish_mode": raw_mode,
                    "nodes_queried": q_nodes,
                    "nodes_responded": r_nodes,
                    "replication_k": rep_k,
                    "k_alive": k_alive,
                    "replica_survival_ratio": ratio,
                }
            )
        return parsed

    def analyze_retention_survival(self) -> List[Dict[str, Any]]:
        """
        Analyzes BEP 44 replica survival distribution (k_alive / K) and binary survival rates
        with 95% CIs across 15m, 1h, 6h, 12h, 24h, 48h, and 72h partitioned by
        NO_REPUBLISH, OWN_REPUBLISH, and CROWD_REPUBLISH.
        """
        parsed_samples = self._parse_ttl_samples()
        results = []

        if not parsed_samples and self.dataset.retention_summary_rows:
            # Fallback to aggregated retention_measured.csv rows when raw per-probe ttl_samples are absent.
            summary_by_key: Dict[Tuple[float, str], Dict[str, Any]] = {}
            for row in self.dataset.retention_summary_rows:
                h_val = _safe_float(row.get("horizon_hours") or row.get("retention_hours"), -1.0)
                if h_val < 0.0:
                    continue
                repub = _parse_bool(row.get("republish_enabled"), False)
                mode = "OWN_REPUBLISH" if repub else "NO_REPUBLISH"
                tested = max(0, _safe_int(row.get("tested_records"), 0))
                surv = max(0, _safe_int(row.get("surviving_records"), 0))
                rate_pct = _safe_float(row.get("survival_rate_percent"), (surv / tested * 100.0) if tested > 0 else 0.0)
                if tested == 0 and rate_pct > 0.0:
                    tested = 100
                    surv = int(round(rate_pct))
                summary_by_key[(round(h_val, 2), mode)] = {
                    "hours": h_val,
                    "mode": mode,
                    "tested": tested,
                    "surv": surv,
                    "rate_pct": rate_pct,
                }

            all_horizons = list(CANONICAL_HORIZONS)
            existing_h = {round(h[1], 2) for h in all_horizons}
            for h_rounded, _ in sorted(summary_by_key.keys()):
                if all(abs(h_rounded - eh) > 0.15 for eh in existing_h):
                    lbl = f"{int(round(h_rounded * 60))}m" if h_rounded < 1.0 else f"{int(round(h_rounded))}h"
                    all_horizons.append((lbl, h_rounded, h_rounded - 0.15, h_rounded + 0.15))
                    existing_h.add(h_rounded)
            all_horizons.sort(key=lambda x: x[1])

            for label, target_h, _, _ in all_horizons:
                for mode in REPUBLISH_MODES:
                    matched = None
                    for (h_r, m_k), rec in summary_by_key.items():
                        if m_k == mode and abs(h_r - target_h) <= 0.15:
                            matched = rec
                            break
                    if matched and matched["tested"] > 0:
                        total = matched["tested"]
                        alive = matched["surv"]
                        wilson = compute_wilson_ci95(alive, total)
                        ratio = wilson["rate"]
                        half = (wilson["ci95_high"] - wilson["ci95_low"]) / 2.0
                        results.append({
                            "horizon_label": label,
                            "horizon_hours": target_h,
                            "republish_mode": mode,
                            "republish_active": mode != "NO_REPUBLISH",
                            "total_samples": total,
                            "alive_samples": alive,
                            "survival_rate_pct": wilson["rate"] * 100.0,
                            "binary_ci95_low_pct": wilson["ci95_low"] * 100.0,
                            "binary_ci95_high_pct": wilson["ci95_high"] * 100.0,
                            "mean_replica_survival_ratio": ratio,
                            "replica_ci95_half": half,
                            "replica_ci95_low": wilson["ci95_low"],
                            "replica_ci95_high": wilson["ci95_high"],
                            "mean_k_alive": ratio * 8.0,
                            "avg_nodes_queried": 8.0,
                            "avg_nodes_responded": ratio * 8.0,
                        })
                    else:
                        results.append({
                            "horizon_label": label,
                            "horizon_hours": target_h,
                            "republish_mode": mode,
                            "republish_active": mode != "NO_REPUBLISH",
                            "total_samples": 0,
                            "alive_samples": 0,
                            "survival_rate_pct": 0.0,
                            "binary_ci95_low_pct": 0.0,
                            "binary_ci95_high_pct": 0.0,
                            "mean_replica_survival_ratio": 0.0,
                            "replica_ci95_half": 0.0,
                            "replica_ci95_low": 0.0,
                            "replica_ci95_high": 0.0,
                            "mean_k_alive": 0.0,
                            "avg_nodes_queried": 0.0,
                            "avg_nodes_responded": 0.0,
                        })
            return results

        for label, target_h, min_h, max_h in CANONICAL_HORIZONS:
            for mode in REPUBLISH_MODES:
                matching = [
                    s for s in parsed_samples
                    if s["republish_mode"] == mode and min_h <= s["elapsed_hours"] < max_h
                ]
                total = len(matching)
                alive = sum(1 for s in matching if s["is_alive"])
                ratios = [s["replica_survival_ratio"] for s in matching]
                ratio_ci = compute_mean_ci95(ratios)
                wilson = compute_wilson_ci95(alive, total)

                avg_q = (sum(s["nodes_queried"] for s in matching) / total) if total > 0 else 0.0
                avg_r = (sum(s["nodes_responded"] for s in matching) / total) if total > 0 else 0.0
                avg_k_alive = (sum(s["k_alive"] for s in matching) / total) if total > 0 else 0.0

                results.append(
                    {
                        "horizon_label": label,
                        "horizon_hours": target_h,
                        "republish_mode": mode,
                        "republish_active": mode != "NO_REPUBLISH",
                        "total_samples": total,
                        "alive_samples": alive,
                        "survival_rate_pct": wilson["rate"] * 100.0,
                        "binary_ci95_low_pct": wilson["ci95_low"] * 100.0,
                        "binary_ci95_high_pct": wilson["ci95_high"] * 100.0,
                        "mean_replica_survival_ratio": max(0.0, min(1.0, ratio_ci["mean"])),
                        "replica_ci95_half": ratio_ci["ci95_half"],
                        "replica_ci95_low": max(0.0, min(1.0, ratio_ci["ci95_low"])),
                        "replica_ci95_high": max(0.0, min(1.0, ratio_ci["ci95_high"])),
                        "mean_k_alive": avg_k_alive,
                        "avg_nodes_queried": avg_q,
                        "avg_nodes_responded": avg_r,
                    }
                )
        return results

    def analyze_kaplan_meier_survival(self) -> Dict[str, List[Dict[str, float]]]:
        """
        Computes the Kaplan-Meier product-limit survival curve S(t) with Greenwood 95% CI
        bands for each republish mode (NO_REPUBLISH, OWN_REPUBLISH, CROWD_REPUBLISH).
        """
        parsed_samples = self._parse_ttl_samples()
        curves: Dict[str, List[Dict[str, float]]] = {}

        for mode in REPUBLISH_MODES:
            mode_samples = [s for s in parsed_samples if s["republish_mode"] == mode]
            if not mode_samples:
                if self.dataset.retention_summary_rows and mode in ("NO_REPUBLISH", "OWN_REPUBLISH"):
                    horizon_pts: List[Tuple[float, int, int]] = []
                    seen_h: set = set()
                    for row in self.dataset.retention_summary_rows:
                        h_val = _safe_float(row.get("horizon_hours") or row.get("retention_hours"), -1.0)
                        if h_val <= 0.0:
                            continue
                        repub = _parse_bool(row.get("republish_enabled"), False)
                        row_mode = "OWN_REPUBLISH" if repub else "NO_REPUBLISH"
                        if row_mode != mode:
                            continue
                        h_key = round(h_val, 4)
                        if h_key in seen_h:
                            continue
                        seen_h.add(h_key)
                        tested = max(0, _safe_int(row.get("tested_records"), 0))
                        surv = max(0, _safe_int(row.get("surviving_records"), 0))
                        if tested > 0:
                            horizon_pts.append((h_val, tested, min(tested, surv)))
                    if horizon_pts:
                        horizon_pts.sort(key=lambda x: x[0])
                        km_summary = [{
                            "time_hours": 0.0,
                            "survival": 1.0,
                            "ci95_low": 1.0,
                            "ci95_high": 1.0,
                            "at_risk": float(horizon_pts[0][1]),
                            "events": 0.0,
                        }]
                        prev_surv_rate = 1.0
                        prev_surv_count = horizon_pts[0][1]
                        for h_val, tested, surv in horizon_pts:
                            wilson = compute_wilson_ci95(surv, tested)
                            s_val = min(prev_surv_rate, wilson["rate"])
                            ci_low = min(s_val, wilson["ci95_low"])
                            ci_high = max(s_val, wilson["ci95_high"])
                            km_summary.append({
                                "time_hours": h_val,
                                "survival": s_val,
                                "ci95_low": ci_low,
                                "ci95_high": ci_high,
                                "at_risk": float(tested),
                                "events": float(max(0, prev_surv_count - surv)),
                            })
                            prev_surv_rate = s_val
                            prev_surv_count = surv
                        curves[mode] = km_summary
                        continue
                curves[mode] = []
                continue

            by_target: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for idx, s in enumerate(mode_samples):
                key = s["target_prefix"] or f"anon_{idx}"
                by_target[key].append(s)

            subjects: List[Tuple[float, bool]] = []
            for _, obs_list in by_target.items():
                obs_list.sort(key=lambda x: x["elapsed_hours"])
                first_dead = next((o for o in obs_list if not o["is_alive"]), None)
                if first_dead is not None:
                    subjects.append((max(0.01, first_dead["elapsed_hours"]), True))
                else:
                    subjects.append((max(0.01, obs_list[-1]["elapsed_hours"]), False))

            n_total = len(subjects)
            if n_total == 0:
                curves[mode] = []
                continue

            event_times = sorted({t for t, is_event in subjects if is_event})
            km_points = [
                {
                    "time_hours": 0.0,
                    "survival": 1.0,
                    "ci95_low": 1.0,
                    "ci95_high": 1.0,
                    "at_risk": float(n_total),
                    "events": 0.0,
                }
            ]

            s_val = 1.0
            greenwood_sum = 0.0
            for t in event_times:
                at_risk = sum(1 for subj_t, _ in subjects if subj_t >= t)
                events = sum(1 for subj_t, is_ev in subjects if is_ev and abs(subj_t - t) < 1e-9)
                if at_risk <= 0:
                    continue
                s_val *= 1.0 - (events / at_risk)
                if at_risk > events:
                    greenwood_sum += events / (at_risk * (at_risk - events))
                se = s_val * math.sqrt(max(0.0, greenwood_sum))
                ci_low = max(0.0, s_val - 1.959964 * se)
                ci_high = min(1.0, s_val + 1.959964 * se)
                km_points.append(
                    {
                        "time_hours": t,
                        "survival": s_val,
                        "ci95_low": ci_low,
                        "ci95_high": ci_high,
                        "at_risk": float(at_risk),
                        "events": float(events),
                    }
                )

            max_obs_t = max(subj_t for subj_t, _ in subjects)
            if max_obs_t > km_points[-1]["time_hours"]:
                last = km_points[-1]
                km_points.append(
                    {
                        "time_hours": max_obs_t,
                        "survival": last["survival"],
                        "ci95_low": last["ci95_low"],
                        "ci95_high": last["ci95_high"],
                        "at_risk": float(sum(1 for subj_t, _ in subjects if subj_t >= max_obs_t)),
                        "events": 0.0,
                    }
                )

            curves[mode] = km_points

        return curves

    def analyze_group_chat(self) -> Dict[str, Any]:
        """Analyzes group latency, 95% CIs, fan-out skew, key rotation convergence, and group masking coefficient."""
        latencies_by_size: Dict[int, List[float]] = defaultdict(list)
        skews: List[float] = []
        rekeys: List[float] = []
        decorrelations: List[float] = []
        cover_ratios: List[float] = []
        masking_coeffs: List[float] = []
        pair_sizes: List[float] = []
        pair_visible: List[float] = []
        masking_by_size: Dict[int, List[float]] = defaultdict(list)

        for g in self.dataset.group_events:
            ev_type = (g.get("eventType") or g.get("event_type") or "").upper()
            size = _safe_int(g.get("groupSizeM") or g.get("group_size_m"), 0)
            lat = _safe_float(g.get("latencyMs") or g.get("latency_ms"), 0.0)
            skew = _safe_float(g.get("fanOutSkewMs") or g.get("fan_out_skew_ms"), 0.0)
            rekey = _safe_float(g.get("keyRotationConvergenceMs") or g.get("key_rotation_convergence_ms"), 0.0)

            if ev_type != "KEY_ROTATION" and size > 0 and lat > 0:
                latencies_by_size[size].append(lat)
            if skew > 0:
                skews.append(skew)
            if rekey > 0:
                rekeys.append(rekey)

            if ev_type != "KEY_ROTATION" and size > 0:
                uniq_targets = _safe_int(g.get("uniqueTargetCount") or g.get("unique_target_count"), size)
                cover_cnt = max(0, _safe_int(g.get("interleavedCoverCount") or g.get("interleaved_cover_count"), 0))
                if size == 1:
                    decorr = 1.0 if uniq_targets >= 1 else 0.0
                elif uniq_targets <= 1:
                    decorr = 0.0
                else:
                    decorr = max(0.0, min(1.0, (min(uniq_targets, size) - 1) / (size - 1)))
                cov_ratio = (cover_cnt / (size + cover_cnt)) if (size + cover_cnt) > 0 else 0.0
                temp_disp = 1.0 if size <= 1 else (1.0 - math.exp(-max(0.0, skew) / 1000.0))
                burst_mask = max(cov_ratio, temp_disp)
                mask_coeff = max(0.0, min(1.0, decorr * (0.5 + 0.5 * burst_mask)))

                decorrelations.append(decorr)
                cover_ratios.append(cov_ratio)
                masking_coeffs.append(mask_coeff)
                masking_by_size[size].append(mask_coeff)
                pair_sizes.append(float(size))
                pair_visible.append(float(size if (uniq_targets <= 1 and size > 1) else (size + cover_cnt)))

        latency_summary = {}
        for size, lats in latencies_by_size.items():
            ci = compute_mean_ci95(lats)
            sorted_l = sorted(lats)
            latency_summary[size] = {
                "count": len(lats),
                "avg_ms": ci["mean"],
                "ci95_half_ms": ci["ci95_half"],
                "ci95_low_ms": ci["ci95_low"],
                "ci95_high_ms": ci["ci95_high"],
                "p50_ms": sorted_l[min(int(len(lats) * 0.5), len(lats) - 1)],
                "p90_ms": sorted_l[min(int(len(lats) * 0.9), len(lats) - 1)],
            }

        # Pearson correlation between real group size M and observable slot signature
        recipient_corr = 0.0
        if len(pair_sizes) >= 2:
            mx = sum(pair_sizes) / len(pair_sizes)
            my = sum(pair_visible) / len(pair_visible)
            num = sum((x - mx) * (y - my) for x, y in zip(pair_sizes, pair_visible))
            dx = sum((x - mx) ** 2 for x in pair_sizes)
            dy = sum((y - my) ** 2 for y in pair_visible)
            denom = math.sqrt(dx * dy)
            if denom > 1e-12:
                recipient_corr = max(-1.0, min(1.0, num / denom))

        decorr_ci = compute_mean_ci95(decorrelations)
        mask_ci = compute_mean_ci95(masking_coeffs)
        cov_ci = compute_mean_ci95(cover_ratios)

        return {
            "latency_by_group_size": latency_summary,
            "fan_out_skew": compute_percentiles(skews),
            "key_rotation_convergence": compute_percentiles(rekeys),
            "recipient_decorrelation_score": decorr_ci["mean"],
            "recipient_decorrelation_ci95": decorr_ci,
            "group_masking_coefficient": mask_ci["mean"],
            "group_masking_ci95": mask_ci,
            "group_masking_pct": mask_ci["mean"] * 100.0,
            "avg_interleaved_cover_ratio": cov_ci["mean"],
            "recipient_count_correlation": recipient_corr,
            "masking_by_group_size": {
                sz: compute_mean_ci95(vals) for sz, vals in sorted(masking_by_size.items())
            },
        }

    def analyze_hardware_battery(self) -> Dict[str, Any]:
        """Analyzes battery drain, energy overhead (uAh per delivered real message), RAM PSS, and UDP bandwidth."""
        samples = self.dataset.resource_samples

        delivered_real = sum(1 for r in self.dataset.republish_summaries if _parse_bool(r.get("is_delivered") or r.get("isDelivered"), False))
        if delivered_real == 0 and self.dataset.firebase_metrics:
            hw_fb = self.dataset.firebase_metrics.get("hardwareBatteryStats") or {}
            delivered_real = _safe_int(hw_fb.get("deliveredRealMessagesCount"), 0)
            if delivered_real == 0:
                repub_fb = self.dataset.firebase_metrics.get("republishStats") or {}
                delivered_real = _safe_int(repub_fb.get("deliveredCount"), 0)

        sent_real = sum(
            1 for p in self.dataset.packet_events
            if (p.get("role") or p.get("packet_role")) == "FIRST_SEND"
        )

        if len(samples) < 2:
            # Fallback to packet battery currents if available
            pkt_currents: List[Tuple[int, float]] = []
            for p in self.dataset.packet_events:
                ts = _safe_int(p.get("timestampEpochMs") or p.get("timestamp_epoch_ms"), 0)
                cur = abs(_safe_float(p.get("batteryCurrentUa") or p.get("battery_current_ua"), 0.0))
                if ts > 0 and cur > 0.0:
                    pkt_currents.append((ts, cur))

            total_drain_uah = 0.0
            drain_uah_h = 0.0
            current_ci = compute_mean_ci95([c for _, c in pkt_currents])
            if len(pkt_currents) >= 2:
                pkt_currents.sort(key=lambda x: x[0])
                hours = max(1.0 / 3600.0, (pkt_currents[-1][0] - pkt_currents[0][0]) / (3600.0 * 1000.0))
                drain_uah_h = current_ci["mean"]
                total_drain_uah = drain_uah_h * hours
            elif self.dataset.firebase_metrics:
                hw_fb = self.dataset.firebase_metrics.get("hardwareBatteryStats") or {}
                total_drain_uah = _safe_float(hw_fb.get("totalEnergyDrainUah"), 0.0)
                drain_uah_h = _safe_float(hw_fb.get("batteryDrainUahPerHour"), 0.0)

            per_delivered = (total_drain_uah / delivered_real) if delivered_real > 0 else 0.0
            per_sent = (total_drain_uah / sent_real) if sent_real > 0 else 0.0
            return {
                "sample_count": len(samples),
                "battery_drain_uah_per_hour": drain_uah_h,
                "battery_drain_ci95": current_ci,
                "battery_pct_per_hour": 0.0,
                "total_energy_drain_uah": total_drain_uah,
                "delivered_real_messages": delivered_real,
                "real_sent_messages": sent_real,
                "energy_overhead_uah_per_delivered_msg": per_delivered,
                "energy_overhead_ci95": compute_mean_ci95([per_delivered] if per_delivered > 0 else []),
                "energy_overhead_uah_per_sent_msg": per_sent,
                "udp_tx_bytes_per_hour": 0.0,
                "udp_rx_bytes_per_hour": 0.0,
                "profiles": {},
            }

        sorted_samples = sorted(
            samples,
            key=lambda s: _safe_int(s.get("timestampEpochMs") or s.get("timestamp_epoch_ms"), 0),
        )
        first_ts = _safe_int(sorted_samples[0].get("timestampEpochMs") or sorted_samples[0].get("timestamp_epoch_ms"), 0)
        last_ts = _safe_int(sorted_samples[-1].get("timestampEpochMs") or sorted_samples[-1].get("timestamp_epoch_ms"), 0)
        hours = max(0.001, (last_ts - first_ts) / (3600.0 * 1000.0))

        first_uah = _safe_int(sorted_samples[0].get("batteryChargeCounterUah") or sorted_samples[0].get("battery_charge_counter_uah"), 0)
        last_uah = _safe_int(sorted_samples[-1].get("batteryChargeCounterUah") or sorted_samples[-1].get("battery_charge_counter_uah"), 0)
        uah_drop = max(0, first_uah - last_uah)

        # Compute step-wise instantaneous drain rates (uAh/h) for 95% CI
        step_drains: List[float] = []
        for i in range(1, len(sorted_samples)):
            t0 = _safe_int(sorted_samples[i - 1].get("timestampEpochMs") or sorted_samples[i - 1].get("timestamp_epoch_ms"), 0)
            t1 = _safe_int(sorted_samples[i].get("timestampEpochMs") or sorted_samples[i].get("timestamp_epoch_ms"), 0)
            dt_h = (t1 - t0) / (3600.0 * 1000.0)
            if dt_h <= 0.0:
                continue
            q0 = _safe_int(sorted_samples[i - 1].get("batteryChargeCounterUah") or sorted_samples[i - 1].get("battery_charge_counter_uah"), 0)
            q1 = _safe_int(sorted_samples[i].get("batteryChargeCounterUah") or sorted_samples[i].get("battery_charge_counter_uah"), 0)
            if q0 > q1:
                step_drains.append((q0 - q1) / dt_h)
            else:
                cur = abs(_safe_float(sorted_samples[i].get("batteryCurrentNowUa") or sorted_samples[i].get("battery_current_now_ua"), 0.0))
                if cur > 0.0:
                    step_drains.append(cur)

        if uah_drop > 0:
            total_drain_uah = float(uah_drop)
            drain_uah = total_drain_uah / hours
        else:
            currents = [
                abs(_safe_float(s.get("batteryCurrentNowUa") or s.get("battery_current_now_ua"), 0.0))
                for s in sorted_samples
            ]
            drain_uah = (sum(currents) / len(currents)) if currents else 0.0
            total_drain_uah = drain_uah * hours

        drain_ci = compute_mean_ci95(step_drains)
        first_pct = _safe_int(sorted_samples[0].get("batteryLevelPercent") or sorted_samples[0].get("battery_level_percent"), 100)
        last_pct = _safe_int(sorted_samples[-1].get("batteryLevelPercent") or sorted_samples[-1].get("battery_level_percent"), 100)
        pct_drop = max(0, first_pct - last_pct) / hours

        first_tx = _safe_int(sorted_samples[0].get("dhtBytesSent") or sorted_samples[0].get("dht_bytes_sent"), 0)
        last_tx = _safe_int(sorted_samples[-1].get("dhtBytesSent") or sorted_samples[-1].get("dht_bytes_sent"), 0)
        tx_h = max(0, last_tx - first_tx) / hours

        first_rx = _safe_int(sorted_samples[0].get("dhtBytesReceived") or sorted_samples[0].get("dht_bytes_received"), 0)
        last_rx = _safe_int(sorted_samples[-1].get("dhtBytesReceived") or sorted_samples[-1].get("dht_bytes_received"), 0)
        rx_h = max(0, last_rx - first_rx) / hours

        per_delivered = (total_drain_uah / delivered_real) if delivered_real > 0 else 0.0
        per_sent = (total_drain_uah / sent_real) if sent_real > 0 else 0.0

        # Estimate 95% CI on uAh/delivered message using session energy windows across delivered events
        msg_energy_samples: List[float] = []
        if delivered_real >= 2 and total_drain_uah > 0.0 and len(self.dataset.republish_summaries) >= 2:
            delivered_times = sorted(
                _safe_int(r.get("deliveredEpochMs") or r.get("delivered_epoch_ms"), 0)
                for r in self.dataset.republish_summaries
                if _parse_bool(r.get("is_delivered") or r.get("isDelivered"), False)
            )
            prev_t = first_ts
            for d_t in delivered_times:
                if d_t > prev_t:
                    dt_h = (d_t - prev_t) / (3600.0 * 1000.0)
                    msg_energy_samples.append(drain_uah * dt_h)
                    prev_t = d_t
        if not msg_energy_samples and per_delivered > 0.0:
            msg_energy_samples = [per_delivered]
        overhead_ci = compute_mean_ci95(msg_energy_samples)

        by_lambda: Dict[float, List[float]] = defaultdict(list)
        for s in sorted_samples:
            lam = _safe_float(s.get("poissonLambda") or s.get("poisson_lambda"), 0.0)
            cur = abs(_safe_float(s.get("batteryCurrentNowUa") or s.get("battery_current_now_ua"), 0.0))
            by_lambda[lam].append(cur)

        profiles = {}
        for lam, currents in by_lambda.items():
            cur_ci = compute_mean_ci95(currents)
            profiles[f"lambda_{lam:.5f}"] = {
                "sample_count": len(currents),
                "avg_current_ua": cur_ci["mean"],
                "ci95_half_ua": cur_ci["ci95_half"],
                "lambda": lam,
            }

        return {
            "sample_count": len(sorted_samples),
            "battery_drain_uah_per_hour": drain_uah,
            "battery_drain_ci95": drain_ci,
            "battery_pct_per_hour": pct_drop,
            "total_energy_drain_uah": total_drain_uah,
            "delivered_real_messages": delivered_real,
            "real_sent_messages": sent_real,
            "energy_overhead_uah_per_delivered_msg": per_delivered,
            "energy_overhead_ci95": overhead_ci,
            "energy_overhead_uah_per_sent_msg": per_sent,
            "udp_tx_bytes_per_hour": tx_h,
            "udp_rx_bytes_per_hour": rx_h,
            "profiles": profiles,
        }

    def generate_latex_tables(
        self,
        traffic: Dict[str, Any],
        network: Dict[str, Any],
        retention: List[Dict[str, Any]],
        group: Dict[str, Any],
        convergence: Dict[str, Any],
        adversarial: Dict[str, Any],
        hardware: Dict[str, Any],
        chunk_corr: Optional[Dict[str, Any]] = None,
        oob_conv: Optional[Dict[str, Any]] = None,
    ):
        """Generates publication-ready booktabs LaTeX tables with 95% confidence intervals."""
        chunk_corr_data = chunk_corr if chunk_corr is not None else self.analyze_chunk_propagation_correlation()
        oob_conv_data = oob_conv if oob_conv is not None else self.analyze_oob_vs_dht_convergence(chunk_corr=chunk_corr_data)
        # 1. Traffic Shaping & Anonymity Resistance Table (booktabs + 95% CI)
        table_traffic = os.path.join(self.output_dir, "table_traffic_shaping.tex")
        iv_ci = traffic["interval_ci95"]
        jit = traffic["wake_up_jitter"]
        has_iv = traffic["sample_intervals_count"] > 0
        has_jit = len(traffic.get("jitters_ms", [])) > 0
        with open(table_traffic, "w", encoding="utf-8") as f:
            s_mean_iv = _format_ci95(iv_ci["mean"], iv_ci["ci95_half"], 2, "s") if has_iv else "--"
            s_var = f"{traffic['variance_interval_sec']:.2f} s$^2$" if has_iv else "--"
            s_cv = f"{traffic['cv']:.3f}" if has_iv else "--"
            s_kl = f"{traffic['kl_divergence_nats']:.4f} nats" if has_iv else "--"
            s_ad = f"{traffic['anderson_darling_a2']:.4f} ({traffic['anderson_darling_a2_star']:.4f})" if has_iv else "--"
            s_ad_p = f"{traffic['anderson_darling_p_value']:.4f}" if has_iv else "--"
            s_ks_d = f"{traffic['kolmogorov_smirnov_d']:.4f}" if has_iv else "--"
            s_ks_p = f"{traffic['kolmogorov_smirnov_p_value']:.4f}" if has_iv else "--"
            s_jit = f"{_format_ci95(jit['avg'], jit['ci95_half'], 1, 'ms')} (max {jit['max']:.0f})" if has_jit else "--"
            s_role_h = f"{traffic['role_entropy_bits']:.3f} bits" if traffic["total_outbound"] > 0 else "--"
            s_tgt_h = f"{traffic['entropy_bits']:.3f} bits ({traffic['entropy_normalized_pct']:.1f}\\%)" if traffic["unique_target_prefixes"] > 0 else "--"
            s_nib_h = f"{traffic['nibble_entropy_bits']:.3f} bits ({traffic['nibble_entropy_normalized_pct']:.1f}\\%)" if traffic["unique_target_prefixes"] > 0 else "--"
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{Poisson traffic shaping, goodness-of-fit, and DHT target entropy (with 95\\% CI)}\n")
            f.write("\\label{tab:traffic_shaping_metrics}\n")
            f.write("\\begin{tabular}{llr}\n\\toprule\n")
            f.write("\\textbf{Research Metric} & \\textbf{Target / Reference} & \\textbf{Empirical Result (95\\% CI)} \\\\\n\\midrule\n")
            f.write(f"Total outbound packets & -- & {traffic['total_outbound']} \\\\\n")
            f.write(f"Mean inter-packet interval $\\Delta t$ & $\\lambda^{{-1}}$ & {s_mean_iv} \\\\\n")
            f.write(f"Interval variance $\\sigma^2$ & $\\lambda^{{-2}}$ & {s_var} \\\\\n")
            f.write(f"Coefficient of variation (CV) & $1.000$ (Exp) & {s_cv} \\\\\n")
            f.write(f"Kullback-Leibler divergence $D_{{KL}}$ & $\\to 0$ nats & {s_kl} \\\\\n")
            f.write(f"Anderson-Darling statistic $A^2$ ($A^{{*2}}$) & $A^{{*2}} < 1.341$ ($\\alpha=0.05$) & {s_ad} \\\\\n")
            f.write(f"Anderson-Darling $p$-value & $p > 0.05$ & {s_ad_p} \\\\\n")
            f.write(f"Kolmogorov-Smirnov $D_{{KS}}$ & $D \\to 0$ & {s_ks_d} \\\\\n")
            f.write(f"Kolmogorov-Smirnov $p$-value & $p > 0.05$ & {s_ks_p} \\\\\n")
            f.write(f"Doze wake-up jitter & $\\Delta t_{{actual}} - \\Delta t_{{sched}}$ & {s_jit} \\\\\n")
            f.write(f"Packet role entropy $H_{{role}}$ & -- & {s_role_h} \\\\\n")
            f.write(f"DHT target byte-0 entropy $H_{{target}}$ & $8.000$ bits & {s_tgt_h} \\\\\n")
            f.write(f"DHT target nibble entropy $H_{{nibble}}$ & $4.000$ bits & {s_nib_h} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 2. Kademlia Convergence & Routing Table
        table_conv = os.path.join(self.output_dir, "table_kademlia_convergence.tex")
        put_l = convergence["put_latency"]
        get_l = convergence["get_latency"]
        pw_ci = convergence["pre_warming_ci95"]
        ft_ci = convergence["fast_termination_ci95"]
        with open(table_conv, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{KRPC DHT routing convergence and Sybil/Eclipse resistance (with 95\\% CI)}\n")
            f.write("\\label{tab:kademlia_convergence}\n")
            f.write("\\begin{tabular}{llrrrr}\n\\toprule\n")
            f.write("\\textbf{Operation / Metric} & \\textbf{Mean (95\\% CI)} & \\textbf{p50 [ms]} & \\textbf{p90 [ms]} & \\textbf{p95 [ms]} & \\textbf{p99 [ms]} \\\\\n\\midrule\n")
            f.write(f"Write \\texttt{{putMutable}} & {_format_ci95(put_l['avg'], put_l['ci95_half'], 1, 'ms')} & {put_l['p50']:.0f} & {put_l['p90']:.0f} & {put_l['p95']:.0f} & {put_l['p99']:.0f} \\\\\n")
            f.write(f"Read \\texttt{{getMutable}} & {_format_ci95(get_l['avg'], get_l['ci95_half'], 1, 'ms')} & {get_l['p50']:.0f} & {get_l['p90']:.0f} & {get_l['p95']:.0f} & {get_l['p99']:.0f} \\\\\n")
            f.write("\\midrule\n")
            f.write(f"KRPC query timeout rate & \\multicolumn{{5}}{{r}}{{{convergence['krpc_timeout_rate_pct']:.2f}\\%}} \\\\\n")
            f.write(f"\\texttt{{TargetPreWarming}} hit rate & \\multicolumn{{5}}{{r}}{{\\({pw_ci['rate']*100:.2f}\\%\\) [95\\% CI: {pw_ci['ci95_low']*100:.1f}\\%, {pw_ci['ci95_high']*100:.1f}\\%]}} \\\\\n")
            f.write(f"\\texttt{{FastTermination}} savings & \\multicolumn{{5}}{{r}}{{\\({ft_ci['rate']*100:.2f}\\%\\) [95\\% CI: {ft_ci['ci95_low']*100:.1f}\\%, {ft_ci['ci95_high']*100:.1f}\\%]}} \\\\\n")
            f.write(f"Replica /24 subnet entropy & \\multicolumn{{5}}{{r}}{{{convergence['subnet_24_entropy_bits']:.3f} bits}} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 3. Adversarial Mitigation Table
        table_adv = os.path.join(self.output_dir, "table_adversarial_threats.tex")
        with open(table_adv, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{Recorded and neutralized active attacks against protocol integrity}\n")
            f.write("\\label{tab:adversarial_threats}\n")
            f.write("\\begin{tabular}{llr}\n\\toprule\n")
            f.write("\\textbf{Threat Vector} & \\textbf{Defense Mechanism} & \\textbf{Rejected Events} \\\\\n\\midrule\n")
            f.write(f"Forged Ed25519 BEP 44 signature & Cryptographic verification $pk_i$ & {adversarial['bad_ed25519_signatures']} \\\\\n")
            f.write(f"Payload tampering (Bad AEAD Tag) & AES-256-GCM + AAD authentication & {adversarial['bad_aead_tags']} \\\\\n")
            f.write(f"Sequence rollback attempt & Monotonic $Counter_{{in}}$ enforcement & {adversarial['seq_rollback_attempts']} \\\\\n")
            f.write(f"In-window packet replay & \\texttt{{SlidingWindowBitmap}} (128 bits) & {adversarial['sliding_window_duplicates']} \\\\\n")
            f.write(f"Cold-start IP leak & Fail-Closed Tor SOCKS5 Guard & {adversarial['prevented_tor_cold_start_leaks']} \\\\\n")
            f.write("\\midrule\n")
            f.write(f"\\textbf{{Total neutralized events}} & & \\textbf{{{adversarial['total_adversarial_events']}}} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 4. Hardware, Battery & Energy Overhead Table (booktabs + 95% CI)
        table_hw = os.path.join(self.output_dir, "table_hardware_battery.tex")
        drain_ci = hardware["battery_drain_ci95"]
        oh_ci = hardware["energy_overhead_ci95"]
        has_hw = hardware["sample_count"] > 0 or hardware["total_energy_drain_uah"] > 0.0
        with open(table_hw, "w", encoding="utf-8") as f:
            s_drain = _format_ci95(hardware["battery_drain_uah_per_hour"], drain_ci["ci95_half"], 1) if has_hw else "--"
            s_pct_h = f"{hardware['battery_pct_per_hour']:.2f}\\%" if has_hw else "--"
            s_tot_e = f"{hardware['total_energy_drain_uah']:.1f}" if has_hw else "--"
            s_oh = _format_ci95(hardware["energy_overhead_uah_per_delivered_msg"], oh_ci["ci95_half"], 2) if (has_hw and hardware["delivered_real_messages"] > 0) else "--"
            s_tx = f"{hardware['udp_tx_bytes_per_hour']:.0f}" if has_hw else "--"
            s_rx = f"{hardware['udp_rx_bytes_per_hour']:.0f}" if has_hw else "--"
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{Energy overhead per delivered message and mobile resource usage (with 95\\% CI)}\n")
            f.write("\\label{tab:hardware_battery_impact}\n")
            f.write("\\begin{tabular}{llr}\n\\toprule\n")
            f.write("\\textbf{Resource / Energy Metric} & \\textbf{Unit} & \\textbf{Empirical Result (95\\% CI)} \\\\\n\\midrule\n")
            f.write(f"Battery drain rate & $\\mu$Ah / h & {s_drain} \\\\\n")
            f.write(f"Battery level drop & \\% / h & {s_pct_h} \\\\\n")
            f.write(f"Total session energy drain & $\\mu$Ah & {s_tot_e} \\\\\n")
            f.write(f"Delivered real messages & count & {hardware['delivered_real_messages']} \\\\\n")
            f.write(f"Energy overhead per delivered real message & $\\mu$Ah / msg & {s_oh} \\\\\n")
            f.write(f"Outbound UDP bandwidth (DHT TX) & B / h & {s_tx} \\\\\n")
            f.write(f"Inbound UDP bandwidth (DHT RX) & B / h & {s_rx} \\\\\n")
            for pname, pstats in sorted(hardware.get("profiles", {}).items()):
                f.write(f"Current draw ($\\lambda={pstats['lambda']:.5f}$) & $\\mu$A & {_format_ci95(pstats['avg_current_ua'], pstats['ci95_half_ua'], 1)} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 5. Network RTT Table (booktabs + 95% CI)
        table_net = os.path.join(self.output_dir, "table_network_rtt.tex")
        with open(table_net, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{KRPC DHT transport latency (RTT) by network environment (with 95\\% CI)}\n")
            f.write("\\label{tab:network_rtt_percentiles}\n")
            f.write("\\begin{tabular}{lrrrrrr}\n\\toprule\n")
            f.write("\\textbf{Environment} & \\textbf{Samples} & \\textbf{Mean (95\\% CI) [ms]} & \\textbf{p50 [ms]} & \\textbf{p90 [ms]} & \\textbf{p99 [ms]} & \\textbf{Max [ms]} \\\\\n\\midrule\n")
            for net, stats in sorted(network.items()):
                safe_net = net.replace("_", "\\_")
                f.write(f"{safe_net} & {stats['count']} & {_format_ci95(stats['avg'], stats['ci95_half'], 1)} & {stats['p50']:.0f} & {stats['p90']:.0f} & {stats['p99']:.0f} & {stats['max']:.0f} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 6. Replica Survival Table across 15m..72h by Mode (booktabs + 95% CI)
        table_ret = os.path.join(self.output_dir, "table_retention_survival.tex")
        with open(table_ret, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{BEP 44 replica survival distribution ($k_{\\text{alive}}/K$) across horizons (with 95\\% CI)}\n")
            f.write("\\label{tab:retention_survival}\n")
            f.write("\\begin{tabular}{lrrrr}\n\\toprule\n")
            f.write("\\textbf{Horizon} & \\textbf{Time [h]} & \\textbf{No Republish} & \\textbf{Own Republish} & \\textbf{Crowd Republish} \\\\\n\\midrule\n")
            by_label: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
            ordered_horizons: List[Tuple[str, float]] = []
            seen_labels = set()
            for r in retention:
                lbl = r["horizon_label"]
                by_label[lbl][r["republish_mode"]] = r
                if lbl not in seen_labels:
                    seen_labels.add(lbl)
                    ordered_horizons.append((lbl, r["horizon_hours"]))
            if not ordered_horizons:
                ordered_horizons = [(lbl, th) for lbl, th, _, _ in CANONICAL_HORIZONS]

            for label, target_h in ordered_horizons:
                row_modes = by_label.get(label, {})
                cells = []
                for mode in REPUBLISH_MODES:
                    rec = row_modes.get(mode, {})
                    if rec.get("total_samples", 0) > 0:
                        pct = rec["mean_replica_survival_ratio"] * 100.0
                        half_pct = rec["replica_ci95_half"] * 100.0
                        cells.append(f"${pct:.1f} \\pm {half_pct:.1f}\\%$ ($n={rec['total_samples']}$)")
                    else:
                        cells.append("--")
                f.write(f"{label} & {target_h:.2f} & {cells[0]} & {cells[1]} & {cells[2]} \\\\\n")
            f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 7. Group Chat & Masking Table (booktabs + 95% CI)
        table_group = os.path.join(self.output_dir, "table_group_chat.tex")
        skew = group["fan_out_skew"]
        rekey = group["key_rotation_convergence"]
        mask_ci = group["group_masking_ci95"]
        decorr_ci = group["recipient_decorrelation_ci95"]
        with open(table_group, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} and \\usepackage{threeparttable} in LaTeX preamble\n")
            f.write("\\begin{table}[htbp]\n\\centering\\small\n")
            f.write("\\caption{Group fan-out delivery latency and recipient masking efficacy (with 95\\% CI)}\n")
            f.write("\\label{tab:group_chat_performance}\n")
            f.write("\\begin{tabular}{rrrrrr}\n\\toprule\n")
            f.write("\\textbf{Size $M$} & \\textbf{Trials} & \\textbf{Mean (95\\% CI) [ms]} & \\textbf{p50 [ms]} & \\textbf{p90 [ms]} & \\textbf{Masking Coeff.} \\\\\n\\midrule\n")
            mask_by_sz = group.get("masking_by_group_size", {})
            for size, stats in sorted(group["latency_by_group_size"].items()):
                m_stats = mask_by_sz.get(size, {"mean": 0.0, "ci95_half": 0.0})
                f.write(
                    f"{size} & {stats['count']} & {_format_ci95(stats['avg_ms'], stats['ci95_half_ms'], 1)} & "
                    f"{stats['p50_ms']:.0f} & {stats['p90_ms']:.0f} & {_format_ci95(m_stats['mean'], m_stats['ci95_half'], 3)} \\\\\n"
                )
            f.write("\\bottomrule\n\\end{tabular}\n")
            f.write("\\begin{tablenotes}\\small\n")
            f.write(f"\\item Group Masking Coefficient $\\mu_{{\\text{{group}}}}$: {_format_ci95(mask_ci['mean'], mask_ci['ci95_half'], 3)} (Recipient decorrelation: {_format_ci95(decorr_ci['mean'], decorr_ci['ci95_half'], 3)}, $N$-recipient correlation $r = {group['recipient_count_correlation']:.3f}$).\n")
            f.write(f"\\item Fan-out delivery skew $\\Delta t_{{skew}}$: {_format_ci95(skew['avg'], skew['ci95_half'], 1, 'ms')}, p90 = {skew['p90']:.0f} ms, max = {skew['max']:.0f} ms.\n")
            f.write(f"\\item Key rotation convergence: {_format_ci95(rekey['avg'], rekey['ci95_half'], 1, 'ms')}, p90 = {rekey['p90']:.0f} ms.\n")
            f.write("\\end{tablenotes}\n\\end{table}\n")

        # 8. Thesis Summary Macros
        macros_file = os.path.join(self.output_dir, "thesis_summary_macros.tex")
        with open(macros_file, "w", encoding="utf-8") as f:
            f.write("% Automatically generated LaTeX macros for research findings\n")
            f.write(f"\\newcommand{{\\researchTotalPackets}}{{{traffic['total_outbound']}}}\n")
            f.write(f"\\newcommand{{\\researchMeanIntervalSec}}{{{traffic['mean_interval_sec']:.2f}}}\n")
            f.write(f"\\newcommand{{\\researchTrafficCV}}{{{traffic['cv']:.3f}}}\n")
            f.write(f"\\newcommand{{\\researchKlDivergenceNats}}{{{traffic['kl_divergence_nats']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchAndersonDarlingA}}{{{traffic['anderson_darling_a2']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchAndersonDarlingAStar}}{{{traffic['anderson_darling_a2_star']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchAndersonDarlingP}}{{{traffic['anderson_darling_p_value']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchKolmogorovSmirnovD}}{{{traffic['kolmogorov_smirnov_d']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchKolmogorovSmirnovP}}{{{traffic['kolmogorov_smirnov_p_value']:.4f}}}\n")
            f.write(f"\\newcommand{{\\researchWakeUpJitterMean}}{{{traffic['wake_up_jitter']['avg']:.1f}}}\n")
            f.write(f"\\newcommand{{\\researchEntropyBits}}{{{traffic['entropy_bits']:.2f}}}\n")
            f.write(f"\\newcommand{{\\researchNibbleEntropyBits}}{{{traffic['nibble_entropy_bits']:.2f}}}\n")
            f.write(f"\\newcommand{{\\researchGroupMaskingCoeff}}{{{group['group_masking_coefficient']:.3f}}}\n")
            f.write(f"\\newcommand{{\\researchGroupMaskingPct}}{{{group['group_masking_pct']:.1f}}}\n")
            f.write(f"\\newcommand{{\\researchGroupRecipientCorr}}{{{group['recipient_count_correlation']:.3f}}}\n")
            f.write(f"\\newcommand{{\\researchSubnetEntropy}}{{{convergence['subnet_24_entropy_bits']:.2f}}}\n")
            f.write(f"\\newcommand{{\\researchTotalAdversarialEvents}}{{{adversarial['total_adversarial_events']}}}\n")
            f.write(f"\\newcommand{{\\researchBatteryDrainPerHour}}{{{hardware['battery_drain_uah_per_hour']:.1f}}}\n")
            f.write(f"\\newcommand{{\\researchEnergyPerDeliveredMsgUah}}{{{hardware['energy_overhead_uah_per_delivered_msg']:.2f}}}\n")

        # 9. Comprehensive Markdown Documentation
        md_file = os.path.join(self.output_dir, "markdown_summary.md")
        has_iv = traffic["sample_intervals_count"] > 0
        has_jit = len(traffic.get("jitters_ms", [])) > 0
        has_hw = hardware["sample_count"] > 0 or hardware["total_energy_drain_uah"] > 0.0
        with open(md_file, "w", encoding="utf-8") as f:
            f.write("# Empirical Research Telemetry Report for PQChat DHT\n\n")
            f.write(f"- **Total recorded outbound packets:** `{traffic['total_outbound']}`\n")
            if has_iv:
                f.write(f"- **Mean Poisson inter-packet interval:** `{iv_ci['mean']:.2f} +/- {iv_ci['ci95_half']:.2f} s` (95% CI)\n")
                f.write(f"- **Coefficient of variation (CV):** `{traffic['cv']:.3f}` (Poisson target = 1.000)\n")
                f.write(f"- **Empirical KL divergence (vs Exp):** `{traffic['kl_divergence_nats']:.4f} nats`\n")
                f.write(f"- **Anderson-Darling statistic:** `A^2 = {traffic['anderson_darling_a2']:.4f}` (`A*^2 = {traffic['anderson_darling_a2_star']:.4f}`, `p = {traffic['anderson_darling_p_value']:.4f}`)\n")
                f.write(f"- **Kolmogorov-Smirnov statistic:** `D_KS = {traffic['kolmogorov_smirnov_d']:.4f}`, `p = {traffic['kolmogorov_smirnov_p_value']:.4f}`\n")
            else:
                f.write("- **Poisson inter-packet intervals:** `N/A (no interval samples)`\n")
            if has_jit:
                f.write(f"- **Mean wake-up timer jitter (Doze Mode):** `{jit['avg']:.1f} +/- {jit['ci95_half']:.1f} ms` (max: `{jit['max']:.1f} ms`)\n")
            else:
                f.write("- **Mean wake-up timer jitter (Doze Mode):** `N/A (no jitter samples)`\n")
            if traffic["unique_target_prefixes"] > 0:
                f.write(f"- **DHT target byte-0 entropy:** `{traffic['entropy_bits']:.3f} / 8.000 bits` ({traffic['entropy_normalized_pct']:.1f}%)\n")
                f.write(f"- **DHT target nibble entropy:** `{traffic['nibble_entropy_bits']:.3f} / 4.000 bits` ({traffic['nibble_entropy_normalized_pct']:.1f}%)\n")
            else:
                f.write("- **DHT target entropy:** `N/A (no target prefix samples)`\n")
            f.write(f"- **Group Masking Coefficient:** `{group['group_masking_coefficient']:.3f}` ({group['group_masking_pct']:.1f}%, recipient correlation `r = {group['recipient_count_correlation']:.3f}`)\n")
            f.write(f"- **Subnet /24 entropy of storing nodes:** `{convergence['subnet_24_entropy_bits']:.3f} bits`\n")
            f.write(f"- **Neutralized anomalies and attack attempts:** `{adversarial['total_adversarial_events']}`\n")
            if has_hw:
                f.write(f"- **Battery energy drain:** `{hardware['battery_drain_uah_per_hour']:.1f} uAh/h` (`{hardware['battery_pct_per_hour']:.2f}%/h`)\n")
                f.write(f"- **Energy overhead per delivered real message:** `{hardware['energy_overhead_uah_per_delivered_msg']:.2f} +/- {oh_ci['ci95_half']:.2f} uAh/msg`\n\n")
            else:
                f.write("- **Battery energy drain:** `N/A (no Android hardware battery sensor samples)`\n")
                f.write("- **Energy overhead per delivered real message:** `N/A`\n\n")

            if self.dataset.loopback_rows or self.dataset.testbed_correlation_rows or self.dataset.adversarial_sim_rows or self.dataset.threat_sim_rows or self.dataset.blinded_experiment_rows:
                f.write("## CI Empirical & Simulation Benchmarks\n\n")
                if self.dataset.loopback_rows:
                    f.write(f"- **Real DHT Loopback Samples:** `{len(self.dataset.loopback_rows)}`\n")
                if self.dataset.testbed_correlation_rows:
                    f.write(f"- **Testbed Correlation Trials (150 Nodes):** `{len(self.dataset.testbed_correlation_rows)}`\n")
                if self.dataset.adversarial_sim_rows:
                    f.write(f"- **Adversarial Simulation Metrics:** `{len(self.dataset.adversarial_sim_rows)}`\n")
                if self.dataset.threat_sim_rows:
                    f.write(f"- **Threat Model Simulation Postures:** `{len(self.dataset.threat_sim_rows)}`\n")
                if self.dataset.blinded_experiment_rows:
                    f.write(f"- **Blinded Private DHT Experiment Evaluations:** `{len(self.dataset.blinded_experiment_rows)}`\n")
                f.write("\n")

        # 10. Optional CI Empirical Benchmarks LaTeX table (Loopback, 150-Node Testbed, Adversarial Suite, Dual-Stack)
        if self.dataset.loopback_rows or self.dataset.testbed_correlation_rows or self.dataset.adversarial_sim_rows or self.dataset.dual_stack_summary_rows:
            table_ci = os.path.join(self.output_dir, "table_ci_empirical_benchmarks.tex")
            with open(table_ci, "w", encoding="utf-8") as f:
                f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
                f.write("\\begin{table}[htbp]\n\\centering\\small\n")
                f.write("\\caption{CI Nightly empirical benchmarks: live Mainline DHT loopback and 150-node testbed analysis}\n")
                f.write("\\label{tab:ci_empirical_benchmarks}\n")
                f.write("\\begin{tabular}{llrr}\n\\toprule\n")
                f.write("\\textbf{Benchmark Domain} & \\textbf{Scenario / Environment} & \\textbf{Samples} & \\textbf{Primary Metric (95\\% CI)} \\\\\n\\midrule\n")

                if self.dataset.loopback_rows:
                    by_env: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
                    for row in self.dataset.loopback_rows:
                        if row.get("data_source", "MEASURED").upper() == "MEASURED":
                            by_env[row.get("network_environment") or "UNKNOWN"].append(row)
                    for env, rows in sorted(by_env.items()):
                        succ = sum(1 for r in rows if _parse_bool(r.get("delivery_success"), False))
                        rtts = [_safe_float(r.get("rtt_total_ms"), 0.0) for r in rows if _parse_bool(r.get("delivery_success"), False)]
                        rtt_ci = compute_mean_ci95([x for x in rtts if x > 0.0])
                        safe_env = env.replace("_", "\\_")
                        rate = (succ / len(rows) * 100.0) if rows else 0.0
                        f.write(f"Live DHT Loopback & {safe_env} ({rate:.1f}\\% succ.) & {len(rows)} & {_format_ci95(rtt_ci['mean'], rtt_ci['ci95_half'], 1, 'ms')} \\\\\n")

                for row in self.dataset.dual_stack_summary_rows:
                    backend = str(row.get("backend") or "UNKNOWN").replace("_", "\\_")
                    env_lbl = str(row.get("environment") or "LOCAL\\_CLUSTER").replace("_", "\\_")
                    ops = _safe_int(row.get("total_ops"), 0)
                    succ_pct = _safe_float(row.get("success_rate_pct"), 0.0)
                    p50_put = _safe_float(row.get("put_rtt_p50_ms"), 0.0)
                    f.write(f"Dual-Stack ({env_lbl}) & {backend} ({succ_pct:.1f}\\% succ.) & {ops} & PUT $p_{{50}}={p50_put:.0f}$ ms \\\\\n")

                if self.dataset.testbed_correlation_rows:
                    by_posture: Dict[str, List[float]] = defaultdict(list)
                    for row in self.dataset.testbed_correlation_rows:
                        posture = row.get("posture") or "UNKNOWN"
                        by_posture[posture].append(_safe_float(row.get("top1_accuracy"), 0.0) * 100.0)
                    for posture, vals in sorted(by_posture.items()):
                        p_ci = compute_mean_ci95(vals)
                        safe_posture = posture.replace("_", "\\_")
                        f.write(f"150-Node Testbed & {safe_posture} (Top-1) & {len(vals)} & {_format_ci95(p_ci['mean'], p_ci['ci95_half'], 1, '\\%')} \\\\\n")

                for row in self.dataset.adversarial_sim_rows:
                    cat = (row.get("metric_category") or "UNKNOWN").replace("_", "\\_")
                    param = (row.get("attack_parameter") or "metric").replace("_", "\\_")
                    val = str(row.get("value") or "0")
                    mit = str(row.get("mitigated") or "--")
                    f.write(f"Adversarial Suite & {cat}: {param} & 1 & {val} (mitigated={mit}) \\\\\n")

                f.write("\\bottomrule\n\\end{tabular}\n\\end{table}\n")

        # 11. libp2p Out-of-Band vs Bep44MutableStorage Chunk Correlation & Convergence Tables
        table_libp2p_bep44 = os.path.join(self.output_dir, "table_libp2p_bep44_convergence.tex")
        with open(table_libp2p_bep44, "w", encoding="utf-8") as f:
            f.write("% Requires \\usepackage{booktabs} in LaTeX preamble\n")
            f.write(self.build_libp2p_bep44_latex_tables(chunk_corr_data, oob_conv_data))

    def _compute_empirical_emission_correlation_matrix(self) -> Optional[List[List[float]]]:
        """Computes a 4x4 Pearson correlation matrix across 10s emission bins from empirical packet events."""
        if len(self.dataset.packet_events) < 20:
            return None
        bins: Dict[int, List[float]] = defaultdict(lambda: [0.0, 0.0, 0.0, 0.0])
        for p in self.dataset.packet_events:
            ts = _safe_int(p.get("timestampEpochMs") or p.get("timestamp_epoch_ms"), -1)
            if ts < 0:
                continue
            bucket = ts // 10000
            role = (p.get("role") or p.get("packet_role") or "").upper()
            if "COVER_ACK" in role or "ACK" in role:
                bins[bucket][3] += 1.0
            elif "DUMMY" in role or "COVER" in role:
                bins[bucket][2] += 1.0
            elif "INBOUND" in role or "POLL" in role or "DELIVER" in role:
                bins[bucket][1] += 1.0
            else:
                bins[bucket][0] += 1.0
        if len(bins) < 5:
            return None
        series = [[bins[b][idx] for b in sorted(bins.keys())] for idx in range(4)]
        if sum(sum(s) for s in series) <= 0.0:
            return None
        matrix: List[List[float]] = []
        for i in range(4):
            row_vals: List[float] = []
            for j in range(4):
                if i == j:
                    row_vals.append(1.0)
                else:
                    row_vals.append(compute_pearson_correlation(series[i], series[j])["r"])
            matrix.append(row_vals)
        return matrix

    def _save_figure(self, fig: Any, base_name: str) -> List[str]:
        """Saves a matplotlib figure in both vector PDF and 300 DPI PNG formats."""
        saved = []
        for ext in ("pdf", "png"):
            out_path = os.path.join(self.output_dir, f"{base_name}.{ext}")
            fig.savefig(out_path, dpi=300, bbox_inches="tight")
            saved.append(out_path)
        plt.close(fig)
        return saved

    def generate_plots(
        self,
        traffic: Dict[str, Any],
        network: Dict[str, Any],
        retention: List[Dict[str, Any]],
        group: Dict[str, Any],
        convergence: Dict[str, Any],
        hardware: Dict[str, Any],
        km_curves: Optional[Dict[str, List[Dict[str, float]]]] = None,
        chunk_corr: Optional[Dict[str, Any]] = None,
        oob_conv: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """Generates publication-ready PDF and PNG figures for the Master's Thesis."""
        if not HAS_MATPLOTLIB:
            print("Notice: matplotlib not installed; skipping graphic plot generation.")
            return []

        generated_files: List[str] = []
        km_data = km_curves if km_curves is not None else self.analyze_kaplan_meier_survival()

        # 1. Kaplan-Meier Survival Curves & Replica Survival Distribution (k_alive / K)
        mode_styles = {
            "NO_REPUBLISH": ("No Republishing (Control)", "#C62828", "--"),
            "OWN_REPUBLISH": ("Own Republish (Sender)", "#1565C0", "-."),
            "CROWD_REPUBLISH": ("Crowd Republish (Blind Cooperative)", "#2E7D32", "-"),
        }
        has_km_or_ret = any(km_data.get(m) for m in REPUBLISH_MODES) or any(r["total_samples"] > 0 for r in retention)
        if has_km_or_ret:
            fig, (ax_km, ax_rep) = plt.subplots(1, 2, figsize=(12.5, 4.8))

            # Panel A: Kaplan-Meier S(t) with Greenwood 95% CI bands
            max_km_h = max(
                (p["time_hours"] for m in REPUBLISH_MODES for p in km_data.get(m, [])),
                default=24.0,
            )
            for mode in REPUBLISH_MODES:
                pts = km_data.get(mode, [])
                if not pts:
                    continue
                label, color, ls = mode_styles[mode]
                ts = [p["time_hours"] for p in pts]
                surv = [p["survival"] * 100.0 for p in pts]
                low = [p["ci95_low"] * 100.0 for p in pts]
                high = [p["ci95_high"] * 100.0 for p in pts]
                ax_km.step(ts, surv, where="post", color=color, linestyle=ls, linewidth=2.2, label=label)
                ax_km.fill_between(ts, low, high, step="post", color=color, alpha=0.14)

            ax_km.set_xlabel("Elapsed Time Since Initial PUT [hours]", fontsize=10, fontweight="bold")
            ax_km.set_ylabel("Kaplan-Meier Survival S(t) [%]", fontsize=10, fontweight="bold")
            ax_km.set_title("A. Kaplan-Meier BEP 44 Survival (95% CI)", fontsize=11, fontweight="bold")
            ax_km.set_ylim(-5, 105)
            ax_km.set_xlim(0, max(25.0, max_km_h * 1.06))
            ax_km.grid(True, linestyle=":", alpha=0.6)
            ax_km.legend(loc="lower left", fontsize=8.5, frameon=True)

            # Panel B: Replica survival k_alive / K across measured horizons with 95% CI
            by_label: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
            for r in retention:
                by_label[r["horizon_label"]][r["republish_mode"]] = r

            measured_horizon_pairs = sorted(
                {
                    (r["horizon_label"], r["horizon_hours"])
                    for r in retention
                    if r.get("total_samples", 0) > 0
                },
                key=lambda item: item[1],
            )
            all_horizon_pairs = sorted(
                {(r["horizon_label"], r["horizon_hours"]) for r in retention},
                key=lambda item: item[1],
            )
            horizon_pairs = measured_horizon_pairs or all_horizon_pairs
            horizons_labels = [hl for hl, _ in horizon_pairs] if horizon_pairs else [h[0] for h in CANONICAL_HORIZONS]
            active_modes = [
                m for m in REPUBLISH_MODES
                if any(by_label.get(hl, {}).get(m, {}).get("total_samples", 0) > 0 for hl in horizons_labels)
            ] or list(REPUBLISH_MODES)

            x_idx = list(range(len(horizons_labels)))
            n_modes = len(active_modes)
            width = 0.25 if n_modes >= 3 else (0.34 if n_modes == 2 else 0.5)
            offsets = {
                mode: (idx - (n_modes - 1) / 2.0) * width
                for idx, mode in enumerate(active_modes)
            }

            for mode in active_modes:
                label, color, _ = mode_styles[mode]
                means = []
                low_errs = []
                high_errs = []
                for hl in horizons_labels:
                    rec = by_label.get(hl, {}).get(mode, {})
                    if rec.get("total_samples", 0) > 0:
                        mean_pct = rec["mean_replica_survival_ratio"] * 100.0
                        half_pct = rec["replica_ci95_half"] * 100.0
                        means.append(mean_pct)
                        low_errs.append(min(mean_pct, half_pct))
                        high_errs.append(min(max(0.0, 100.0 - mean_pct), half_pct))
                    else:
                        means.append(0.0)
                        low_errs.append(0.0)
                        high_errs.append(0.0)
                xs = [xi + offsets[mode] for xi in x_idx]
                ax_rep.bar(
                    xs,
                    means,
                    width=width,
                    yerr=[low_errs, high_errs],
                    capsize=3,
                    color=color,
                    alpha=0.85,
                    label=label,
                )

            ax_rep.set_xticks(x_idx)
            ax_rep.set_xticklabels(horizons_labels, fontsize=9)
            ax_rep.set_xlabel("Time Horizon Since Initial PUT", fontsize=10, fontweight="bold")
            ax_rep.set_ylabel("Replica Survival Ratio k_alive / K [%]", fontsize=10, fontweight="bold")
            span_label = f"{horizons_labels[0]} - {horizons_labels[-1]}" if len(horizons_labels) >= 2 else horizons_labels[0]
            ax_rep.set_title(f"B. Replica Survival Distribution ({span_label})", fontsize=11, fontweight="bold")
            ax_rep.set_ylim(0, 110)
            ax_rep.grid(True, axis="y", linestyle=":", alpha=0.6)
            ax_rep.legend(loc="upper right", fontsize=8.5, frameon=True)

            plt.tight_layout()
            generated_files.extend(self._save_figure(fig, "fig_kaplan_meier_survival"))

        # 2. Poisson Delta-t Distribution (Histogram vs Exp PDF, CDF, and Q-Q Plot)
        intervals = traffic.get("intervals_sec", [])
        if len(intervals) >= 5:
            mean_sec = traffic["mean_interval_sec"]
            rate_hat = 1.0 / mean_sec if mean_sec > 0 else 1.0
            sorted_intervals = sorted(intervals)
            n = len(sorted_intervals)

            fig, (ax_pdf, ax_cdf, ax_qq) = plt.subplots(1, 3, figsize=(15, 4.4))

            # Panel A: Empirical Histogram vs Exp(lambda_hat) PDF
            bins = min(25, max(6, int(math.sqrt(n))))
            ax_pdf.hist(sorted_intervals, bins=bins, density=True, color="#42A5F5", edgecolor="#0D47A1", alpha=0.65, label="Empirical Delta-t")
            max_x = max(sorted_intervals) if sorted_intervals[-1] > 0 else 1.0
            grid_x = [max_x * k / 120.0 for k in range(121)]
            pdf_y = [rate_hat * math.exp(-rate_hat * x) for x in grid_x]
            ax_pdf.plot(grid_x, pdf_y, color="#C62828", linewidth=2.2, label=f"Exp(lambda={rate_hat:.4f} 1/s)")
            ax_pdf.set_xlabel("Inter-packet Interval Delta-t [s]", fontsize=9.5, fontweight="bold")
            ax_pdf.set_ylabel("Probability Density", fontsize=9.5, fontweight="bold")
            ax_pdf.set_title(
                f"A. Interval Density (D_KL={traffic['kl_divergence_nats']:.4f} nats)",
                fontsize=10.5,
                fontweight="bold",
            )
            ax_pdf.grid(True, linestyle=":", alpha=0.6)
            ax_pdf.legend(fontsize=8.5)

            # Panel B: Empirical CDF vs Theoretical CDF
            emp_cdf = [(i + 1) / n for i in range(n)]
            theo_cdf = [1.0 - math.exp(-rate_hat * x) for x in sorted_intervals]
            ax_cdf.plot(sorted_intervals, emp_cdf, color="#1565C0", linewidth=2.0, label="Empirical CDF F_n(t)")
            ax_cdf.plot(sorted_intervals, theo_cdf, color="#D84315", linestyle="--", linewidth=2.0, label="Poisson Model 1 - exp(-lambda*t)")
            ax_cdf.set_xlabel("Inter-packet Interval Delta-t [s]", fontsize=9.5, fontweight="bold")
            ax_cdf.set_ylabel("Cumulative Probability", fontsize=9.5, fontweight="bold")
            ax_cdf.set_title(
                f"B. CDF Fit (A^2={traffic['anderson_darling_a2']:.3f}, D_KS={traffic['kolmogorov_smirnov_d']:.3f})",
                fontsize=10.5,
                fontweight="bold",
            )
            ax_cdf.grid(True, linestyle=":", alpha=0.6)
            ax_cdf.legend(fontsize=8.5)

            # Panel C: Q-Q Plot
            theo_quantiles = [-math.log(1.0 - (i + 0.5) / n) / rate_hat for i in range(n)]
            ax_qq.scatter(theo_quantiles, sorted_intervals, color="#2E7D32", alpha=0.65, s=16, label="Empirical Quantiles")
            max_q = max(max(theo_quantiles), max(sorted_intervals))
            ax_qq.plot([0, max_q], [0, max_q], "r--", linewidth=1.8, label="Reference y = x")
            ax_qq.set_xlabel("Theoretical Exp(lambda) Quantiles [s]", fontsize=9.5, fontweight="bold")
            ax_qq.set_ylabel("Empirical Quantiles [s]", fontsize=9.5, fontweight="bold")
            ax_qq.set_title(
                f"C. Poisson Q-Q (p_AD={traffic['anderson_darling_p_value']:.3f}, p_KS={traffic['kolmogorov_smirnov_p_value']:.3f})",
                fontsize=10.5,
                fontweight="bold",
            )
            ax_qq.grid(True, linestyle=":", alpha=0.6)
            ax_qq.legend(fontsize=8.5)

            plt.tight_layout()
            generated_files.extend(self._save_figure(fig, "fig_poisson_delta_t_distribution"))

        # 3. Privacy vs Battery Trade-off
        fig, ax_left = plt.subplots(figsize=(7.8, 4.8))
        lambdas = [1.0 / 960.0, 1.0 / 480.0, 1.0 / 240.0, 1.0 / 120.0, 1.0 / 60.0]
        mean_delays_s = [1.0 / lam for lam in lambdas]
        # Normalized privacy/indistinguishability index anchored to entropy & Poisson emission rate
        model_privacy_pct = [min(99.0, 55.0 + 42.0 * (1.0 - math.exp(-lam * 360.0))) for lam in lambdas]
        base_uah = hardware.get("battery_drain_uah_per_hour", 0.0)
        scale_uah = base_uah if base_uah > 0 else 1150.0
        model_drain_uah = [scale_uah * (0.25 + 0.75 * (lam / (1.0 / 480.0))) for lam in lambdas]

        l1 = ax_left.plot(
            mean_delays_s,
            model_drain_uah,
            marker="o",
            linewidth=2.3,
            color="#6A1B9A",
            label="Battery Drain [uAh/h] (Model)",
        )
        ax_left.set_xlabel("Mean Poisson Interval 1/lambda [s]", fontsize=10, fontweight="bold")
        ax_left.set_ylabel("Battery Drain [uAh / h]", fontsize=10, fontweight="bold", color="#6A1B9A")
        ax_left.set_ylim(0, max(model_drain_uah) * 1.18)
        ax_left.tick_params(axis="y", labelcolor="#6A1B9A")
        ax_left.grid(True, linestyle=":", alpha=0.6)

        ax_right = ax_left.twinx()
        l2 = ax_right.plot(
            mean_delays_s,
            model_privacy_pct,
            marker="s",
            linestyle="--",
            linewidth=2.2,
            color="#00695C",
            label="Traffic-Analysis Anonymity Index [%]",
        )
        ax_right.set_ylabel("Anonymity / Masking Score [%]", fontsize=10, fontweight="bold", color="#00695C")
        ax_right.set_ylim(40, 105)
        ax_right.tick_params(axis="y", labelcolor="#00695C")

        # Overlay measured operating points from ResourceProfiler profiles when present
        profiles = hardware.get("profiles", {})
        if profiles:
            meas_x = []
            meas_y = []
            for _, pinfo in profiles.items():
                lam = pinfo.get("lambda", 0.0)
                if lam > 0.0:
                    meas_x.append(1.0 / lam)
                    meas_y.append(pinfo.get("avg_current_ua", 0.0))
            if meas_x:
                ax_left.scatter(meas_x, meas_y, color="#D84315", s=70, zorder=5, label="Measured Profile Drain [uA]")

        for x, y, lam in zip(mean_delays_s, model_drain_uah, lambdas):
            if x <= 80.0:
                ax_left.annotate(f"1/{int(round(1.0/lam))}s", (x, y), textcoords="offset points", xytext=(16, -12), ha="left", fontsize=8)
            else:
                ax_left.annotate(f"1/{int(round(1.0/lam))}s", (x, y), textcoords="offset points", xytext=(0, 8), ha="center", fontsize=8)

        oh_msg = hardware.get("energy_overhead_uah_per_delivered_msg", 0.0)
        deliv_msgs = hardware.get("delivered_real_messages", 0)
        overhead_label = f"Measured Overhead: {oh_msg:.1f} uAh/msg" if deliv_msgs > 0 else "Model Curve, No Empirical Overhead Samples"
        ax_left.set_title(
            f"Privacy vs Battery Trade-Off ({overhead_label})",
            fontsize=11,
            fontweight="bold",
        )
        lines = l1 + l2
        labels = [ln.get_label() for ln in lines]
        ax_left.legend(lines, labels, loc="upper right", fontsize=8.5, frameon=True)
        plt.tight_layout()
        generated_files.extend(self._save_figure(fig, "fig_privacy_vs_battery_tradeoff"))

        # 4. Group Masking Coefficient & Traffic Decorrelation
        fig, (ax_corr, ax_grp) = plt.subplots(1, 2, figsize=(11.5, 4.6))
        corr_matrix = self._compute_empirical_emission_correlation_matrix()
        labels_corr = ["Sender (Out)", "Receiver (In)", "Dummy Traffic", "Cover ACK"]
        if corr_matrix is not None:
            cax = ax_corr.matshow(corr_matrix, cmap="coolwarm", vmin=-1.0, vmax=1.0)
            fig.colorbar(cax, ax=ax_corr, fraction=0.046, pad=0.04)
            for i in range(4):
                for j in range(4):
                    ax_corr.text(
                        j, i, f"{corr_matrix[i][j]:.3f}",
                        ha="center", va="center",
                        color="black" if abs(corr_matrix[i][j]) < 0.5 else "white",
                        fontweight="bold",
                    )
            ax_corr.set_xticks(range(4))
            ax_corr.set_yticks(range(4))
            ax_corr.set_xticklabels(labels_corr, rotation=30, ha="left", fontsize=8.5)
            ax_corr.set_yticklabels(labels_corr, fontsize=8.5)
        else:
            ax_corr.set_xticks([])
            ax_corr.set_yticks([])
            ax_corr.text(
                0.5, 0.5,
                "No empirical emission telemetry available\n(Provide Android/Firebase session export)",
                ha="center", va="center", transform=ax_corr.transAxes,
                fontsize=9.5, color="#555555",
                bbox=dict(boxstyle="round,pad=0.6", facecolor="#F5F5F5", edgecolor="#BDBDBD"),
            )
        ax_corr.set_title("A. Emission Decorrelation Matrix", fontsize=10.5, fontweight="bold", pad=16)

        mask_by_sz = group.get("masking_by_group_size", {})
        if mask_by_sz:
            sizes = sorted(mask_by_sz.keys())
            m_vals = [mask_by_sz[s]["mean"] * 100.0 for s in sizes]
            m_errs = [mask_by_sz[s]["ci95_half"] * 100.0 for s in sizes]
            ax_grp.bar([str(s) for s in sizes], m_vals, yerr=m_errs, capsize=4, color="#1E88E5", alpha=0.88)
        elif group.get("total_group_events", 0) > 0:
            ax_grp.bar(["All"], [group.get("group_masking_pct", 0.0)], color="#1E88E5", alpha=0.88)
        else:
            ax_grp.text(
                0.5, 0.5,
                "No empirical group telemetry available",
                ha="center", va="center", transform=ax_grp.transAxes,
                fontsize=9.5, color="#555555",
                bbox=dict(boxstyle="round,pad=0.6", facecolor="#F5F5F5", edgecolor="#BDBDBD"),
            )
        ax_grp.set_ylim(0, 110)
        ax_grp.set_xlabel("Group Size M [recipients]", fontsize=9.5, fontweight="bold")
        ax_grp.set_ylabel("Group Masking Coefficient [%]", fontsize=9.5, fontweight="bold")
        ax_grp.set_title(
            f"B. Group Masking (N-Corr r={group.get('recipient_count_correlation', 0.0):.3f})",
            fontsize=10.5,
            fontweight="bold",
        )
        ax_grp.grid(True, axis="y", linestyle=":", alpha=0.6)

        plt.tight_layout()
        generated_files.extend(self._save_figure(fig, "fig_correlation_and_group_masking"))

        # 5. libp2p Out-of-Band vs BEP-44 DHT Fragmentation Convergence & Chunk Size Correlation
        corr_data = chunk_corr if chunk_corr is not None else self.analyze_chunk_propagation_correlation()
        conv_data = oob_conv if oob_conv is not None else self.analyze_oob_vs_dht_convergence(chunk_corr=corr_data)
        recs = corr_data.get("records", [])
        if recs:
            fig, (ax_cdf_c, ax_scale) = plt.subplots(1, 2, figsize=(12.5, 4.8))

            oob_cdf = conv_data["cdf_curves"]["libp2p_oob"]
            dht_cdf = conv_data["cdf_curves"]["bep44_dht_fragmentation"]
            ax_cdf_c.plot(
                [p["threshold_ms"] for p in oob_cdf],
                [p["converged_pct"] for p in oob_cdf],
                marker="o",
                linewidth=2.2,
                color="#1565C0",
                label=f"libp2p Out-of-Band (n={conv_data['milestones']['libp2p_oob']['sample_count']})",
            )
            ax_cdf_c.plot(
                [p["threshold_ms"] for p in dht_cdf],
                [p["converged_pct"] for p in dht_cdf],
                marker="s",
                linestyle="--",
                linewidth=2.2,
                color="#C62828",
                label=f"BEP-44 DHT (n={conv_data['milestones']['bep44_dht_fragmentation']['sample_count']})",
            )
            ax_cdf_c.set_xscale("log")
            max_cdf_x = max([10000.0] + [p["threshold_ms"] for p in dht_cdf] + [p["threshold_ms"] for p in oob_cdf])
            ax_cdf_c.set_xlim(40.0, max_cdf_x * 1.15)
            ax_cdf_c.set_xlabel("Latency Threshold [ms, log scale]", fontsize=10, fontweight="bold")
            ax_cdf_c.set_ylabel("Converged Transfers [%]", fontsize=10, fontweight="bold")
            ax_cdf_c.set_title("A. Latency Convergence CDF (libp2p OOB vs BEP-44)", fontsize=10.5, fontweight="bold")
            ax_cdf_c.set_ylim(-5, 105)
            ax_cdf_c.grid(True, linestyle=":", alpha=0.6)
            ax_cdf_c.legend(loc="lower right", fontsize=8.5, frameon=True)

            oob_pts = [r for r in recs if r["layer"] in ("LIBP2P_OOB", "LIBP2P_KADEMLIA")]
            dht_pts = [r for r in recs if r["layer"] == "BEP44_DHT_FRAGMENTATION"]
            pub_pts = [r for r in recs if r["layer"] == "BEP44_PUBLIC_LOOPBACK"]
            if oob_pts:
                ax_scale.scatter(
                    [r["payload_bytes"] / 1024.0 for r in oob_pts],
                    [r["latency_ms"] for r in oob_pts],
                    alpha=0.7,
                    s=28,
                    color="#1565C0",
                    label="libp2p Samples",
                )
            if dht_pts:
                ax_scale.scatter(
                    [r["payload_bytes"] / 1024.0 for r in dht_pts],
                    [r["latency_ms"] for r in dht_pts],
                    alpha=0.55,
                    s=24,
                    color="#C62828",
                    marker="^",
                    label="BEP-44 DHT Frag. Samples",
                )
            if pub_pts:
                ax_scale.scatter(
                    [r["payload_bytes"] / 1024.0 for r in pub_pts],
                    [r["latency_ms"] for r in pub_pts],
                    alpha=0.55,
                    s=24,
                    color="#EF6C00",
                    marker="d",
                    label="BEP-44 Public Loopback (900 B)",
                )
            ax_scale.set_xlabel("Packet / Payload Size [KB]", fontsize=10, fontweight="bold")
            ax_scale.set_ylabel("Propagation Latency [ms]", fontsize=10, fontweight="bold")
            ax_scale.set_title("B. Chunk Propagation vs Packet Size", fontsize=10.5, fontweight="bold")
            ax_scale.grid(True, linestyle=":", alpha=0.6)
            ax_scale.legend(loc="upper right", fontsize=8.5, frameon=True)

            plt.tight_layout()
            generated_files.extend(self._save_figure(fig, "fig_libp2p_oob_vs_dht_convergence"))

        return generated_files


def generate_longitudinal_campaign_plots(
    observations_csv: Path | str,
    republish_events_csv: Optional[Path | str],
    analysis_summary: Dict[str, Any],
    output_dir: Path | str,
) -> List[str]:
    """
    Generate publication-quality longitudinal DHT campaign figures in PNG (300 DPI), PDF, and SVG.

    Produces four figures when ``matplotlib`` is available:
      1. ``fig_km_survival_curves``: Control vs. owner/BlindRepublishPool survival curves.
      2. ``fig_availability_vs_republish_interval``: Availability vs. republish interval with 95%/99%/99.9% SLO thresholds.
      3. ``fig_latency_vs_packet_age``: Read/write latency percentiles binned by elapsed campaign hours.
      4. ``fig_diurnal_availability_heatmap``: Diurnal availability by UTC hour vs. transport/strategy.
    """
    if not HAS_MATPLOTLIB or plt is None:
        return []

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_campaign_id = str(analysis_summary.get("campaign_id") or "").strip()
    obs_path = Path(observations_csv)
    raw_obs_rows = list(csv.DictReader(obs_path.open("r", encoding="utf-8"))) if obs_path.exists() else []
    obs_rows = (
        [r for r in raw_obs_rows if str(r.get("campaign_id", "")) == target_campaign_id]
        if target_campaign_id
        else raw_obs_rows
    )
    rep_rows: List[Dict[str, Any]] = []
    if republish_events_csv:
        rep_path = Path(republish_events_csv)
        if rep_path.exists():
            raw_rep_rows = list(csv.DictReader(rep_path.open("r", encoding="utf-8")))
            rep_rows = (
                [r for r in raw_rep_rows if str(r.get("campaign_id", "")) == target_campaign_id]
                if target_campaign_id
                else raw_rep_rows
            )

    generated: List[str] = []

    def _save_fig(fig: Any, stem: str) -> None:
        for ext in ("png", "pdf", "svg"):
            target = out_dir / f"{stem}.{ext}"
            kwargs: Dict[str, Any] = {"bbox_inches": "tight"}
            if ext == "png":
                kwargs["dpi"] = 300
            fig.savefig(target, **kwargs)
            generated.append(str(target))
        plt.close(fig)

    cohorts = analysis_summary.get("cohorts", [])

    # 1. Kaplan-Meier / Turnbull survival curves (control vs. republishing scenarios).
    fig, ax = plt.subplots(figsize=(8.0, 5.0))
    plotted = 0
    for cohort in cohorts:
        curve = cohort.get("survival", {}).get("curve", [])
        if not curve:
            continue
        xs = [float(pt["time_hours"]) for pt in curve]
        ys = [float(pt["survival"]) * 100.0 for pt in curve]
        label = f"{cohort['cohort_id']} ({cohort['transport']})"
        style = "--" if cohort.get("strategy") == "none" else "-"
        ax.step(xs, ys, where="post", linestyle=style, label=label, linewidth=1.6)
        plotted += 1
    if plotted == 0:
        ax.plot([0.0, 1.0], [100.0, 100.0], label="No survival curves")
    ax.set_xlabel("Elapsed Hours")
    ax.set_ylabel("Survival Probability (%)")
    ax.set_title("DHT Record Survival: Control vs. Republishing")
    ax.set_ylim(-2.0, 104.0)
    ax.grid(True, alpha=0.3)
    if plotted <= 12:
        ax.legend(fontsize=7, loc="lower left")
    _save_fig(fig, "fig_km_survival_curves")

    # 2. Availability vs. republish interval with 95/99/99.9% SLO horizontal markers.
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    grouped_lines: Dict[str, List[Tuple[float, float]]] = {}
    for cohort in cohorts:
        if cohort.get("strategy") == "none":
            continue
        key = f"{cohort['transport']} / {cohort['strategy']} (RS {cohort['rs_k']}/{cohort['rs_n']})"
        grouped_lines.setdefault(key, []).append(
            (float(cohort["republish_interval_hours"]), float(cohort["availability_rate"]) * 100.0)
        )
    for label, pts in sorted(grouped_lines.items()):
        pts_sorted = sorted(pts, key=lambda p: p[0])
        ax.plot([p[0] for p in pts_sorted], [p[1] for p in pts_sorted], marker="o", label=label)
    for slo, color in ((95.0, "#d97706"), (99.0, "#059669"), (99.9, "#2563eb")):
        ax.axhline(slo, linestyle=":", linewidth=1.2, color=color, label=f"SLO {slo:.1f}%")
    ax.set_xlabel("Republish Interval (Hours)")
    ax.set_ylabel("Message Availability (%)")
    ax.set_title("Availability vs. Republish Interval")
    ax.grid(True, alpha=0.3)
    ax.legend(fontsize=7, loc="lower left")
    _save_fig(fig, "fig_availability_vs_republish_interval")

    # 3. Read/write latency vs. packet age (binned elapsed hours).
    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    get_bins: Dict[int, List[float]] = {}
    for row in obs_rows:
        lat = float(row.get("latency_ms", 0.0))
        if lat <= 0.0:
            continue
        age_bin = int(float(row.get("elapsed_hours", 0.0)))
        get_bins.setdefault(age_bin, []).append(lat)
    if get_bins:
        ages = sorted(get_bins.keys())
        p50s = [sorted(get_bins[a])[len(get_bins[a]) // 2] for a in ages]
        p95s = [sorted(get_bins[a])[min(len(get_bins[a]) - 1, int(0.95 * len(get_bins[a])))] for a in ages]
        ax.plot(ages, p50s, label="GET Median (ms)", linewidth=1.6)
        ax.plot(ages, p95s, label="GET p95 (ms)", linestyle="--", linewidth=1.4)
    put_bins: Dict[int, List[float]] = {}
    for row in rep_rows:
        lat = float(row.get("latency_ms", 0.0))
        if lat <= 0.0:
            continue
        age_bin = int(float(row.get("elapsed_hours", 0.0)))
        put_bins.setdefault(age_bin, []).append(lat)
    if put_bins:
        p_ages = sorted(put_bins.keys())
        p_med = [sorted(put_bins[a])[len(put_bins[a]) // 2] for a in p_ages]
        ax.plot(p_ages, p_med, label="PUT Median (ms)", linestyle=":", linewidth=1.5)
    ax.set_xlabel("Packet Age Bucket (Hours)")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("DHT Probe & Republish Latency vs. Packet Age")
    ax.grid(True, alpha=0.3)
    ax.legend(fontsize=8)
    _save_fig(fig, "fig_latency_vs_packet_age")

    # 4. Diurnal availability heatmap (UTC hour of day vs. cohort/transport bucket).
    row_labels = sorted({f"{r['transport']}:{r['strategy']}" for r in obs_rows}) or ["bep44:none"]
    matrix = [[0.0 for _ in range(24)] for _ in row_labels]
    counts = [[0 for _ in range(24)] for _ in row_labels]
    label_idx = {lbl: idx for idx, lbl in enumerate(row_labels)}
    for r in obs_rows:
        probe_utc = str(r.get("probe_utc", ""))
        hour = 0
        if "T" in probe_utc and len(probe_utc) >= 13:
            try:
                hour = max(0, min(23, int(probe_utc.split("T", 1)[1][:2])))
            except ValueError:
                hour = 0
        idx = label_idx.get(f"{r['transport']}:{r['strategy']}", 0)
        matrix[idx][hour] += float(r.get("msg_recoverable", 0))
        counts[idx][hour] += 1
    heat = [
        [(matrix[i][h] / counts[i][h] * 100.0) if counts[i][h] > 0 else float("nan") for h in range(24)]
        for i in range(len(row_labels))
    ]
    fig, ax = plt.subplots(figsize=(9.0, max(3.2, 0.75 * len(row_labels) + 1.5)))
    im = ax.imshow(heat, aspect="auto", vmin=0.0, vmax=100.0)
    ax.set_xticks(list(range(0, 24, 2)))
    ax.set_xticklabels([f"{h:02d}" for h in range(0, 24, 2)])
    ax.set_yticks(list(range(len(row_labels))))
    ax.set_yticklabels(row_labels, fontsize=8)
    ax.set_xlabel("UTC Hour of Day")
    ax.set_title("Diurnal DHT Availability (%)")
    fig.colorbar(im, ax=ax, label="Availability (%)")
    _save_fig(fig, "fig_diurnal_availability_heatmap")

    return generated


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for PQChat DHT academic telemetry analysis and Firebase export fetching."""
    parser = argparse.ArgumentParser(description="PQChat DHT Academic Research Telemetry Analyzer")
    parser.add_argument(
        "--input-dir", "-i",
        action="append",
        dest="inputs",
        default=None,
        help="Directory, ZIP, JSON or CSV (repeatable). AES ZIP prompts for a password or uses PQCHAT_ARCHIVE_PASSWORD.",
    )
    parser.add_argument(
        "--output-dir", "-o",
        type=str,
        default="build/research_analysis",
        help="Output directory for LaTeX booktabs tables, Markdown report, JSON summary, and PDF/PNG plots",
    )
    parser.add_argument("--firebase-project", type=str, default=None, help="Firebase project ID for Cloud Firestore fetch")
    parser.add_argument("--firebase-credentials", type=str, default=None, help="Path to Firebase service account JSON")
    parser.add_argument("--firebase-token", type=str, default=None, help="OAuth2 Bearer access token for Firestore REST API")
    parser.add_argument("--firestore-collection", type=str, default="research_sessions", help="Firestore collection name")
    parser.add_argument("--firestore-emulator", type=str, default=None, help="Local Firestore emulator host:port")
    parser.add_argument("--session-id", type=str, default=None, help="Filter fetched Firebase documents by sessionId")
    parser.add_argument("--download-dir", type=str, default=None, help="Optional directory to save downloaded Firebase JSON/ZIP bundles")
    parser.add_argument("--latex", action="store_true", default=True, help="Generate LaTeX booktabs tables")
    parser.add_argument("--no-latex", action="store_false", dest="latex", help="Skip LaTeX table generation")
    parser.add_argument("--thesis-tex", type=str, default=None, help="Optional path to generate unified thesis statistical results .tex")
    parser.add_argument(
        "--republish-tables-tex",
        type=str,
        default=None,
        help="Optional path to update republish_study_tables.tex with libp2p and Bep44MutableStorage tables",
    )
    parser.add_argument(
        "--update-republish-tables",
        action="store_true",
        help="Update docs/measurements/republish_study/republish_study_tables.tex in place",
    )
    parser.add_argument("--plots", action="store_true", default=True, help="Generate PDF and PNG publication plots")
    parser.add_argument("--no-plots", action="store_false", dest="plots", help="Skip plot generation")
    parser.add_argument(
        "--campaign-dir",
        type=str,
        default=None,
        help="Optional Tier-4 longitudinal campaign directory to analyze & plot instead of device telemetry bundles",
    )
    args = parser.parse_args(argv)

    if args.campaign_dir:
        from tools.republish_study import analyze_longitudinal_campaign

        camp_dir = Path(args.campaign_dir)
        out_dir = Path(args.output_dir)
        summary = analyze_longitudinal_campaign(state_dir=camp_dir, output_dir=out_dir)
        if args.plots:
            plots = generate_longitudinal_campaign_plots(
                observations_csv=camp_dir / "observations.csv",
                republish_events_csv=camp_dir / "republish_events.csv",
                analysis_summary=summary,
                output_dir=out_dir / "figures",
            )
            print(f"[OK] Generated {len(plots)} campaign figure files in {out_dir / 'figures'}")
        print(f"[OK] Longitudinal campaign analyzed: {summary['campaign_id']}")
        return 0

    dataset = ResearchDataset(password_provider=read_archive_password)
    fetch_summary: Optional[Dict[str, Any]] = None

    use_firebase = any([
        args.firebase_project,
        args.firebase_credentials,
        args.firebase_token,
        args.firestore_emulator,
    ])
    if use_firebase:
        fetcher = FirebaseResearchFetcher(
            project_id=args.firebase_project,
            credentials_path=args.firebase_credentials,
            access_token=args.firebase_token,
            collection=args.firestore_collection,
            emulator_host=args.firestore_emulator,
        )
        docs = fetcher.fetch_documents(session_filter=args.session_id)
        fetch_summary = dataset.load_from_firestore_documents(docs, download_dir=args.download_dir)
        print(
            f"Fetched {fetch_summary['documents_loaded']} Firestore docs, "
            f"extracted {fetch_summary['zip_bundles_extracted']} ZIP bundle(s)."
        )

    inputs = args.inputs or ([] if use_firebase else ["."])
    for inp in inputs:
        dataset.load_from_directory_or_zip(inp)

    try:
        dataset.validate_integrity()
    except DatasetIntegrityError as exc:
        print(f"ERROR: Dataset integrity check failed; aborting result generation: {exc}", file=sys.stderr)
        return 1

    analyzer = ResearchAnalyzer(dataset, args.output_dir)
    traffic = analyzer.analyze_traffic_shaping()
    network = analyzer.analyze_network_rtt()
    retention = analyzer.analyze_retention_survival()
    km_curves = analyzer.analyze_kaplan_meier_survival()
    group = analyzer.analyze_group_chat()
    convergence = analyzer.analyze_kademlia_convergence()
    adversarial = analyzer.analyze_adversarial_threats()
    hardware = analyzer.analyze_hardware_battery()
    transport_cmp = analyzer.analyze_transport_comparison()
    chunk_corr = analyzer.analyze_chunk_propagation_correlation()
    oob_conv = analyzer.analyze_oob_vs_dht_convergence(chunk_corr=chunk_corr)
    analyzer.export_convergence_artifacts(oob_conv, chunk_corr)

    if args.latex:
        analyzer.generate_latex_tables(
            traffic,
            network,
            retention,
            group,
            convergence,
            adversarial,
            hardware,
            chunk_corr=chunk_corr,
            oob_conv=oob_conv,
        )

    republish_tex_target = args.republish_tables_tex
    if args.update_republish_tables and not republish_tex_target:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        republish_tex_target = os.path.join(repo_root, "docs", "measurements", "republish_study", "republish_study_tables.tex")
    if republish_tex_target:
        analyzer.export_republish_study_tables(republish_tex_target, chunk_corr, oob_conv)

    if args.thesis_tex:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from scripts.generate_docs_tables import generate_thesis_statistical_results
        generate_thesis_statistical_results(repo_root, args.thesis_tex)

    plot_files: List[str] = []
    if args.plots:
        plot_files = analyzer.generate_plots(
            traffic,
            network,
            retention,
            group,
            convergence,
            hardware,
            km_curves=km_curves,
            chunk_corr=chunk_corr,
            oob_conv=oob_conv,
        )

    clean_chunk_corr = {k: v for k, v in chunk_corr.items() if k != "records"}
    summary_file = os.path.join(args.output_dir, "research_summary.json")
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "firebase_fetch": fetch_summary,
                "traffic": {k: v for k, v in traffic.items() if k not in ("intervals_sec", "jitters_ms")},
                "network": network,
                "retention": retention,
                "kaplan_meier": km_curves,
                "group": group,
                "convergence": convergence,
                "adversarial": adversarial,
                "hardware": hardware,
                "transport_comparison": transport_cmp,
                "chunk_propagation_correlation": clean_chunk_corr,
                "oob_vs_dht_convergence": oob_conv,
                "generated_plots": plot_files,
                "ci_benchmarks": {
                    "loopback_rows": len(dataset.loopback_rows),
                    "testbed_correlation_rows": len(dataset.testbed_correlation_rows),
                    "adversarial_sim_rows": len(dataset.adversarial_sim_rows),
                },
                "checksum_failures": dataset.checksum_failures,
            },
            f,
            indent=2,
        )

    print(f"Research analysis successfully finished. Results written to: {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
