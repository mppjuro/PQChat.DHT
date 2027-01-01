"""Run isolated Android delivery workloads and summarize paired, source-labelled results."""

import argparse
import csv
import itertools
import json
import math
import os
import random
import statistics
import subprocess
from pathlib import Path

#: Separate application ID for the opt-in Android test variant.
PACKAGE = "org.pqchat.dht.tier5"
#: Android-only runner uses an empty Application without background services.
RUNNER = PACKAGE + ".test/org.pqchat.dht.performance.IsolatedRunner"
#: Each coding shard covers both emission rates and the full polling and refresh matrix.
CODINGS = ("off", "2of3", "3of5")
#: Factor order used in summary and detailed result files.
FACTORS = ("coding", "rate", "poll", "refresh")
#: Three independent bursts per configuration, paired by random scheduling seed.
SEEDS = (713, 714, 715)


def cases(coding: str) -> list[dict]:
    """Counterbalance execution order, keeping the schedule reproducible."""
    plan = [dict(zip((*FACTORS, "seed"), values)) for values in itertools.product(
        [coding], ["0.25", "1.0"], ["adaptive", "constant"], ["none", "once"], SEEDS)]
    random.Random(420).shuffle(plan)
    return plan


def adb(*args: str, timeout: int = 45) -> str:
    """Run on one attached lab device, without exporting logs or device identifiers."""
    result = subprocess.run(["adb", *args], capture_output=True, timeout=timeout, text=True)
    if result.returncode:
        raise RuntimeError(f"ADB {args[0]} failed with status {result.returncode}")
    return result.stdout.strip()


def wakeups(checkin: str) -> int | None:
    """Read since-charge APK wakeup alarm counts, excluding other packages and services."""
    values = []
    for row in csv.reader(checkin.splitlines()):
        if len(row) >= 6 and row[2:4] == ["l", "apk"] and row[5] == PACKAGE:
            values.append(int(row[4]))
    # APK rows repeat the package count once per service.
    return max(values) if values else None


def run_case(config: dict, device: str) -> dict:
    """Collect a single two-minute measurement and verify identity and sensor provenance."""
    adb("shell", "run-as", PACKAGE, "rm", "-f", "files/tier5.json")
    before = wakeups(adb("shell", "dumpsys", "batterystats", "--checkin", PACKAGE))
    extras = [part for key, value in config.items() for part in ("-e", key, str(value))]
    result = adb("shell", "am", "instrument", "-w", "-e", "class",
                 "org.pqchat.dht.performance.DeliveryProfileTest", "-e", "timeout_msec", "210000",
                 *extras, RUNNER, timeout=240)
    if "OK (1 test)" not in result or "FAILURES!!!" in result:
        raise RuntimeError(f"Instrumentation failed for {config}")
    after = wakeups(adb("shell", "dumpsys", "batterystats", "--checkin", PACKAGE))
    row = json.loads(adb("exec-out", "run-as", PACKAGE, "cat", "files/tier5.json"))
    if any(row[key] != value for key, value in config.items()):
        raise ValueError("Stale instrumentation result")
    row["alarm_wakeups"] = after - before if before is not None and after is not None and after >= before else None
    if device == "emulator":
        row["energy_nwh"] = row["charge_uah"] = None
    elif row["powered"]:
        raise RuntimeError("Physical battery measurements need an unplugged lab device")
    row.update(device=device, source="measured_android_loopback", commit=os.environ.get("GITHUB_SHA", "local"))
    return row


def collect(device: str, coding: str, output: Path) -> None:
    """Reject the wrong hardware and store only synthetic data and numeric counters."""
    qemu = any(adb("shell", "getprop", prop) == "1" for prop in ("ro.kernel.qemu", "ro.boot.qemu"))
    if qemu != (device == "emulator"):
        raise RuntimeError("Unexpected device type")
    api = adb("shell", "getprop", "ro.build.version.sdk")
    if not api.isdigit():
        raise RuntimeError("Missing Android build identity")
    output.mkdir(parents=True, exist_ok=True)
    with (output / f"{device}-{coding}.jsonl").open("w", encoding="utf-8") as file:
        for index, config in enumerate(cases(coding), 1):
            print(f"{device} {coding} case {index}: {config}", flush=True)
            row = run_case(config, device)
            if row["android_api"] != int(api):
                raise ValueError("Unexpected Android API level")
            file.write(json.dumps(row, sort_keys=True) + "\n")
            file.flush()


def percentile(samples: list[int], quantile: float) -> int | None:
    """Nearest-rank quantile among delivered messages only."""
    return sorted(samples)[math.ceil(len(samples) * quantile) - 1] if samples else None


def summarize(rows: list[dict], device: str) -> list[dict]:
    """Reject incomplete matrices and aggregate replicas without pooling device types."""
    plan = [case for coding in CODINGS for case in cases(coding)]
    keys = (*FACTORS, "seed")
    expected = {tuple(case[k] for k in keys) for case in plan}
    if len(rows) != len(expected) or {tuple(row[k] for k in keys) for row in rows} != expected:
        raise ValueError("Missing, duplicated or unexpected Tier 5 trial")
    if len({r["commit"] for r in rows}) != 1:
        raise ValueError("Mixed commit identities")
    if len({r["android_api"] for r in rows}) != 1 or rows[0]["android_api"] < 26:
        raise ValueError("Invalid or mixed Android API levels")
    for row in rows:
        if row["source"] != "measured_android_loopback" or row["device"] != device:
            raise ValueError("Mismatched measurement source")
        if device == "emulator" and (row["energy_nwh"] is not None or row["charge_uah"] is not None):
            raise ValueError("Emulator energy cannot be measured")
        if device == "physical" and row["powered"]:
            raise ValueError("Powered phone")
        if any(not isinstance(row[k], int) or row[k] <= 0 for k in (
            "writes", "timer_resumes", "elapsed_ms", "cpu_ms", "poll_batches", "peak_pss_kib", "bytes", "queue_peak"
        )) or row["elapsed_ms"] < 120000:
            raise ValueError("Invalid resource counters")
        if not (0 <= row["queue_end"] <= row["queue_peak"] and 0 <= row["refresh_writes"] <= row["writes"]):
            raise ValueError("Inconsistent queue or refresh counters")
        if row["refresh"] == "none" and row["refresh_writes"]:
            raise ValueError("Unexpected refresh")
        for counter in ("charge_uah", "energy_nwh", "alarm_wakeups"):
            sample = row[counter]
            if sample is not None and (type(sample) is not int or sample < int(counter != "alarm_wakeups")):
                raise ValueError("Invalid sensor value")
        for kind in ("direct", "groups"):
            if len(row[kind]) != 3 or any(v is not None and (not isinstance(v, int) or not 0 < v <= 120000)
                                          for v in row[kind]):
                raise ValueError("Invalid latency samples")
    out = []
    for key, group in itertools.groupby(sorted(rows, key=lambda r: tuple(r[k] for k in FACTORS)),
                                        key=lambda r: tuple(r[k] for k in FACTORS)):
        trials = list(group)
        summary = dict(zip(FACTORS, key))
        summary.update(device=device, android_api=trials[0]["android_api"], source=trials[0]["source"], commit=trials[0]["commit"], trials=len(trials))
        for kind in ("direct", "groups"):
            times = [n for row in trials for n in row[kind] if n is not None]
            summary[f"{kind}_sent"] = 3 * len(trials)
            summary[f"{kind}_ok"] = len(times)
            for p in (50, 95, 99):
                summary[f"{kind}_p{p}_ms"] = percentile(times, p / 100)
        for metric in ("elapsed_ms", "bytes", "cpu_ms", "peak_pss_kib", "queue_peak", "queue_end", "poll_batches",
                       "writes", "refresh_writes", "timer_resumes", "alarm_wakeups", "energy_nwh", "charge_uah"):
            observed = [r[metric] for r in trials if r[metric] is not None]
            summary[metric] = statistics.median(observed) if len(observed) == len(trials) else None
        out.append(summary)
    for row in out:
        baseline = next(r for r in out if r["coding"] == "off" and all(r[k] == row[k] for k in FACTORS[1:]))
        row["transfer_overhead_pct"] = round(100 * (row["bytes"] / baseline["bytes"] - 1), 2)
    return out


def write_report(folder: Path, device: str) -> None:
    """Generate machine-readable observations and booktabs tables from a complete matrix."""
    rows = [json.loads(line) for path in folder.glob(f"{device}-*.jsonl") for line in path.read_text().splitlines()]
    summary = summarize(rows, device)
    for name, entries in (("measurements", rows), ("summary", summary)):
        with (folder / f"{device}-{name}.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(entries[0]))
            writer.writeheader()
            writer.writerows({k: json.dumps(v) if isinstance(v, list) else v for k, v in entry.items()} for entry in entries)
    md = [f"# Tier 5 Android loopback on {device}", "", f"Revision `{summary[0]['commit']}`, Android API {summary[0]['android_api']}", "",
          "Measured two-minute synthetic bursts. Latencies are milliseconds for successes only. "
          "Each group needs both recipients. Other counters are medians across three trials. "
          "A dash means unavailable. Energy and charge are whole-device sensor deltas.", ""]
    tex = []
    for title, columns in (
        ("Delivery", ("direct_ok", "direct_sent", "direct_p50_ms", "direct_p95_ms", "direct_p99_ms",
                      "groups_ok", "groups_sent", "groups_p50_ms", "groups_p95_ms", "groups_p99_ms")),
        ("Resources", ("bytes", "transfer_overhead_pct", "cpu_ms", "peak_pss_kib", "queue_peak", "queue_end")),
        ("Activity", ("writes", "refresh_writes", "poll_batches", "timer_resumes", "alarm_wakeups", "energy_nwh", "charge_uah")),
    ):
        fields = (*FACTORS, *columns)
        md.extend([f"## {title}", "", "| " + " | ".join(fields) + " |", "|" + "---|" * len(fields)])
        tex.extend([rf"% {title} ({device}), measured Android loopback", r"\resizebox{\linewidth}{!}{%",
                    r"\begin{tabular}{llll" + "r" * len(columns) + "}", r"\toprule",
                    " & ".join(fields).replace("_", r"\_") + r" \\", r"\midrule"])
        for row in summary:
            cells = [str(row[k]) if row[k] is not None else "-" for k in fields]
            md.append("| " + " | ".join(cells) + " |")
            tex.append(" & ".join(cells) + r" \\")
        md.append("")
        tex.extend([r"\bottomrule", r"\end{tabular}}\par", ""])
    (folder / f"{device}.md").write_text("\n".join(md), encoding="utf-8")
    (folder / f"{device}.tex").write_text("\n".join(tex), encoding="utf-8")
    if device == "physical" and not any(r["energy_nwh"] or r["charge_uah"] for r in rows):
        raise ValueError("No physical energy or charge sensor produced a usable delta")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", choices=("emulator", "physical"))
    parser.add_argument("--coding", choices=CODINGS, help="Collect one shard. Omit to summarize all three.")
    parser.add_argument("--output", type=Path, default=Path("build/tier5"))
    options = parser.parse_args()
    if options.coding:
        collect(options.device, options.coding, options.output)
    else:
        write_report(options.output, options.device)
