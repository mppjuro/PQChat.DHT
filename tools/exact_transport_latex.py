#!/usr/bin/env python3
"""Convert raw lab CSV segments or Firestore session JSON to a LaTeX table."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def collect(paths):
    """Pool counts and durations across CSV segments or independent upload snapshots."""
    totals = defaultdict(lambda: [0, 0, 0, 0, 0])
    for path in paths:
        with path.open(encoding="utf-8", newline="") as source:
            if path.suffix.lower() == ".json":
                document = json.load(source)
                metrics = document.get("metrics", document)
                for series, summary in metrics["exactTransportMetricsV1"].items():
                    for index, field in enumerate(("count", "outcomes", "successes", "durationNs", "handoffNs")):
                        totals[series][index] += summary[field]
            else:
                for row in csv.DictReader(source):
                    count = totals[row["series"]]
                    count[0] += 1
                    if row["success"]:
                        count[1] += 1
                        count[2] += int(row["success"])
                    count[3] += int(row["duration_ns"])
                    count[4] += int(row["handoff_ns"])
    return totals


def render(totals):
    """Render pooled counts, percentages, and arithmetic means in milliseconds."""
    lines = [
        r"\begin{tabular}{lrrrr}",
        r"Series & $n$ & Success (\%) & Mean (ms) & Handoff (ms) \\",
        r"\hline",
    ]
    for series, (count, outcomes, successes, duration, handoff) in sorted(totals.items()):
        label = series.replace("_", r"\_").replace(".", " / ")
        rate = f"{100 * successes / outcomes:.2f}" if outcomes else "--"
        mean = f"{duration / count / 1_000_000:.3f}"
        transition = f"{handoff / count / 1_000_000:.3f}" if series.startswith(("FALLBACK.", "CIRCUIT_BYPASS.")) else "--"
        lines.append(f"{label} & {count} & {rate} & {mean} & {transition} " + r"\\")
    lines.append(r"\end{tabular}")
    return "\n".join(lines)


def main():
    """Read one or more exact-metrics inputs and write LaTeX to stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path, help="CSV segments or independent Firestore session snapshots")
    args = parser.parse_args()
    totals = collect(args.inputs)
    if not totals:
        parser.error("No exact transport measurements found")
    print(render(totals))


if __name__ == "__main__":
    main()
