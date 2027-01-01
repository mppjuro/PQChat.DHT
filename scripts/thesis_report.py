"""Reproduce the Tier 4 figures and tables using only the bundled aggregate data."""

import hashlib
import json
import math
from pathlib import Path

#: Human-readable labels for the accepted measurement environments.
SOURCES = {
    "LIVE_MAINLINE_BEP44": "Live Mainline",
    "LIVE_LIBP2P_OVERLAY": "Live libp2p overlay",
    "TESTBED_BEP44": "BEP-44 testbed",
    "TESTBED_LIBP2P": "libp2p testbed",
    "SIMULATED": "Simulation",
}
#: Republishing policies present in campaign summaries.
STRATEGIES = {
    "owner": "Owner",
    "owner_refresh_same_seq": "Same sequence",
    "blind_pool": "Blind pool",
    "none": "Control",
}


def aggregate(summary: dict) -> dict:
    """Project campaign output onto bounded numbers and known categories only."""
    rows = []
    for cohort in summary["cohorts"]:
        source = cohort["data_source"]
        strategy = cohort["strategy"]
        transport = cohort["transport"]
        if (source not in SOURCES or strategy not in STRATEGIES or transport not in ("bep44", "libp2p")
                or (source != "SIMULATED" and transport.upper() not in source)):
            raise ValueError("Unexpected campaign source or configuration")
        row = dict(data_source=source, strategy=strategy, transport=transport)
        for key in ("rs_k", "rs_n", "n_messages", "n_probes"):
            value = cohort[key]
            if type(value) is not int or not 1 <= value <= 10**10:
                raise ValueError(f"Invalid count for {key}")
            row[key] = value
        if not row["rs_k"] <= row["rs_n"] <= 255:
            raise ValueError("Invalid coding configuration")
        for key in ("republish_interval_hours", "availability_rate", "availability_ci95_low",
                    "availability_ci95_high", "e2e_delivery_rate"):
            value = cohort[key]
            if key == "e2e_delivery_rate" and value is None:
                row[key] = None
                continue
            maximum = 8760 if key == "republish_interval_hours" else 1
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= maximum:
                raise ValueError(f"Invalid measurement for {key}")
            row[key] = value
        if not row["availability_ci95_low"] <= row["availability_rate"] <= row["availability_ci95_high"]:
            raise ValueError("Inconsistent availability interval")
        rows.append(row)
    if not rows or len(rows) > 200:
        raise ValueError("Missing or excessive cohort count")
    return {"cohorts": rows}


def label(row: dict) -> str:
    """Keep strategy, period and coding distinct even for equal rates."""
    strategy = STRATEGIES[row["strategy"]]
    hours = row["republish_interval_hours"]
    coding = f'{row["rs_k"]}/{row["rs_n"]}'
    return f"{strategy} · {hours * 60:g} min · {coding}"


def render(root: Path) -> None:
    """Generate vector PDF, high-resolution PNG and booktabs tables per data source."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcdefaults()

    data = aggregate(json.loads((root / "tier4.json").read_text(encoding="utf-8")))
    out = root / "analysis"
    out.mkdir(exist_ok=True)
    for source, transport in sorted({(r["data_source"], r["transport"]) for r in data["cohorts"]}):
        rows = [r for r in data["cohorts"] if r["data_source"] == source and r["transport"] == transport]
        title = f"{SOURCES[source]} / {transport}"
        for offset in range(0, len(rows), 16):
            page = rows[offset:offset + 16]
            base = out / f"{source.lower()}-{transport}-{1 + offset // 16}"
            table = [r"\begin{table}[htbp]", r"\centering\small",
                     r"\caption{" + title + r". Threshold availability with 95\% Wilson intervals per probe.}",
                     r"\begin{tabular}{lrrrr}", r"\toprule",
                     r"Configuration & Messages & Probes & Available (\%) & E2E (\%) \\", r"\midrule"]
            fig, ax = plt.subplots(figsize=(9, 2.0 + .44 * len(page)), layout="constrained")
            for y, row in enumerate(page):
                mean, low, high = (row["availability_" + key] * 100 for key in
                                   ("rate", "ci95_low", "ci95_high"))
                delivery = row["e2e_delivery_rate"]
                actual = "--" if delivery is None else f"{100 * delivery:.2f}"
                table.append(label(row).replace(" · ", " / ") +
                             f' & {row["n_messages"]} & {row["n_probes"]} & '
                             f'{mean:.2f} [{low:.2f}, {high:.2f}] & {actual}' + r" \\")
                ax.errorbar(mean, y, xerr=[[mean - low], [high - mean]], fmt="o", capsize=4,
                            color="#12635F", ecolor="#388984", markersize=6, linewidth=1.6)
                ax.text(103, y, f"{mean:.2f}%", ha="left", va="center", color="#163052", fontsize=9)
            table.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}", ""])
            base.with_suffix(".tex").write_text("\n".join(table), encoding="utf-8")
            ax.set(yticks=range(len(page)), yticklabels=[label(row) for row in page],
                   xticks=range(0, 101, 20), xlim=(-2, 118), ylim=(len(page) - .4, -.6),
                   xlabel="Threshold availability (%) with 95% Wilson intervals per probe")
            ax.set_title(title, loc="left", fontweight="bold", color="#163052", pad=15)
            ax.grid(axis="x", alpha=.28)
            ax.set_axisbelow(True)
            ax.spines[:].set_visible(False)
            ax.tick_params(length=0, pad=8)
            fig.savefig(base.with_suffix(".pdf"), metadata={"CreationDate": None})
            fig.savefig(base.with_suffix(".png"), dpi=320)
            plt.close(fig)


def digest(path: Path) -> str:
    """Hash one bundle member without decoding its contents."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reproduce(root: Path) -> None:
    """Reject changed source material before regenerating derived analysis."""
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    for name, metadata in manifest["files"].items():
        if not name.startswith("analysis/") and digest(root / name) != metadata["sha256"]:
            raise ValueError(f"Changed bundle input: {name}")
    render(root)
    for name, metadata in manifest["files"].items():
        if name.endswith(".tex") and digest(root / name) != metadata["sha256"]:
            raise ValueError(f"Table drift: {name}")


if __name__ == "__main__":
    reproduce(Path(__file__).resolve().parent)
