"""Matrix, latency, provenance and report regression tests using synthetic fixtures."""

import json
from pathlib import Path

import pytest
import yaml

from scripts import tier5


def fixtures():
    return [dict(case, source="measured_android_loopback", device="emulator", commit="fixture", android_api=35,
                 cpu_ms=1200, peak_pss_kib=8000, bytes=100 if coding == "off" else 140, writes=100,
                 queue_peak=18, queue_end=3, poll_batches=32, timer_resumes=140, alarm_wakeups=None,
                 energy_nwh=None, charge_uah=None, elapsed_ms=120010, powered=True,
                 refresh_writes=2 if case["refresh"] == "once" else 0,
                 direct=[10, 15, 20], groups=[100, 200, None])
            for coding in tier5.CODINGS for case in tier5.cases(coding)]


def test_paired_trial_plan_and_latency_denominators():
    rows = fixtures()
    assert len(rows) == 72
    results = tier5.summarize(rows, "emulator")
    assert len(results) == 24
    for row in results:
        assert row["groups_ok"] == 6 and row["groups_sent"] == 9
        assert row["groups_p50_ms"] == 100
        assert row["groups_p99_ms"] == 200
        assert row["transfer_overhead_pct"] == (0 if row["coding"] == "off" else 40)
        assert row["energy_nwh"] is None
    assert tier5.percentile([], 0.95) is None


@pytest.mark.parametrize("change", [{"energy_nwh": 10}, {"commit": "unknown"}, {"device": "physical"},
                                    {"direct": [1]}, {"source": "simulated"}, {"elapsed_ms": 999}, {"android_api": 29},
                                    {"queue_end": 99}, {"alarm_wakeups": -1}, {"refresh_writes": -1}])
def test_no_mixed_or_incomplete_measurements(change):
    rows = fixtures()
    rows[0].update(change)
    with pytest.raises(ValueError):
        tier5.summarize(rows, "emulator")


def test_missing_or_duplicate_case_blocks_report():
    rows = fixtures()
    for incomplete in (rows[:-1], rows[:-1] + [rows[0]]):
        with pytest.raises(ValueError):
            tier5.summarize(incomplete, "emulator")


def test_wakeups_exclude_other_packages_and_duplicate_service_rows():
    row = f"9,10001,l,apk,3,{tier5.PACKAGE},service"
    assert tier5.wakeups("9,10001,l,apk,2,example,service") is None
    assert tier5.wakeups(row + "\n" + row) == 3


def test_summary_tables_and_workflow(tmp_path):
    (tmp_path / "emulator-fixture.jsonl").write_text("\n".join(map(json.dumps, fixtures())))
    tier5.write_report(tmp_path, "emulator")
    assert "direct_p95_ms" in (tmp_path / "emulator.md").read_text()
    assert (tmp_path / "emulator.tex").read_text().count(r"\toprule") == 3
    assert len((tmp_path / "emulator-summary.csv").read_text().splitlines()) == 25
    workflow = yaml.safe_load(Path(".github/workflows/performance.yml").read_text())
    assert tuple(workflow["jobs"]["emulator"]["strategy"]["matrix"]["coding"]) == tier5.CODINGS
    assert "refs/heads/main" in workflow["jobs"]["phone"]["if"]

def test_physical_measurements_require_unplugged_hardware_and_usable_sensor(tmp_path):
    rows = [dict(row, device="physical", powered=False) for row in fixtures()]
    rows[0]["powered"] = True
    with pytest.raises(ValueError, match="Powered phone"):
        tier5.summarize(rows, "physical")
    rows[0]["powered"] = False
    (tmp_path / "physical-fixture.jsonl").write_text("\n".join(map(json.dumps, rows)))
    with pytest.raises(ValueError, match="No physical"):
        tier5.write_report(tmp_path, "physical")
    for row in rows:
        row["energy_nwh"] = 6000
    assert all(r["energy_nwh"] == 6000 for r in tier5.summarize(rows, "physical"))
