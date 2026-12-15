#!/usr/bin/env python3
"""Unit and integration tests for Tier-4 longitudinal DHT research campaign & survival analysis."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.dht_harness.research_campaign import (
    SimulatedDhtBackend,
    advance_next_republish_utc,
    assert_no_private_seeds_in_campaign_state,
    compute_next_sample_utc,
    evaluate_ticker_action,
    finalize_campaign,
    format_utc,
    is_republish_due,
    parse_utc,
    start_campaign,
    tick_campaign,
)
from tools.republish_study import (
    analyze_longitudinal_campaign,
    compute_interval_censored_km,
    estimate_minimum_republish_intervals,
    extract_interval_censored_lifetimes,
)


class ResearchCampaignSchedulerTests(unittest.TestCase):
    """Tests for schedule gating, cron jitter correction, and seed-free state guards."""

    def test_evaluate_ticker_action_states(self):
        t0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(evaluate_ticker_action(None, t0), "noop_no_campaign")
        self.assertEqual(evaluate_ticker_action({"active": False}, t0), "noop_inactive")

        state = {
            "active": True,
            "start_utc": "2026-06-01T12:00:00Z",
            "next_sample_utc": "2026-06-01T12:30:00Z",
            "end_utc": "2026-06-08T12:00:00Z",
        }
        self.assertEqual(evaluate_ticker_action(state, datetime(2026, 6, 1, 12, 15, tzinfo=timezone.utc)), "noop_not_due")
        self.assertEqual(evaluate_ticker_action(state, datetime(2026, 6, 1, 12, 30, tzinfo=timezone.utc)), "sample_due")
        self.assertEqual(evaluate_ticker_action(state, datetime(2026, 6, 1, 12, 42, tzinfo=timezone.utc)), "sample_due")
        self.assertEqual(evaluate_ticker_action(state, datetime(2026, 6, 8, 12, 0, tzinfo=timezone.utc)), "finalize_due")
        self.assertEqual(evaluate_ticker_action(state, datetime(2026, 6, 8, 12, 10, tzinfo=timezone.utc)), "finalize_due")

    def test_compute_next_sample_utc_corrects_cron_jitter(self):
        sched = parse_utc("2026-06-01T12:30:00Z")
        # Slight normal delay (2 min late): anchors back to 13:00:00Z instead of drifting to 13:02:00Z.
        actual_slight = parse_utc("2026-06-01T12:32:00Z")
        self.assertEqual(format_utc(compute_next_sample_utc(sched, actual_slight, 30.0)), "2026-06-01T13:00:00Z")

        # 12 min late on 30-min grid: still next grid slot 13:00:00Z.
        actual_mid = parse_utc("2026-06-01T12:42:00Z")
        self.assertEqual(format_utc(compute_next_sample_utc(sched, actual_mid, 30.0)), "2026-06-01T13:00:00Z")

        # Over 1 full interval late (35 min late): advances to 13:30:00Z (strictly > actual).
        actual_late = parse_utc("2026-06-01T13:05:00Z")
        self.assertEqual(format_utc(compute_next_sample_utc(sched, actual_late, 30.0)), "2026-06-01T13:30:00Z")

    def test_republish_schedule_helpers(self):
        now = datetime(2026, 6, 1, 14, 5, tzinfo=timezone.utc)
        self.assertFalse(is_republish_due(None, now))
        self.assertFalse(is_republish_due("2026-06-01T14:10:00Z", now))
        self.assertTrue(is_republish_due("2026-06-01T14:00:00Z", now))
        self.assertEqual(advance_next_republish_utc("2026-06-01T14:00:00Z", now, 2.0), "2026-06-01T16:00:00Z")

    def test_assert_no_private_seeds_in_campaign_state(self):
        assert_no_private_seeds_in_campaign_state({"active": True, "slots": [{"pk_hex": "aa"}]})
        for bad_key in ("seed_hex", "sk_hex", "private_key", "master_seed"):
            with self.assertRaises(ValueError):
                assert_no_private_seeds_in_campaign_state({"slots": [{bad_key: "deadbeef"}]})


class ResearchCampaignSurvivalAndEndToEndTests(unittest.TestCase):
    """End-to-end tests across simulated multi-tick campaigns and interval-censored KM survival."""

    def test_interval_censored_km_and_threshold_estimation(self):
        intervals = [
            (1.0, 2.0, False),
            (2.0, 3.0, False),
            (3.0, 4.0, False),
            (4.0, float("inf"), True),
        ]
        km = compute_interval_censored_km(intervals, max_horizon_hours=6.0)
        self.assertEqual(km["n_subjects"], 4)
        self.assertEqual(km["n_right_censored"], 1)
        self.assertGreater(km["rmst_hours"], 2.0)
        self.assertIsNotNone(km["p50_hours"])
        self.assertIsNotNone(km["t_loss_5pct_hours"])

    def test_simulated_multi_tick_campaign_to_finalize_latex_and_thresholds(self):
        seed_hex = "0123456789abcdef" * 4
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
            backend_bep44 = SimulatedDhtBackend(ttl_hours=1.5)
            backend_libp2p = SimulatedDhtBackend(ttl_hours=2.5)
            clients = {"bep44": backend_bep44, "libp2p": backend_libp2p}

            state = asyncio.run(
                start_campaign(
                    state_dir=state_dir,
                    duration_days=0.25,  # 6 hours
                    sample_interval_minutes=60.0,
                    cohort_size=3,
                    transports_arg="both",
                    environment="simulated",
                    campaign_id="test-sim-camp",
                    master_seed_hex=seed_hex,
                    qps=1000.0,
                    cohort_ids=["control_single", "control_rs_2of3", "owner_1h", "blind_pool_2h"],
                    now_utc=t0,
                    clients_override=clients,
                )
            )
            self.assertTrue(state["active"])
            raw_state_text = (state_dir / "campaign_state.json").read_text(encoding="utf-8")
            self.assertNotIn("seed_hex", raw_state_text)
            self.assertNotIn("sk_hex", raw_state_text)

            # Advance across 6 hourly ticks, hitting finalization on hour 6.
            final_res = None
            for hour in range(1, 7):
                tick_time = t0 + timedelta(hours=hour)
                res = asyncio.run(
                    tick_campaign(
                        state_dir=state_dir,
                        now_utc=tick_time,
                        master_seed_hex=seed_hex,
                        clients_override=clients,
                    )
                )
                self.assertTrue(res["sampled"])
                final_res = res

            self.assertIsNotNone(final_res)
            self.assertTrue(final_res["finalized"])

            out_dir = state_dir / "final_results"
            summary = finalize_campaign(
                state_dir=state_dir,
                output_dir=out_dir,
                generate_plots=True,
                now_utc=t0 + timedelta(hours=6),
            )
            self.assertGreaterEqual(len(summary["cohorts"]), 8)
            self.assertGreaterEqual(len(summary["min_republish_thresholds"]), 4)
            self.assertTrue((out_dir / "campaign_manifest.json").is_file())
            self.assertTrue((out_dir / "table_control_ttl_distribution.tex").is_file())
            self.assertTrue((out_dir / "table_republish_scenarios.tex").is_file())
            self.assertTrue((out_dir / "table_min_republish_thresholds.tex").is_file())
            self.assertTrue((out_dir / "campaign_report.tex").is_file())
            self.assertTrue((out_dir / "campaign_report.md").is_file())

            # Verify owner_1h outperforms control_single over 6h with 1.5h TTL on BEP-44.
            by_ct = {(c["cohort_id"], c["transport"]): c for c in summary["cohorts"]}
            self.assertGreater(
                by_ct[("owner_1h", "bep44")]["availability_rate"],
                by_ct[("control_single", "bep44")]["availability_rate"],
            )


if __name__ == "__main__":
    unittest.main()
