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
    OBSERVATION_CSV_FIELDS,
    REPUBLISH_CSV_FIELDS,
    SimulatedDhtBackend,
    advance_next_republish_utc,
    append_csv_rows,
    assert_no_private_seeds_in_campaign_state,
    check_runner_dht_health,
    compute_next_sample_utc,
    evaluate_session_step,
    evaluate_ticker_action,
    finalize_campaign,
    format_utc,
    is_republish_due,
    parse_utc,
    resolve_transport_data_source,
    start_campaign,
    tick_campaign,
    validate_campaign_transport_config,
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

    def test_evaluate_session_step_transitions(self):
        t0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        deadline = t0 + timedelta(minutes=300)
        state = {
            "active": True,
            "campaign_id": "camp-a",
            "start_utc": "2026-06-01T12:00:00Z",
            "next_sample_utc": "2026-06-01T12:30:00Z",
            "end_utc": "2026-06-08T12:00:00Z",
        }
        self.assertEqual(evaluate_session_step(None, t0, deadline)["action"], "exit")
        self.assertEqual(evaluate_session_step({"active": False, "campaign_id": "camp-a"}, t0, deadline)["action"], "exit")
        self.assertEqual(
            evaluate_session_step(state, t0, deadline, initial_campaign_id="camp-other")["action"],
            "exit",
        )

        # Sleep precisely until next_sample_utc when session has plenty of time left.
        step_sleep = evaluate_session_step(state, t0 + timedelta(minutes=5), deadline)
        self.assertEqual(step_sleep["action"], "sleep")
        self.assertEqual(step_sleep["wait_seconds"], 1500)
        self.assertFalse(step_sleep["chain_next"])

        # Due sample executes immediately when session budget fits.
        step_tick = evaluate_session_step(state, t0 + timedelta(minutes=30), deadline)
        self.assertEqual(step_tick["action"], "tick")
        self.assertEqual(step_tick["ticker_action"], "sample_due")

        # Near session deadline, hand off cleanly to the next chained runner.
        near_deadline = t0 + timedelta(minutes=35)
        step_handoff = evaluate_session_step(state, t0 + timedelta(minutes=5), near_deadline, tick_budget_seconds=1200)
        self.assertEqual(step_handoff["action"], "handoff")
        self.assertTrue(step_handoff["chain_next"])

        # Insufficient budget for a due tick also triggers handoff unless forced.
        step_due_handoff = evaluate_session_step(state, t0 + timedelta(minutes=30), t0 + timedelta(minutes=40), tick_budget_seconds=1200)
        self.assertEqual(step_due_handoff["action"], "handoff")
        self.assertTrue(step_due_handoff["chain_next"])

        # Single-shot mode exits cleanly when not due and runs when forced.
        self.assertEqual(evaluate_session_step(state, t0, deadline, session_mode=False)["action"], "exit")
        self.assertEqual(evaluate_session_step(state, t0, deadline, session_mode=False, force_sample=True)["action"], "tick")

    def test_append_csv_rows_migrates_legacy_header_and_heals_shifted_rows(self):
        import csv

        with tempfile.TemporaryDirectory() as tmp:
            obs_path = Path(tmp) / "observations.csv"
            legacy_fields = [c for c in OBSERVATION_CSV_FIELDS if c != "data_source"]
            legacy_row = {c: "0" for c in legacy_fields}
            legacy_row.update({"campaign_id": "legacy-camp", "probe_utc": "2026-12-20T00:00:00Z", "sample_index": "0"})
            shifted_row = {c: "1" for c in OBSERVATION_CSV_FIELDS}
            shifted_row.update({
                "campaign_id": "shifted-camp",
                "data_source": "LIVE_MAINLINE_BEP44",
                "probe_utc": "2026-12-24T18:14:18Z",
                "sample_index": "2",
            })
            with obs_path.open("w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(legacy_fields)
                w.writerow([legacy_row[c] for c in legacy_fields])
                w.writerow([shifted_row[c] for c in OBSERVATION_CSV_FIELDS])

            new_row = {c: "2" for c in OBSERVATION_CSV_FIELDS}
            new_row.update({
                "campaign_id": "new-camp",
                "data_source": "LIVE_MAINLINE_BEP44",
                "probe_utc": "2026-12-25T15:00:00Z",
                "sample_index": "0",
            })
            append_csv_rows(obs_path, OBSERVATION_CSV_FIELDS, [new_row])

            with obs_path.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                self.assertEqual(reader.fieldnames, OBSERVATION_CSV_FIELDS)
                rows = list(reader)

            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]["campaign_id"], "legacy-camp")
            self.assertEqual(rows[0]["data_source"], "")
            self.assertEqual(rows[0]["probe_utc"], "2026-12-20T00:00:00Z")
            self.assertEqual(rows[1]["campaign_id"], "shifted-camp")
            self.assertEqual(rows[1]["data_source"], "LIVE_MAINLINE_BEP44")
            self.assertEqual(rows[1]["sample_index"], "2")
            self.assertEqual(rows[2]["campaign_id"], "new-camp")
            self.assertEqual(rows[2]["data_source"], "LIVE_MAINLINE_BEP44")

    def test_check_runner_dht_health_classifies_group_a_and_b(self):
        class FakeLookupClient:
            def __init__(self, peers: int, responses):
                self._peers = peers
                self._responses = iter(responses)

            async def bootstrap(self) -> int:
                return self._peers

            async def iterative_get_lookup(self, **_kwargs):
                val = next(self._responses)
                if isinstance(val, Exception):
                    raise val
                return {"responded": val}

        healthy = asyncio.run(
            check_runner_dht_health(
                probes=5,
                min_median_responded=12,
                client_override=FakeLookupClient(120, [16, 17, 19, 15, 18]),
            )
        )
        self.assertTrue(healthy["healthy"])
        self.assertEqual(healthy["median_responded"], 17.0)

        degraded = asyncio.run(
            check_runner_dht_health(
                probes=5,
                min_median_responded=12,
                client_override=FakeLookupClient(110, [4, 6, 5, 7, RuntimeError("timeout")]),
            )
        )
        self.assertFalse(degraded["healthy"])
        self.assertEqual(degraded["median_responded"], 5.0)

        no_bootstrap = asyncio.run(
            check_runner_dht_health(
                probes=3,
                min_median_responded=12,
                client_override=FakeLookupClient(0, [20, 20, 20]),
            )
        )
        self.assertFalse(no_bootstrap["healthy"])

        # Regression: CLI invocation must succeed without --state-dir.
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from tools.dht_harness import research_campaign as rc

        buf = io.StringIO()
        async def _fake_health(**_kwargs):
            return {"healthy": True, "bootstrap_peers": 100, "responded_counts": [18], "median_responded": 18.0, "min_median_responded": 12}
        with patch.object(rc, "check_runner_dht_health", side_effect=_fake_health), redirect_stdout(buf):
            code = rc.main(["check-runner-health", "--probes", "1", "--min-median-responded", "12"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(buf.getvalue())["healthy"])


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

    def test_tick_executes_probe_strictly_before_republish(self):
        """Regression: tick_campaign must probe survival BEFORE republishing due slots."""
        import csv

        seed_hex = "1122334455667788" * 4
        call_log = []

        class RecordingBackend(SimulatedDhtBackend):
            async def put_presigned_record(self, target, pk, sig, v, seq, salt=None, timestamp_utc=None):
                call_log.append(("put", target.hex()[:8], seq))
                return await super().put_presigned_record(
                    target, pk, sig, v, seq, salt=salt, timestamp_utc=timestamp_utc
                )

            async def get_record(
                self,
                target,
                expected_pk,
                expected_payload=None,
                expected_payload_sha256=None,
                min_seq=1,
                expected_salt=None,
                now_utc=None,
            ):
                call_log.append(("get", target.hex()[:8], min_seq))
                return await super().get_record(
                    target,
                    expected_pk,
                    expected_payload,
                    expected_payload_sha256,
                    min_seq=min_seq,
                    expected_salt=expected_salt,
                    now_utc=now_utc,
                )

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
            # TTL = 0.5h so at t0 + 1h the record has ALREADY expired before the 1h owner republish fires!
            backend = RecordingBackend(ttl_hours=0.5)
            clients = {"bep44": backend}

            asyncio.run(
                start_campaign(
                    state_dir=state_dir,
                    duration_days=0.25,
                    sample_interval_minutes=60.0,
                    cohort_size=2,
                    transports_arg="bep44",
                    environment="simulated",
                    campaign_id="order-test-camp",
                    master_seed_hex=seed_hex,
                    qps=1000.0,
                    cohort_ids=["owner_1h"],
                    now_utc=t0,
                    clients_override=clients,
                )
            )
            call_log.clear()

            # Tick at t0 + 1h: records expired at 0.5h, AND owner_1h republish is due at 1.0h.
            res = asyncio.run(
                tick_campaign(
                    state_dir=state_dir,
                    now_utc=t0 + timedelta(hours=1),
                    master_seed_hex=seed_hex,
                    clients_override=clients,
                )
            )
            self.assertTrue(res["sampled"])
            self.assertEqual(res["republishes_written"], 2)

            ops = [op for op, _, _ in call_log]
            first_put_idx = ops.index("put")
            last_get_idx = len(ops) - 1 - ops[::-1].index("get")
            self.assertLess(last_get_idx, first_put_idx, f"All GET probes must finish before PUT republishes: {ops}")

            # Because Probe ran BEFORE Republish, observations at sample_index=1 must show alive=0!
            with open(state_dir / "observations.csv", "r", encoding="utf-8") as fh:
                obs = [r for r in csv.DictReader(fh) if int(r["sample_index"]) == 1]
            self.assertEqual(len(obs), 2)
            self.assertTrue(all(int(r["alive"]) == 0 for r in obs))

    def test_start_campaign_fails_fast_below_initial_publish_threshold(self):
        """start_campaign must abort before saving active state if initial BEP-44 publish rate < threshold."""
        seed_hex = "aabbccddeeff0011" * 4

        class AlwaysFailBackend(SimulatedDhtBackend):
            async def put_presigned_record(self, target, pk, sig, v, seq, salt=None, timestamp_utc=None):
                return False, 50.0, 8

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
            with self.assertRaises(RuntimeError) as ctx:
                asyncio.run(
                    start_campaign(
                        state_dir=state_dir,
                        duration_days=0.25,
                        sample_interval_minutes=60.0,
                        cohort_size=2,
                        transports_arg="bep44",
                        environment="simulated",
                        campaign_id="fail-fast-camp",
                        master_seed_hex=seed_hex,
                        qps=1000.0,
                        cohort_ids=["control_single"],
                        min_initial_publish_rate=0.50,
                        now_utc=t0,
                        clients_override={"bep44": AlwaysFailBackend()},
                    )
                )
            self.assertIn("fail-fast triggered", str(ctx.exception))
            self.assertFalse((state_dir / "campaign_state.json").exists())
            self.assertFalse((state_dir / "observations.csv").exists())

    def test_live_libp2p_rejects_empty_or_loopback_peers_and_tags_provenance(self):
        """LIVE campaigns must reject ephemeral localhost libp2p bridges and emit explicit data_source tags."""
        with self.assertRaises(ValueError):
            validate_campaign_transport_config("live", ["libp2p"], [])
        with self.assertRaises(ValueError):
            validate_campaign_transport_config("live", ["bep44", "libp2p"], [("127.0.0.1", 19100)])
        with self.assertRaises(ValueError):
            validate_campaign_transport_config("live", ["libp2p"], [("localhost", 19100)])

        validate_campaign_transport_config("live", ["bep44", "libp2p"], [("93.184.216.34", 41001)])
        self.assertEqual(resolve_transport_data_source("live", "bep44"), "LIVE_MAINLINE_BEP44")
        self.assertEqual(resolve_transport_data_source("live", "libp2p"), "LIVE_LIBP2P_OVERLAY")

        validate_campaign_transport_config("testbed", ["bep44", "libp2p"], [("127.0.0.1", 19100)])
        self.assertEqual(resolve_transport_data_source("testbed", "bep44"), "TESTBED_BEP44")
        self.assertEqual(resolve_transport_data_source("testbed", "libp2p"), "TESTBED_LIBP2P")

    def test_analyze_longitudinal_campaign_filters_strictly_by_campaign_id(self):
        """analyze_longitudinal_campaign must ignore historical rows belonging to other campaign_ids."""
        import csv

        seed_hex = "9988776655443322" * 4
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
            clients = {"bep44": SimulatedDhtBackend(ttl_hours=3.0)}

            asyncio.run(
                start_campaign(
                    state_dir=state_dir,
                    duration_days=0.25,
                    sample_interval_minutes=60.0,
                    cohort_size=2,
                    transports_arg="bep44",
                    environment="simulated",
                    campaign_id="target-clean-camp",
                    master_seed_hex=seed_hex,
                    qps=1000.0,
                    cohort_ids=["control_single"],
                    now_utc=t0,
                    clients_override=clients,
                )
            )
            asyncio.run(
                tick_campaign(
                    state_dir=state_dir,
                    now_utc=t0 + timedelta(hours=1),
                    master_seed_hex=seed_hex,
                    clients_override=clients,
                )
            )

            # Inject polluted dead rows from an unrelated aborted campaign into observations.csv & republish_events.csv
            with open(state_dir / "observations.csv", "a", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=OBSERVATION_CSV_FIELDS)
                for idx in range(5):
                    ts = format_utc(t0 + timedelta(hours=idx + 1))
                    writer.writerow(
                        {
                            "campaign_id": "stale-aborted-camp",
                            "data_source": "LIVE_MAINLINE_BEP44",
                            "probe_utc": ts,
                            "scheduled_utc": ts,
                            "elapsed_hours": f"{float(idx + 1):.4f}",
                            "sample_index": idx + 1,
                            "cohort_id": "control_single",
                            "strategy": "none",
                            "republish_interval_hours": 0.0,
                            "rs_k": 1,
                            "rs_n": 1,
                            "transport": "bep44",
                            "record_id": idx,
                            "msg_id": f"stale-msg-{idx}",
                            "slot_index": 0,
                            "target_hex": "deadbeef" * 5,
                            "alive": 0,
                            "slots_alive": 0,
                            "msg_recoverable": 0,
                            "latency_ms": "0.00",
                            "seq_observed": -1,
                            "peer_count": 8,
                            "nodes_responded": 0,
                            "error": "RETENTION_EXPIRED",
                        }
                    )
            with open(state_dir / "republish_events.csv", "a", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=REPUBLISH_CSV_FIELDS)
                writer.writerow(
                    {
                        "campaign_id": "stale-aborted-camp",
                        "data_source": "LIVE_MAINLINE_BEP44",
                        "event_utc": format_utc(t0 + timedelta(hours=1)),
                        "elapsed_hours": "1.0000",
                        "cohort_id": "control_single",
                        "strategy": "owner",
                        "republish_interval_hours": 1.0,
                        "transport": "bep44",
                        "record_id": 0,
                        "msg_id": "stale-msg-0",
                        "slot_index": 0,
                        "target_hex": "deadbeef" * 5,
                        "new_seq": 2,
                        "success": 0,
                        "latency_ms": "0.00",
                        "nodes_stored": 0,
                        "bytes_sent": 1280,
                        "queries_sent": 8,
                        "error": "PUT_FAILED",
                    }
                )

            out_dir = state_dir / "filtered_results"
            summary = finalize_campaign(
                state_dir=state_dir,
                output_dir=out_dir,
                generate_plots=True,
                now_utc=t0 + timedelta(hours=1),
            )
            manifest = json.loads((out_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["campaign_id"], "target-clean-camp")
            self.assertEqual(manifest["ignored_other_campaign_observation_rows"], 5)
            self.assertEqual(manifest["ignored_other_campaign_republish_rows"], 1)
            self.assertEqual(len(summary["cohorts"]), 1)
            self.assertEqual(summary["cohorts"][0]["n_messages"], 2)
            # All target-clean-camp items survived hour 1 (ttl=3h), proving stale dead rows were excluded!
            self.assertAlmostEqual(summary["cohorts"][0]["availability_rate"], 1.0, places=6)

    def test_bounded_concurrency_preserves_order_and_tx_id_uniqueness(self):
        """start_campaign and tick_campaign must overlap slot ops within max_concurrency while preserving order."""
        import csv
        from tools.dht_harness.dht_retention_cli import AsyncRateLimiter, DhtProtocol, LiveDhtClient

        seed_hex = "55aa55aa55aa55aa" * 2
        in_flight = 0
        max_seen = 0
        recorded_order = []

        class SlowConcurrentBackend(SimulatedDhtBackend):
            async def put_record(self, target, pk, sk, v, seq, salt=None, timestamp_utc=None):
                nonlocal in_flight, max_seen
                in_flight += 1
                max_seen = max(max_seen, in_flight)
                try:
                    await asyncio.sleep(0.03)
                    return await super().put_record(target, pk, sk, v, seq, salt=salt, timestamp_utc=timestamp_utc)
                finally:
                    in_flight -= 1

            async def get_record(
                self,
                target,
                expected_pk,
                expected_payload=None,
                expected_payload_sha256=None,
                min_seq=1,
                expected_salt=None,
                now_utc=None,
            ):
                nonlocal in_flight, max_seen
                in_flight += 1
                max_seen = max(max_seen, in_flight)
                recorded_order.append(target.hex())
                try:
                    await asyncio.sleep(0.03)
                    return await super().get_record(
                        target,
                        expected_pk,
                        expected_payload,
                        expected_payload_sha256,
                        min_seq=min_seq,
                        expected_salt=expected_salt,
                        now_utc=now_utc,
                    )
                finally:
                    in_flight -= 1

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            t0 = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
            backend = SlowConcurrentBackend(ttl_hours=3.0)
            state = asyncio.run(
                start_campaign(
                    state_dir=state_dir,
                    duration_days=0.25,
                    sample_interval_minutes=60.0,
                    cohort_size=8,
                    transports_arg="bep44",
                    environment="simulated",
                    campaign_id="concurrency-test-camp",
                    master_seed_hex=seed_hex,
                    qps=1000.0,
                    cohort_ids=["control_single"],
                    now_utc=t0,
                    clients_override={"bep44": backend},
                    max_concurrency=4,
                )
            )
            self.assertGreater(max_seen, 1, "start_campaign should overlap concurrent puts")
            self.assertLessEqual(max_seen, 4, "start_campaign must respect max_concurrency")
            expected_ids = [s["record_id"] for s in state["slots"]]
            self.assertEqual(expected_ids, list(range(8)))

            max_seen = 0
            asyncio.run(
                tick_campaign(
                    state_dir=state_dir,
                    now_utc=t0 + timedelta(hours=1),
                    master_seed_hex=seed_hex,
                    clients_override={"bep44": backend},
                    max_concurrency=4,
                )
            )
            self.assertGreater(max_seen, 1, "tick_campaign should overlap concurrent probes")
            self.assertLessEqual(max_seen, 4, "tick_campaign must respect max_concurrency")
            with open(state_dir / "observations.csv", "r", encoding="utf-8") as fh:
                obs = [r for r in csv.DictReader(fh) if int(r["sample_index"]) == 1]
            self.assertEqual([int(r["record_id"]) for r in obs], expected_ids)

        async def _check_limiter_and_tx():
            limiter = AsyncRateLimiter(qps=50.0)
            loop = asyncio.get_running_loop()
            t_start = loop.time()
            await asyncio.gather(*(limiter.wait() for _ in range(4)))
            self.assertGreaterEqual(loop.time() - t_start, 0.05)

            client = LiveDhtClient(bootstrap_nodes=[("127.0.0.1", 6881)])
            client.protocol = DhtProtocol()
            client._tx_counter = 10
            client.protocol.pending_queries[b"\x00\x0b"] = loop.create_future()
            client.protocol.pending_queries[b"\x00\x0c"] = loop.create_future()
            self.assertEqual(client._next_tx(), b"\x00\x0d")

        asyncio.run(_check_limiter_and_tx())


if __name__ == "__main__":
    unittest.main()
