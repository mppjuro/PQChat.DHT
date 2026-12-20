#!/usr/bin/env python3
"""Unit and regression tests for tools/research_analyzer.py."""

import hashlib
import json
import os
import random
import tempfile
import unittest
import zipfile

from tools import research_analyzer as ra


class TestResearchAnalyzer(unittest.TestCase):
    """Tests stratified interval calculation, Lilliefors KS, session bootstrap, and integrity aborts."""

    def test_two_ten_second_sessions_do_not_leak_inter_session_gap(self):
        """Two 10-second sessions separated by 1 hour must never produce a ~3590s cross-session interval."""
        ds = ra.ResearchDataset()
        # Session 1: t = 0..10s (every 2s -> five intervals of 2.0s)
        for idx, t_s in enumerate([0, 2, 4, 6, 8, 10]):
            ds.packet_events.append(
                {
                    "event_id": f"s1_{idx}",
                    "session_id": "sess_A",
                    "device_id": "dev_1",
                    "lambda_epoch": "epoch_0.5",
                    "poisson_lambda": 0.5,
                    "role": "FIRST_SEND",
                    "timestamp_epoch_ms": 1_700_000_000_000 + t_s * 1000,
                    "target_prefix": f"{idx:02x}ab",
                }
            )
        # Session 2: 1 hour later, t = 3600..3610s (every 2s -> five intervals of 2.0s)
        for idx, t_s in enumerate([3600, 3602, 3604, 3606, 3608, 3610]):
            ds.packet_events.append(
                {
                    "event_id": f"s2_{idx}",
                    "session_id": "sess_B",
                    "device_id": "dev_1",
                    "lambda_epoch": "epoch_0.5",
                    "poisson_lambda": 0.5,
                    "role": "COVER_DUMMY_SENT",
                    "timestamp_epoch_ms": 1_700_000_000_000 + t_s * 1000,
                    "target_prefix": f"{(idx + 10):02x}cd",
                }
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            analyzer = ra.ResearchAnalyzer(ds, tmpdir)
            traffic = analyzer.analyze_traffic_shaping()

        self.assertEqual(traffic["primary_observation_type"], "PUT_EMISSION")
        self.assertEqual(traffic["sample_intervals_count"], 10)
        self.assertAlmostEqual(traffic["mean_interval_sec"], 2.0, places=6)
        self.assertLessEqual(max(traffic["intervals_sec"]), 10.0)
        put_layer = traffic["by_observation_type"]["PUT_EMISSION"]
        self.assertEqual(put_layer["strata_count"], 2)
        self.assertEqual(put_layer["session_bootstrap_ci95"]["session_count"], 2)

    def test_stratification_by_device_lambda_epoch_and_observation_type(self):
        """Intervals must be isolated by device, lambda epoch, and layer (SCHEDULED_TICK vs PUT_EMISSION vs KRPC_DATAGRAM)."""
        ds = ra.ResearchDataset()
        base = 1_700_000_000_000

        # Device 1, epoch A, PUT_EMISSION: 0s, 4s, 8s (dt = 4s)
        for i, t in enumerate([0, 4, 8]):
            ds.packet_events.append(
                {
                    "event_id": f"d1_put_{i}",
                    "session_id": "s1",
                    "device_id": "dev_1",
                    "lambda_epoch": "ep_fast",
                    "role": "FIRST_SEND",
                    "timestamp_epoch_ms": base + t * 1000,
                }
            )
        # Device 2, epoch A, PUT_EMISSION: 1s, 5s, 9s (dt = 4s; interleaved with dev_1!)
        for i, t in enumerate([1, 5, 9]):
            ds.packet_events.append(
                {
                    "event_id": f"d2_put_{i}",
                    "session_id": "s1",
                    "device_id": "dev_2",
                    "lambda_epoch": "ep_fast",
                    "role": "COVER_DUMMY_SENT",
                    "timestamp_epoch_ms": base + t * 1000,
                }
            )
        # Device 1, epoch B, PUT_EMISSION: 100s, 110s, 120s (dt = 10s; different lambda epoch!)
        for i, t in enumerate([100, 110, 120]):
            ds.packet_events.append(
                {
                    "event_id": f"d1_epB_{i}",
                    "session_id": "s1",
                    "device_id": "dev_1",
                    "lambda_epoch": "ep_slow",
                    "role": "FIRST_SEND",
                    "timestamp_epoch_ms": base + t * 1000,
                }
            )
        # Device 1, epoch A, KRPC_DATAGRAM: 0.0s, 0.2s, 0.4s (dt = 0.2s)
        for i, t_ms in enumerate([0, 200, 400]):
            ds.packet_events.append(
                {
                    "event_id": f"d1_krpc_{i}",
                    "session_id": "s1",
                    "device_id": "dev_1",
                    "lambda_epoch": "ep_fast",
                    "role": "POLL_BATCH_REAL",
                    "timestamp_epoch_ms": base + t_ms,
                }
            )
        # Device 1, epoch A, SCHEDULED_TICK via traffic_intervals: 3.0s, 3.0s
        for i in range(2):
            ds.traffic_intervals.append(
                {
                    "event_id": f"ti_{i}",
                    "session_id": "s1",
                    "device_id": "dev_1",
                    "lambda_epoch": "ep_fast",
                    "scheduled_delay_ms": 3000.0,
                    "actual_delay_ms": 4000.0,
                }
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            traffic = ra.ResearchAnalyzer(ds, tmpdir).analyze_traffic_shaping()

        layers = traffic["by_observation_type"]
        # PUT_EMISSION has 3 strata: (dev1, ep_fast)=[4,4], (dev2, ep_fast)=[4,4], (dev1, ep_slow)=[10,10] -> mean=6.0
        self.assertEqual(layers["PUT_EMISSION"]["strata_count"], 3)
        self.assertEqual(layers["PUT_EMISSION"]["sample_intervals_count"], 6)
        self.assertAlmostEqual(layers["PUT_EMISSION"]["mean_interval_sec"], 6.0, places=6)

        # KRPC_DATAGRAM isolated: [0.2, 0.2] -> mean=0.2
        self.assertEqual(layers["KRPC_DATAGRAM"]["sample_intervals_count"], 2)
        self.assertAlmostEqual(layers["KRPC_DATAGRAM"]["mean_interval_sec"], 0.2, places=6)

        # SCHEDULED_TICK isolated: [3.0, 3.0] -> mean=3.0
        self.assertEqual(layers["SCHEDULED_TICK"]["sample_intervals_count"], 2)
        self.assertAlmostEqual(layers["SCHEDULED_TICK"]["mean_interval_sec"], 3.0, places=6)

    def test_ks_calibrated_for_estimated_lambda(self):
        """Lilliefors-calibrated KS p-value must be stricter than uncalibrated known-lambda KS and reject periodic traffic."""
        # For a fixed D=0.12 at n=80, Lilliefors p-value must be strictly smaller than uncalibrated KS p-value
        p_lilliefors = ra.compute_lilliefors_exp_pvalue(0.12, 80, n_sim=500, seed=42)
        p_uncalibrated = ra._ks_asymptotic_pvalue(0.12, 80)
        self.assertLess(p_lilliefors, p_uncalibrated)

        # Genuine exponential sample should not be rejected
        rng = random.Random(123)
        exp_samples = [rng.expovariate(0.5) for _ in range(120)]
        _, _, _, _, p_exp = ra.compute_ks_exponential(exp_samples)
        self.assertGreater(p_exp, 0.05)

        # Constant/periodic intervals must be strongly rejected
        const_samples = [2.0] * 60
        _, _, _, _, p_const = ra.compute_ks_exponential(const_samples)
        self.assertLess(p_const, 0.01)

    def test_session_bootstrap_ci95_resamples_whole_sessions(self):
        session_samples = {
            "s1": [1.0, 1.1, 0.9],
            "s2": [2.0, 2.1, 1.9],
            "s3": [3.0, 3.1, 2.9],
            "s4": [4.0, 4.1, 3.9],
        }
        ci = ra.compute_session_bootstrap_ci95(session_samples, n_bootstrap=500, seed=7)
        self.assertEqual(ci["session_count"], 4)
        self.assertFalse(ci["bootstrap_degenerate"])
        self.assertAlmostEqual(ci["estimate"], 2.5, places=6)
        self.assertLessEqual(ci["ci95_low"], ci["estimate"])
        self.assertGreaterEqual(ci["ci95_high"], ci["estimate"])
        self.assertGreater(ci["ci95_half"], 0.0)

    def test_aborts_on_sha256_mismatch_and_inconsistent_manifest(self):
        """CLI must abort and produce zero output files when SHA-256 or manifest is inconsistent."""
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_content = (
                "event_id,session_id,device_id,role,timestamp_epoch_ms\n"
                "e1,s1,d1,FIRST_SEND,1000\n"
                "e2,s1,d1,FIRST_SEND,2000\n"
            ).encode("utf-8")
            good_sha = hashlib.sha256(csv_content).hexdigest()

            # Case 1: SHA-256 mismatch
            bad_sha_zip = os.path.join(tmpdir, "bad_sha.zip")
            with zipfile.ZipFile(bad_sha_zip, "w") as zf:
                zf.writestr("packet_events.csv", csv_content)
                zf.writestr(
                    "chunk_manifest.json",
                    json.dumps({"sessionId": "s1", "entryChecksums": {"packet_events.csv": "0" * 64}}),
                )
            out_bad_sha = os.path.join(tmpdir, "out_bad_sha")
            rc = ra.main(["--input-dir", bad_sha_zip, "--output-dir", out_bad_sha, "--no-plots", "--no-latex"])
            self.assertEqual(rc, 1)
            self.assertFalse(os.path.exists(os.path.join(out_bad_sha, "research_summary.json")))

            # Case 2: Inconsistent session_manifest.json (totalEvents mismatch)
            bad_manifest_zip = os.path.join(tmpdir, "bad_manifest.zip")
            with zipfile.ZipFile(bad_manifest_zip, "w") as zf:
                zf.writestr("packet_events.csv", csv_content)
                zf.writestr(
                    "chunk_manifest.json",
                    json.dumps({"sessionId": "s1", "entryChecksums": {"packet_events.csv": good_sha}}),
                )
                zf.writestr(
                    "session_manifest.json",
                    json.dumps({"sessionId": "s1", "totalEvents": 999}),
                )
            out_bad_manifest = os.path.join(tmpdir, "out_bad_manifest")
            rc2 = ra.main(["--input-dir", bad_manifest_zip, "--output-dir", out_bad_manifest, "--no-plots", "--no-latex"])
            self.assertEqual(rc2, 1)
            self.assertFalse(os.path.exists(os.path.join(out_bad_manifest, "research_summary.json")))

            # Case 3: Valid bundle succeeds
            good_zip = os.path.join(tmpdir, "good.zip")
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("packet_events.csv", csv_content)
                zf.writestr(
                    "chunk_manifest.json",
                    json.dumps({"sessionId": "s1", "entryChecksums": {"packet_events.csv": good_sha}}),
                )
                zf.writestr(
                    "session_manifest.json",
                    json.dumps({"sessionId": "s1", "totalEvents": 2}),
                )
            out_good = os.path.join(tmpdir, "out_good")
            rc3 = ra.main(["--input-dir", good_zip, "--output-dir", out_good, "--no-plots", "--no-latex"])
            self.assertEqual(rc3, 0)
            self.assertTrue(os.path.exists(os.path.join(out_good, "research_summary.json")))

    def test_ks_hypothesis_test_mann_whitney_bootstrap_and_roc_auc(self):
        """Tests KS exponential hypothesis test, Mann-Whitney U, Bootstrap 95% CIs, and ROC/AUC."""
        rng = random.Random(42)
        exp_samples = [rng.expovariate(1.0 / 480.0) for _ in range(200)]
        ks_exp = ra.run_ks_exponential_hypothesis_test(exp_samples, alpha=0.05, lilliefors_sims=400, seed=42)
        self.assertFalse(ks_exp["reject_h0"])
        self.assertGreater(ks_exp["p_value"], 0.05)
        self.assertLessEqual(ks_exp["mean_bootstrap_ci95"]["ci95_low"], ks_exp["mean"])
        self.assertGreaterEqual(ks_exp["mean_bootstrap_ci95"]["ci95_high"], ks_exp["mean"])

        periodic = [10.0] * 80
        ks_per = ra.run_ks_exponential_hypothesis_test(periodic, alpha=0.05, lilliefors_sims=400, seed=42)
        self.assertTrue(ks_per["reject_h0"])
        self.assertLess(ks_per["p_value"], 0.01)

        # Mann-Whitney U + Bootstrap diff CI
        grp_a = [100.0, 110.0, 120.0, 130.0, 140.0, 150.0, 160.0]
        grp_b = [500.0, 520.0, 540.0, 560.0, 580.0, 600.0, 620.0]
        mwu = ra.compute_mann_whitney_u(grp_a, grp_b)
        self.assertEqual(mwu["u_stat"], 0.0)
        self.assertTrue(mwu["reject_h0"])
        self.assertLess(mwu["p_value"], 0.01)
        self.assertAlmostEqual(mwu["rank_biserial_r"], 1.0, places=6)

        diff_ci = ra.compute_bootstrap_diff_ci95(grp_b, grp_a, n_bootstrap=500, seed=7)
        self.assertGreater(diff_ci["ci95_low"], 0.0)
        self.assertLessEqual(diff_ci["ci95_low"], diff_ci["diff_estimate"])
        self.assertGreaterEqual(diff_ci["ci95_high"], diff_ci["diff_estimate"])

        # Tied Mann-Whitney U (binary retention rates)
        mwu_ties = ra.compute_mann_whitney_u([100.0] * 83 + [0.0] * 17, [100.0] * 61 + [0.0] * 39)
        self.assertTrue(mwu_ties["reject_h0"])
        self.assertLess(mwu_ties["p_value"], 0.005)

        # ROC / AUC
        y_true = [1] * 30 + [0] * 30
        y_scores_perfect = [0.9] * 30 + [0.1] * 30
        roc_perf = ra.compute_roc_auc(y_true, y_scores_perfect, n_bootstrap=100, seed=42)
        self.assertAlmostEqual(roc_perf["auc"], 1.0, places=6)
        self.assertAlmostEqual(roc_perf["youden_j"], 1.0, places=6)

        y_scores_chance = [0.5] * 60
        roc_chance = ra.compute_roc_auc(y_true, y_scores_chance, n_bootstrap=100, seed=42)
        self.assertAlmostEqual(roc_chance["auc"], 0.5, places=6)

    def test_analyze_transport_comparison_and_thesis_tex_generation(self):
        """Verifies ResearchAnalyzer.analyze_transport_comparison and thesis LaTeX generation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ds = ra.ResearchDataset()
            analyzer = ra.ResearchAnalyzer(ds, tmpdir)
            cmp_res = analyzer.analyze_transport_comparison(
                bep44_delivery_ms=[6000.0, 6200.0, 6400.0, 6600.0, 6800.0],
                libp2p_delivery_ms=[250.0, 270.0, 290.0, 310.0, 330.0],
                bep44_retention_pct=[100.0] * 83 + [0.0] * 17,
                libp2p_retention_pct=[100.0] * 61 + [0.0] * 39,
                n_bootstrap=300,
                seed=42,
            )
            self.assertTrue(cmp_res["delivery_ms"]["mann_whitney_u"]["reject_h0"])
            self.assertTrue(cmp_res["retention_pct"]["mann_whitney_u"]["reject_h0"])

            from scripts.generate_docs_tables import generate_thesis_statistical_results
            repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            out_tex = os.path.join(tmpdir, "thesis_statistical_results.tex")
            tex = generate_thesis_statistical_results(repo_root, out_tex, threat_runs=3)
            self.assertTrue(os.path.isfile(out_tex))
            self.assertIn("\\toprule", tex)
            self.assertIn("\\bottomrule", tex)
            self.assertIn("\\pqchatProverifTotalLemmas", tex)
            self.assertIn("\\pqchatMwuDeliveryU", tex)
            self.assertIn("\\pqchatRocAucFullDefense", tex)

    def test_deduplicates_matching_packet_and_interval_timestamps_and_excludes_key_rotation_latency(self):
        """Matching packet_events and traffic_intervals timestamps must not double-count intervals, and KEY_ROTATION must not pollute group fan-out latency."""
        ds = ra.ResearchDataset()
        base = 1_760_000_000_000
        delays = [10_000, 20_000, 30_000, 15_000]
        ts = base
        for i, d in enumerate(delays):
            ts += d
            ds.packet_events.append(
                {
                    "event_id": f"pe_{i}",
                    "session_id": "s_dedup",
                    "device_id": "dev_1",
                    "lambda_epoch": "lambda_0.002083",
                    "role": "COVER_DUMMY_SENT",
                    "timestamp_epoch_ms": ts,
                }
            )
            ds.traffic_intervals.append(
                {
                    "event_id": f"ti_{i}",
                    "session_id": "s_dedup",
                    "device_id": "dev_1",
                    "lambda_epoch": "lambda_0.033333",
                    "scheduled_delay_ms": float(d),
                    "actual_delay_ms": float(d),
                    "timestamp_epoch_ms": ts,
                }
            )

        ds.group_events.extend(
            [
                {
                    "event_id": "g1",
                    "event_type": "FAN_OUT_SKEW",
                    "group_size_m": 3,
                    "latency_ms": 130.0,
                    "fan_out_skew_ms": 2.0,
                    "unique_target_count": 3,
                    "interleaved_cover_count": 2,
                },
                {
                    "event_id": "g2",
                    "event_type": "KEY_ROTATION",
                    "group_size_m": 3,
                    "latency_ms": 1.0,
                    "key_rotation_convergence_ms": 1.0,
                    "unique_target_count": 3,
                    "interleaved_cover_count": 0,
                },
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            analyzer = ra.ResearchAnalyzer(ds, tmpdir)
            traffic = analyzer.analyze_traffic_shaping()
            group = analyzer.analyze_group_chat()

        # Should count the 4 direct intervals once (NOT 4 + 3 = 7)
        self.assertEqual(traffic["by_observation_type"]["PUT_EMISSION"]["sample_intervals_count"], 4)
        # Group size M=3 fan-out latency should reflect only FAN_OUT_SKEW (130 ms), not KEY_ROTATION (1 ms)
        self.assertEqual(group["latency_by_group_size"][3]["count"], 1)
        self.assertAlmostEqual(group["latency_by_group_size"][3]["avg_ms"], 130.0, places=6)
        self.assertEqual(group["key_rotation_convergence"]["count"], 1)

    def test_republish_and_public_loopback_stay_isolated_from_bep44_fragmentation(self):
        """Aggregate testbed republish bytes and public Mainline 900B loopback must not contaminate BEP44_DHT_FRAGMENTATION."""
        ds = ra.ResearchDataset()
        ds.republish_observations.append(
            {
                "block_id": "1",
                "profile": "REPUBLISH_TRIAL",
                "phone_delivered": True,
                "delivery_latency_ms": 5000.0,
                "network_cost_bytes": 18000,
            }
        )
        ds.loopback_rows.extend(
            [
                {
                    "data_source": "MEASURED",
                    "delivery_success": True,
                    "rtt_total_ms": 6400.0,
                    "network_environment": "WIFI",
                },
                {
                    "data_source": "MEASURED",
                    "delivery_success": True,
                    "rtt_total_ms": 7200.0,
                    "network_environment": "LTE",
                },
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            analyzer = ra.ResearchAnalyzer(ds, tmpdir)
            chunk_corr = analyzer.analyze_chunk_propagation_correlation()
            conv = analyzer.analyze_oob_vs_dht_convergence(chunk_corr=chunk_corr)

        self.assertEqual(chunk_corr["by_layer"]["BEP44_DHT_FRAGMENTATION"]["sample_count"], 0)
        self.assertEqual(chunk_corr["by_layer"]["LOCAL_TESTBED_REPUBLISH"]["sample_count"], 1)
        self.assertEqual(chunk_corr["by_layer"]["BEP44_PUBLIC_LOOPBACK"]["sample_count"], 2)
        self.assertEqual(conv["milestones"]["bep44_dht_fragmentation"]["sample_count"], 0)
        self.assertEqual(conv["milestones"]["bep44_dht_fragmentation"]["data_source"], "NO_SAMPLES")
        for pt in conv["chunk_scaling_curve"]:
            self.assertEqual(pt["bep44_dht"]["source"], "NO_SAMPLES")


if __name__ == "__main__":
    unittest.main()
