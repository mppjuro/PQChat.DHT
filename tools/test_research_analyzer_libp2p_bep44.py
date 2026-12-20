"""Unit tests for multi-node libp2p OOB vs. BEP 44 convergence analysis in ``tools.research_analyzer``."""

import csv
import json
import os
import tempfile
import unittest

from tools.research_analyzer import (
    REPUBLISH_TABLES_BEGIN,
    REPUBLISH_TABLES_END,
    ResearchAnalyzer,
    ResearchDataset,
    compute_pearson_correlation,
    compute_spearman_correlation,
    main as analyzer_main,
)


class ResearchAnalyzerLibp2pBep44Test(unittest.TestCase):
    """Verify multi-node telemetry deduplication, correlation, convergence, and LaTeX export."""

    def setUp(self):
        """Allocate a temporary directory for synthetic multi-node research datasets."""
        #: Temporary directory handle cleaned up in ``tearDown``.
        self.tmp = tempfile.TemporaryDirectory()
        #: Filesystem path string for ``self.tmp``.
        self.root = self.tmp.name

    def tearDown(self):
        """Remove the temporary test directory and all generated artifacts."""
        self.tmp.cleanup()

    def _build_multinode_dataset(self) -> str:
        """Write multi-node CSV and JSON fixtures exercising ingestion and deduplication."""
        data_dir = os.path.join(self.root, "inputs")
        os.makedirs(data_dir, exist_ok=True)

        # Node 1 & Node 2 in research_transport_comparison.csv
        comp_path = os.path.join(data_dir, "research_transport_comparison.csv")
        with open(comp_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "event_id", "session_id", "timestamp_epoch_ms", "iso_timestamp",
                "transport_backend", "configured_mode", "operation", "target_prefix",
                "seq_num", "payload_bytes", "rtt_ms", "success", "was_fallback",
                "race_winner", "nodes_queried", "nodes_responded", "lookup_hops",
                "republish_attempt", "auto_nat_status", "used_circuit_relay",
                "tor_active", "network_type", "polling_state", "replication_k",
                "error_code", "packet_type", "used_direct_stream", "chunk_count",
            ])
            sizes = [900, 1800, 3600, 7200, 14400]
            for idx, sz in enumerate(sizes):
                chunks = sz // 900
                # libp2p out-of-band direct stream across node_alpha and node_beta
                node_oob = "node_alpha" if idx % 2 == 0 else "node_beta"
                writer.writerow([
                    f"oob-{idx}", node_oob, 1700000000000 + idx * 1000, "2026-12-03T12:00:00.000Z",
                    "LIBP2P_KADEMLIA", "PRIORITY_ROUTED", "DIRECT_PUT", f"aa00000{idx}",
                    1, sz, 28 + chunks * 4, "true", "false", "false",
                    1, 1, 1, 0, "PUBLIC", "false", "false", "WIFI", "FOREGROUND_CHAT", 8,
                    "", "VECTOR_GRAPHIC", "true", chunks,
                ])
                # Bep44MutableStorage fragmented DHT transfer across node_alpha and node_gamma
                node_dht = "node_alpha" if idx % 2 == 0 else "node_gamma"
                writer.writerow([
                    f"dht-{idx}", node_dht, 1700000010000 + idx * 1000, "2026-12-03T12:01:00.000Z",
                    "MAINLINE_BEP44", "PRIORITY_ROUTED", "PUT", f"bb00000{idx}",
                    1, sz, 110 + chunks * 65, "true", "false", "false",
                    16, 8, 3, 0, "PUBLIC", "false", "false", "WIFI", "FOREGROUND_CHAT", 8,
                    "", "VECTOR_GRAPHIC", "false", chunks,
                ])

        # Node 3 & Node 4 via libp2p_correlation_logs.json (plus duplicate oob-0 to test deduplication)
        corr_json_path = os.path.join(data_dir, "libp2p_correlation_logs.json")
        corr_payload = {
            "schemaVersion": 2,
            "sessionId": "node_delta",
            "correlationLogs": [
                {
                    "eventId": "oob-0",
                    "sessionId": "node_alpha",
                    "timestampEpochMs": 1700000000000,
                    "transportBackend": "LIBP2P_KADEMLIA",
                    "configuredMode": "PRIORITY_ROUTED",
                    "operation": "DIRECT_PUT",
                    "targetPrefix": "aa000000",
                    "rttMs": 32,
                    "success": True,
                    "usedDirectStream": True,
                    "payloadBytes": 900,
                    "packetType": "VECTOR_GRAPHIC",
                    "chunkCount": 1,
                },
                {
                    "eventId": "oob-delta-1",
                    "sessionId": "node_delta",
                    "timestampEpochMs": 1700000020000,
                    "transportBackend": "LIBP2P_KADEMLIA",
                    "configuredMode": "PRIORITY_ROUTED",
                    "operation": "DIRECT_PUT",
                    "targetPrefix": "cc000001",
                    "rttMs": 74,
                    "success": True,
                    "usedDirectStream": True,
                    "payloadBytes": 10800,
                    "packetType": "VECTOR_GRAPHIC",
                    "chunkCount": 12,
                },
                {
                    "eventId": "dht-delta-1",
                    "sessionId": "node_delta",
                    "timestampEpochMs": 1700000025000,
                    "transportBackend": "MAINLINE_BEP44",
                    "configuredMode": "PRIORITY_ROUTED",
                    "operation": "PUT",
                    "targetPrefix": "dd000001",
                    "rttMs": 890,
                    "success": True,
                    "usedDirectStream": False,
                    "payloadBytes": 10800,
                    "packetType": "VECTOR_GRAPHIC",
                    "chunkCount": 12,
                },
            ],
        }
        with open(corr_json_path, "w", encoding="utf-8") as jf:
            json.dump(corr_payload, jf)

        # Master CSV TRANSPORT_BENCHMARK row (tests master ingestion + deduplication)
        master_path = os.path.join(data_dir, "research_telemetry_master.csv")
        with open(master_path, "w", encoding="utf-8", newline="") as mf:
            writer = csv.writer(mf)
            writer.writerow([
                "record_id", "session_id", "timestamp_epoch_ms", "iso_timestamp",
                "record_type", "packet_role", "target_prefix", "seq_num",
                "payload_bytes", "rtt_ms", "nodes_queried", "nodes_responded",
                "lookup_hops", "success", "republish_attempt", "message_age_ms",
                "network_type", "polling_state", "replication_k", "poisson_lambda",
                "battery_current_ua", "battery_level_pct", "republish_active",
                "is_alive", "elapsed_hours", "e2e_latency_ms", "error_or_status",
            ])
            writer.writerow([
                "master-oob-1", "node_delta", 1700000030000, "2026-12-03T12:02:00.000Z",
                "TRANSPORT_BENCHMARK", "DIRECT_PUT", "ee000001", 1,
                5400, 50, 1, 1, 1, "true", 0, 0,
                "WIFI", "FOREGROUND_CHAT", 8, "0.0", 0, 100, "false", "true", "", "",
                "backend=LIBP2P_KADEMLIA;mode=PRIORITY_ROUTED;fallback=false;raceWin=false;relay=false;direct=true;pktType=VOICE_NOTE_LPC10;chunks=6;err=",
            ])

        # Calibration CSV + retention JSON + republish_observations.csv
        cal_path = os.path.join(data_dir, "research_transport_republish_calibration.csv")
        with open(cal_path, "w", encoding="utf-8", newline="") as cf:
            writer = csv.writer(cf)
            writer.writerow([
                "target_prefix", "session_id", "transport_backend", "republish_mode",
                "configured_republish_interval_ms", "initial_sent_epoch_ms", "delivered_epoch_ms",
                "is_delivered", "total_republishes", "e2e_delivery_latency_ms",
                "confirmed_lifespan_minutes", "final_k_alive", "replication_k", "final_status",
            ])
            writer.writerow(["aa000000", "node_alpha", "LIBP2P_KADEMLIA", "OWN_REPUBLISH", 900000, 1700000000000, 1700000000040, "true", 0, 40, "", 1, 8, "DELIVERED"])

        ret_json_path = os.path.join(data_dir, "dht_retention_stats.json")
        with open(ret_json_path, "w", encoding="utf-8") as rf:
            json.dump({"schemaVersion": 2, "sessionId": "node_alpha", "dhtRetentionAndConvergence": {"putLatencyP50Ms": 120}}, rf)

        obs_path = os.path.join(data_dir, "republish_observations.csv")
        with open(obs_path, "w", encoding="utf-8", newline="") as of:
            writer = csv.writer(of)
            writer.writerow([
                "trial_id", "block_id", "profile", "offline_hours", "put_valid",
                "signed_record_status", "phone_delivered", "ack_received", "is_censored",
                "observed_time_hours", "delivery_latency_ms", "energy_cost_uah", "network_cost_bytes",
            ])
            writer.writerow([1, 1, "CONTROL_NO_REPUBLISH", 0.5, "True", "FOUND", "True", "True", "False", 0.5, 434.69, 20.7, 14464])
            # Duplicate trial row should be deduplicated
            writer.writerow([1, 1, "CONTROL_NO_REPUBLISH", 0.5, "True", "FOUND", "True", "True", "False", 0.5, 434.69, 20.7, 14464])

        return data_dir

    def test_pearson_and_spearman_correlation(self):
        """Verify Pearson and Spearman correlation helpers on a strictly linear series."""
        xs = [900.0, 1800.0, 3600.0, 7200.0, 14400.0]
        ys = [100.0, 200.0, 400.0, 800.0, 1600.0]
        p = compute_pearson_correlation(xs, ys)
        s = compute_spearman_correlation(xs, ys)
        self.assertGreater(p["r"], 0.999)
        self.assertGreater(p["r_squared"], 0.999)
        self.assertGreater(p["slope_ms_per_kb"], 100.0)
        self.assertLess(p["p_value"], 0.01)
        self.assertAlmostEqual(s["rho"], 1.0, places=5)

    def test_multinode_aggregation_correlation_convergence_and_tex_export(self):
        """Verify end-to-end multi-node loading, stats computation, idempotent TeX export, and CLI."""
        data_dir = self._build_multinode_dataset()
        out_dir = os.path.join(self.root, "out")
        ds = ResearchDataset()
        ds.load_from_directory_or_zip(data_dir)
        ds.validate_integrity()

        # Verify deduplication across CSV + JSON + master
        self.assertEqual(len(ds.republish_observations), 1)
        self.assertEqual(len(ds.transport_republish_calibrations), 1)
        self.assertEqual(len(ds.dht_retention_stats_reports), 1)
        self.assertEqual(len(ds.libp2p_correlation_logs), 3)
        # 10 from comparison CSV + 2 unique new from JSON + 1 from master = 13
        self.assertEqual(len(ds.transport_benchmarks), 13)

        analyzer = ResearchAnalyzer(ds, out_dir)
        chunk_corr = analyzer.analyze_chunk_propagation_correlation()
        self.assertGreaterEqual(chunk_corr["distinct_nodes"], 4)
        oob_stats = chunk_corr["by_layer"]["LIBP2P_OOB"]
        dht_stats = chunk_corr["by_layer"]["BEP44_DHT_FRAGMENTATION"]
        repub_stats = chunk_corr["by_layer"]["LOCAL_TESTBED_REPUBLISH"]

        self.assertEqual(oob_stats["sample_count"], 7)
        self.assertEqual(dht_stats["sample_count"], 6)
        self.assertEqual(repub_stats["sample_count"], 1)
        self.assertGreater(oob_stats["pearson"]["r"], 0.9)
        self.assertGreater(oob_stats["spearman"]["rho"], 0.9)
        self.assertGreater(dht_stats["pearson"]["r"], 0.5)
        self.assertGreater(dht_stats["pearson"]["slope_ms_per_kb"], oob_stats["pearson"]["slope_ms_per_kb"])

        oob_conv = analyzer.analyze_oob_vs_dht_convergence(chunk_corr=chunk_corr, n_bootstrap=200)
        m_oob = oob_conv["milestones"]["libp2p_oob"]
        m_dht = oob_conv["milestones"]["bep44_dht_fragmentation"]
        self.assertLessEqual(m_oob["t_conv_50_ms"], m_oob["t_conv_90_ms"])
        self.assertLessEqual(m_oob["t_conv_90_ms"], m_oob["t_conv_95_ms"])
        self.assertGreater(oob_conv["statistical_comparison"]["speedup_ratio_p50"], 1.0)
        self.assertLess(oob_conv["statistical_comparison"]["mann_whitney_u"]["p_value"], 0.05)

        cdf_oob = oob_conv["cdf_curves"]["libp2p_oob"]
        for i in range(1, len(cdf_oob)):
            self.assertGreaterEqual(cdf_oob[i]["converged_fraction"], cdf_oob[i - 1]["converged_fraction"])

        csv_path, json_path = analyzer.export_convergence_artifacts(oob_conv, chunk_corr)
        self.assertTrue(os.path.isfile(csv_path))
        self.assertTrue(os.path.isfile(json_path))

        # Test idempotent export into republish_study_tables.tex preserving original 3 tables
        tex_path = os.path.join(self.root, "republish_study_tables.tex")
        original_prefix = (
            "% Auto-generated by tools/republish_study.py from campaign manifest\n"
            "\\begin{table}[htbp]\n\\label{tab:republish_funnel}\n\\end{table}\n\n"
            "\\begin{table}[htbp]\n\\label{tab:republish_p_delivery}\n\\end{table}\n\n"
            "\\begin{table}[htbp]\n\\label{tab:republish_cost}\n\\end{table}\n"
        )
        with open(tex_path, "w", encoding="utf-8") as tf:
            tf.write(original_prefix)

        analyzer.export_republish_study_tables(tex_path, chunk_corr, oob_conv)
        with open(tex_path, "r", encoding="utf-8") as tf:
            first_content = tf.read()

        self.assertIn("\\label{tab:republish_funnel}", first_content)
        self.assertIn("\\label{tab:republish_p_delivery}", first_content)
        self.assertIn("\\label{tab:republish_cost}", first_content)
        self.assertIn("\\label{tab:chunk_propagation_correlation}", first_content)
        self.assertIn("\\label{tab:libp2p_oob_vs_dht_convergence}", first_content)
        self.assertEqual(first_content.count(REPUBLISH_TABLES_BEGIN), 1)
        self.assertEqual(first_content.count(REPUBLISH_TABLES_END), 1)

        # Second invocation must be completely idempotent
        analyzer.export_republish_study_tables(tex_path, chunk_corr, oob_conv)
        with open(tex_path, "r", encoding="utf-8") as tf:
            second_content = tf.read()
        self.assertEqual(first_content, second_content)

        # Test CLI invocation
        cli_out = os.path.join(self.root, "cli_out")
        rc = analyzer_main([
            "--input-dir", data_dir,
            "--output-dir", cli_out,
            "--republish-tables-tex", tex_path,
            "--no-plots",
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(os.path.join(cli_out, "table_libp2p_bep44_convergence.tex")))
        self.assertTrue(os.path.isfile(os.path.join(cli_out, "convergence_curves_libp2p_vs_bep44.csv")))
        with open(os.path.join(cli_out, "research_summary.json"), "r", encoding="utf-8") as sf:
            summary = json.load(sf)
        self.assertIn("chunk_propagation_correlation", summary)
        self.assertIn("oob_vs_dht_convergence", summary)

    def test_empty_telemetry_does_not_fabricate_correlation_matrix(self):
        """Verify empirical emission correlation matrix returns None instead of hardcoded fake values when empty."""
        ds = ResearchDataset()
        analyzer = ResearchAnalyzer(ds, os.path.join(self.root, "empty_out"))
        self.assertIsNone(analyzer._compute_empirical_emission_correlation_matrix())

    def test_loopback_and_republish_do_not_create_simpsons_paradox(self):
        """Verify 900B public loopback rows stay separate from local BEP44 chunk transfers."""
        mix_dir = os.path.join(self.root, "mixed_layers")
        os.makedirs(mix_dir, exist_ok=True)
        with open(os.path.join(mix_dir, "loopback_all.csv"), "w", encoding="utf-8", newline="") as lf:
            w = csv.writer(lf)
            w.writerow(["measurement_id", "timestamp_epoch_ms", "data_source", "network_environment", "rtt_total_ms", "delivery_success"])
            for i in range(10):
                w.writerow([i + 1, 1796937428000 + i * 1000, "MEASURED", "WIFI", 17500 + i * 20, "true"])
        with open(os.path.join(mix_dir, "republish_observations.csv"), "w", encoding="utf-8", newline="") as rf:
            w = csv.writer(rf)
            w.writerow(["trial_id", "block_id", "profile", "offline_hours", "phone_delivered", "delivery_latency_ms", "network_cost_bytes"])
            w.writerow([1, 1, "CONTROL", 0.5, "True", 450.0, 14464])
            w.writerow([2, 2, "CONTROL", 0.5, "True", 620.0, 28928])

        ds = ResearchDataset()
        ds.load_from_directory_or_zip(mix_dir)
        analyzer = ResearchAnalyzer(ds, os.path.join(self.root, "mixed_out"))
        corr = analyzer.analyze_chunk_propagation_correlation()
        bep_frag = corr["by_layer"]["BEP44_DHT_FRAGMENTATION"]
        bep_repub = corr["by_layer"]["LOCAL_TESTBED_REPUBLISH"]
        bep_pub = corr["by_layer"]["BEP44_PUBLIC_LOOPBACK"]
        self.assertEqual(bep_frag["sample_count"], 0)
        self.assertEqual(bep_repub["sample_count"], 2)
        self.assertEqual(bep_pub["sample_count"], 10)
        self.assertGreaterEqual(bep_repub["pearson"]["r"], 0.0)

    def test_retention_measured_csv_populates_latex_table(self):
        """Verify retention_measured.csv populates table_retention_survival.tex instead of leaving dashes."""
        ret_dir = os.path.join(self.root, "ret_inputs")
        os.makedirs(ret_dir, exist_ok=True)
        with open(os.path.join(ret_dir, "retention_measured.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["horizon_hours", "republish_enabled", "data_source", "survival_rate_percent", "tested_records", "surviving_records", "mean_retrieve_rtt_ms"])
            w.writerow(["1.00", "False", "MEASURED", "89.00", "100", "89", "142.50"])
            w.writerow(["1.00", "True", "MEASURED", "97.00", "100", "97", "138.20"])
            w.writerow(["24.00", "False", "MEASURED", "0.00", "100", "0", "0.00"])
            w.writerow(["24.00", "True", "MEASURED", "83.00", "100", "83", "152.40"])

        out_dir = os.path.join(self.root, "ret_out")
        rc = analyzer_main(["--input-dir", ret_dir, "--output-dir", out_dir, "--no-plots"])
        self.assertEqual(rc, 0)
        with open(os.path.join(out_dir, "table_retention_survival.tex"), "r", encoding="utf-8") as tf:
            tex = tf.read()
        self.assertIn("89.0", tex)
        self.assertIn("97.0", tex)
        self.assertIn("83.0", tex)


if __name__ == "__main__":
    unittest.main()
