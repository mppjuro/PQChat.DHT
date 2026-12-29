#!/usr/bin/env python3
"""Unit tests for tools/testbed/blinded_experiment.py."""

import os
import tempfile
import unittest

from tools.research_analyzer import ResearchDataset
from tools.testbed import blinded_experiment as be
from tools.testbed.dht_cluster import DhtCluster


class TestBlindedPrivateDhtExperiment(unittest.TestCase):
    """Verifies BEP-44 controls, integrity guards, Tor masking, RS(3,2), all 8 policies, 4 tasks, and outputs."""

    def test_roc_auc_exact_with_ties(self):
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0)
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]), 0.5)
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.9, 0.8, 0.2, 0.1]), 0.0)

    def test_normalized_entropy_bounds(self):
        self.assertAlmostEqual(be.compute_normalized_entropy({"a": 1.0, "b": 1.0, "c": 1.0, "d": 1.0}), 1.0)
        self.assertAlmostEqual(be.compute_normalized_entropy({"a": 5.0, "b": 0.0, "c": 0.0, "d": 0.0}), 0.0)
        self.assertAlmostEqual(be.compute_normalized_entropy({"a": 0.0, "b": 0.0}), 1.0)
        self.assertAlmostEqual(be.compute_normalized_entropy({"only": 3.0}), 1.0)
        mid = be.compute_normalized_entropy({"a": 3.0, "b": 1.0})
        self.assertGreater(mid, 0.0)
        self.assertLess(mid, 1.0)

    def test_cluster_positive_and_negative_controls(self):
        cluster = DhtCluster(num_nodes=20, sybil_fraction=0.10, base_port=34000, seed=77)
        summary = be.verify_cluster_positive_control(cluster, seed=77)
        self.assertTrue(summary["passed"])
        self.assertGreater(summary["positive_stored_replicas"], 0)
        self.assertTrue(summary["positive_verified_read"])
        self.assertTrue(summary["bogus_token_rejected"])
        self.assertTrue(summary["stale_salt_sig_rejected"])

    def test_transport_integrity_guard_rejects_zero_writes_or_deliveries(self):
        # SILENCE and VANILLA_DHT are exempt from active-messaging guards.
        be.validate_session_transport_integrity("SILENCE", be.SessionTransportStats())
        be.validate_session_transport_integrity("VANILLA_DHT", be.SessionTransportStats())

        # Zero logical PUTs fails.
        with self.assertRaises(RuntimeError):
            be.validate_session_transport_integrity("NO_MASKING", be.SessionTransportStats())

        # Zero accepted storage replicas fails.
        with self.assertRaises(RuntimeError):
            be.validate_session_transport_integrity(
                "CONSTANT_POISSON",
                be.SessionTransportStats(logical_puts=10, accepted_storage_replicas=0, unique_stored_targets=0),
            )

        # Zero delivered real messages fails when real messages were sent.
        with self.assertRaises(RuntimeError):
            be.validate_session_transport_integrity(
                "CONSTANT_POISSON",
                be.SessionTransportStats(
                    logical_puts=10,
                    accepted_storage_replicas=40,
                    unique_stored_targets=10,
                    real_messages_sent=5,
                    real_messages_delivered=0,
                ),
            )

    def test_perspective_projection_enforces_visibility_boundaries(self):
        bundle, _truth = be.generate_blinded_private_dht_session(
            policy="NO_MASKING",
            regime="NORMAL",
            session_seed=4242,
            num_clients=12,
            num_hours=2,
            cluster_nodes=20,
        )
        self.assertGreater(len(bundle.events), 0)

        isp_view = be.project_perspective(bundle, "ACCESS_OPERATOR")
        self.assertEqual(len(isp_view), len(bundle.events))
        self.assertTrue(all(e.target_hex is None for e in isp_view))

        node_view = be.project_perspective(bundle, "DHT_NODE")
        self.assertLessEqual(len(node_view), len(bundle.events))
        self.assertTrue(all(e.observed_by_dht_node for e in node_view))

        global_view = be.project_perspective(bundle, "GLOBAL_TESTBED_OBSERVER")
        self.assertEqual(len(global_view), len(bundle.events))

        # TOR_STRICT_POISSON hides client identities behind rotating Tor exit pseudonyms
        # for DHT_NODE and GLOBAL_TESTBED_OBSERVER while ACCESS_OPERATOR sees no targets.
        tor_bundle, _tor_truth = be.generate_blinded_private_dht_session(
            policy="TOR_STRICT_POISSON",
            regime="NORMAL",
            session_seed=5151,
            num_clients=12,
            num_hours=2,
            cluster_nodes=20,
        )
        tor_isp = be.project_perspective(tor_bundle, "ACCESS_OPERATOR")
        self.assertTrue(all(e.target_hex is None for e in tor_isp))
        self.assertTrue(all(e.observer_endpoint_id in tor_bundle.client_ids for e in tor_isp))

        tor_global = be.project_perspective(tor_bundle, "GLOBAL_TESTBED_OBSERVER")
        self.assertGreater(len(tor_global), 0)
        self.assertTrue(all((e.observer_endpoint_id or "").startswith("tor_exit_") for e in tor_global))
        self.assertTrue(all(e.opaque_client_id.startswith("tor_exit_") for e in tor_global))

        tor_node = be.project_perspective(tor_bundle, "DHT_NODE")
        self.assertTrue(all((e.observer_endpoint_id or "").startswith("tor_exit_") for e in tor_node))
        self.assertTrue(all(e.opaque_client_id.startswith("tor_exit_") for e in tor_node))

    def test_strict_poisson_rs_emits_three_shards_and_recovers_at_k2(self):
        self.assertEqual(be.RS_N, 3)
        self.assertEqual(be.RS_K, 2)
        bundle, _truth = be.generate_blinded_private_dht_session(
            policy="STRICT_POISSON_RS",
            regime="NORMAL",
            session_seed=4242,
            num_clients=12,
            num_hours=4,
            cluster_nodes=20,
        )
        stats = bundle.transport_stats
        self.assertIsNotNone(stats)
        assert stats is not None
        self.assertEqual(stats.rejected_put_requests, 0)
        self.assertGreater(stats.accepted_storage_replicas, 0)
        self.assertGreater(stats.verified_get_hits, 0)
        self.assertGreater(stats.real_messages_sent, 0)
        self.assertGreater(stats.real_messages_delivered, 0)
        # Each scheduled RS(3,2) message queues 3 shards; delivered messages require k=2 shards.
        self.assertLessEqual(stats.real_logical_puts, 3 * stats.real_messages_sent)
        self.assertGreaterEqual(stats.real_logical_puts, 2 * stats.real_messages_delivered)
        self.assertGreater(stats.delivery_rate, 0.70)

    def test_full_matrix_policies_perspectives_tasks_and_doze(self):
        report = be.run_blinded_experiment(
            heldout_sessions=2,
            train_sessions=1,
            num_clients=12,
            num_hours=3,
            cluster_nodes=20,
            base_seed=9001,
            workers=1,
        )
        self.assertTrue(report["blinded"])
        self.assertEqual(report["data_source"], "TESTBED")
        self.assertEqual(report["client_implementation"], "SYNTHETIC_PYTHON_HEADLESS_NOT_APK")
        self.assertEqual(report["network_environment"], "ISOLATED_PRIVATE_BEP44_DHT_CLUSTER")
        self.assertTrue(report["positive_control"]["passed"])

        # 2 regimes * 8 policies * 3 perspectives * 4 tasks = 192 cells
        self.assertEqual(len(report["results"]), 192)
        self.assertEqual(len(report["transport_summary"]), 16)

        # Every active messaging policy must record accepted BEP-44 writes and deliveries.
        for ts in report["transport_summary"]:
            if ts["policy"] in ("SILENCE", "VANILLA_DHT"):
                continue
            self.assertGreater(ts["accepted_storage_replicas_total"], 0, f"{ts['regime']}/{ts['policy']}")
            self.assertEqual(ts["rejected_put_requests_total"], 0, f"{ts['regime']}/{ts['policy']}")
            self.assertGreater(ts["verified_get_hits_total"], 0, f"{ts['regime']}/{ts['policy']}")
            self.assertGreater(ts["real_messages_delivered_total"], 0, f"{ts['regime']}/{ts['policy']}")

        # Verify SILENCE produces exact random AUC (0.5) across all tasks.
        silence_rows = [r for r in report["results"] if r["policy"] == "SILENCE"]
        self.assertTrue(all(abs(r["auc_mean"] - 0.5) < 1e-9 for r in silence_rows))

        # Verify required H1-H3 metadata fields exist.
        for r in report["results"]:
            self.assertIn("entropy_mean", r)
            if r["task"] == "pair_identification":
                self.assertIn("top3_mean", r)
            if r["task"] == "group_membership_2_10":
                self.assertIn("by_group_size", r)

        # Verify NO_MASKING under GLOBAL_TESTBED_OBSERVER has high pair identification AUC.
        no_mask_pair = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "NO_MASKING"
            and r["perspective"] == "GLOBAL_TESTBED_OBSERVER"
            and r["task"] == "pair_identification"
        )
        self.assertGreater(no_mask_pair["auc_mean"], 0.80)
        self.assertGreater(no_mask_pair["topk_lift_vs_random"], 2.0)

        # Verify CONSTANT_POISSON hides active hours better than EPOCH_POLICY for ACCESS_OPERATOR.
        const_ah = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "CONSTANT_POISSON"
            and r["perspective"] == "ACCESS_OPERATOR"
            and r["task"] == "active_hour_detection"
        )
        epoch_ah = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "EPOCH_POLICY"
            and r["perspective"] == "ACCESS_OPERATOR"
            and r["task"] == "active_hour_detection"
        )
        self.assertLess(const_ah["auc_mean"], epoch_ah["auc_mean"])

        # Verify TOR_STRICT_POISSON reduces H3a pair leakage below clearnet CONSTANT_POISSON.
        tor_pair = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "TOR_STRICT_POISSON"
            and r["perspective"] == "GLOBAL_TESTBED_OBSERVER"
            and r["task"] == "pair_identification"
        )
        const_pair = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "CONSTANT_POISSON"
            and r["perspective"] == "GLOBAL_TESTBED_OBSERVER"
            and r["task"] == "pair_identification"
        )
        self.assertLess(tor_pair["auc_mean"], const_pair["auc_mean"])
        self.assertAlmostEqual(tor_pair["auc_mean"], 0.5, places=6)

        with tempfile.TemporaryDirectory() as tmpdir:
            jp, cp, mp = be.write_experiment_outputs(report, tmpdir)
            tex_p = os.path.join(tmpdir, "blinded_private_dht_experiment.tex")
            self.assertTrue(os.path.isfile(jp))
            self.assertTrue(os.path.isfile(cp))
            self.assertTrue(os.path.isfile(mp))
            self.assertTrue(os.path.isfile(tex_p))

            with open(tex_p, "r", encoding="utf-8") as f:
                tex_content = f.read()
            self.assertIn("\\toprule", tex_content)
            self.assertIn("\\midrule", tex_content)
            self.assertIn("\\bottomrule", tex_content)

            dataset = ResearchDataset()
            dataset.load_from_directory_or_zip(cp)
            self.assertEqual(len(dataset.blinded_experiment_rows), 192)


if __name__ == "__main__":
    unittest.main()
