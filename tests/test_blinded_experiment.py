#!/usr/bin/env python3
"""Unit tests for tools/testbed/blinded_experiment.py."""

import os
import tempfile
import unittest

from tools.testbed import blinded_experiment as be


class TestBlindedPrivateDhtExperiment(unittest.TestCase):
    """Verifies blinding, perspective isolation, all 5 policies, 3 tasks, Doze regime, and metrics."""

    def test_roc_auc_exact_with_ties(self):
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0)
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]), 0.5)
        self.assertAlmostEqual(be.compute_roc_auc([0, 0, 1, 1], [0.9, 0.8, 0.2, 0.1]), 0.0)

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

    def test_full_matrix_policies_perspectives_tasks_and_doze(self):
        report = be.run_blinded_experiment(
            heldout_sessions=2,
            train_sessions=1,
            num_clients=12,
            num_hours=2,
            cluster_nodes=20,
            base_seed=9001,
        )
        self.assertTrue(report["blinded"])
        self.assertEqual(report["data_source"], "TESTBED")
        # 2 regimes * 5 policies * 3 perspectives * 3 tasks = 90 cells
        self.assertEqual(len(report["results"]), 90)

        # Verify SILENCE produces ~random AUC (0.5) across all tasks
        silence_rows = [r for r in report["results"] if r["policy"] == "SILENCE"]
        self.assertTrue(all(abs(r["auc_mean"] - 0.5) < 1e-9 for r in silence_rows))

        # Verify NO_MASKING under GLOBAL_TESTBED_OBSERVER has high pair identification AUC
        no_mask_pair = next(
            r for r in report["results"]
            if r["regime"] == "NORMAL"
            and r["policy"] == "NO_MASKING"
            and r["perspective"] == "GLOBAL_TESTBED_OBSERVER"
            and r["task"] == "pair_identification"
        )
        self.assertGreater(no_mask_pair["auc_mean"], 0.80)
        self.assertGreater(no_mask_pair["topk_lift_vs_random"], 2.0)

        # Verify CONSTANT_POISSON hides active hours much better than EPOCH_POLICY for ACCESS_OPERATOR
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

        with tempfile.TemporaryDirectory() as tmpdir:
            jp, cp, mp = be.write_experiment_outputs(report, tmpdir)
            self.assertTrue(os.path.isfile(jp))
            self.assertTrue(os.path.isfile(cp))
            self.assertTrue(os.path.isfile(mp))


if __name__ == "__main__":
    unittest.main()
