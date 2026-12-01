#!/usr/bin/env python3
"""Unit tests for docs/formal/verify_lemmas.py dynamic ProVerif parser and traceability."""

import os
import tempfile
import unittest
from pathlib import Path

from docs.formal import verify_lemmas as vl


class TestVerifyLemmas(unittest.TestCase):
    """Validates dynamic ProVerif parsing, reachability checks, negative control model, and traceability."""

    def test_every_model_has_kotlin_test_and_observer_traceability(self):
        repo_root = Path(__file__).resolve().parents[1]
        pv_files = sorted(p.name for p in (repo_root / "docs" / "formal").glob("*.pv"))
        self.assertIn("pqchat_dht_public_ops_and_reachability.pv", pv_files)
        self.assertIn("pqchat_control_weakened_assumption.pv", pv_files)
        for pv in pv_files:
            self.assertIn(pv, vl.MODEL_TRACEABILITY, f"Missing traceability entry for {pv}")
            meta = vl.MODEL_TRACEABILITY[pv]
            self.assertTrue(meta["kotlin_functions"], f"Missing Kotlin linkage for {pv}")
            self.assertTrue(meta["jvm_tests"], f"Missing JVM test linkage for {pv}")
            self.assertTrue(meta["observer_assumptions"], f"Missing observer assumptions for {pv}")

    def test_dynamic_parsing_handles_security_reachability_and_control_models(self):
        synthetic_report = "\n".join([
            "=== MODEL: pqchat_dht_public_ops_and_reachability.pv ===",
            "RESULT not attacker(secret_group_payload[]) is true.",
            "RESULT not attacker(secret_resync_state[]) is true.",
            "RESULT inj-event(DhtGetVerified(t,p,s,v)) ==> inj-event(DhtPutIssued(t,p,s,v)) is true.",
            "RESULT not event(DhtGetVerified(t,p,s,v)) is false.",
            "RESULT not event(GroupFrameAccepted(t,gid,sid,m)) is false.",
            "RESULT not event(Resync0x0EAccepted(t,s,st)) is false.",
            "=== MODEL: pqchat_control_weakened_assumption.pv ===",
            "RESULT inj-event(WeakGetAccepted(t,v)) ==> inj-event(HonestPut(t,v)) is false.",
        ])
        by_model = vl.parse_proverif_report_by_model(synthetic_report)
        ev = vl.evaluate_models(by_model)
        self.assertEqual(ev["overall_status"], "PASS")
        self.assertEqual(ev["total_lemmas"], 7)
        self.assertEqual(ev["passed_lemmas"], 7)
        self.assertEqual(ev["failed_lemmas"], 0)

        pub = next(m for m in ev["models"] if m["model"] == "pqchat_dht_public_ops_and_reachability.pv")
        self.assertEqual(pub["reachability_checks_passed"], 3)
        ctrl = next(m for m in ev["models"] if m["model"] == "pqchat_control_weakened_assumption.pv")
        self.assertEqual(ctrl["control_falsifications_passed"], 1)

        md = vl.render_markdown_summary(ev)
        self.assertIn("blinded_private_dht_experiment.md", md)
        self.assertIn("DhtLeafNode.kt::putMutable/getMutable", md)

    def test_control_model_unexpected_true_fails_verification(self):
        broken_report = "\n".join([
            "=== MODEL: pqchat_control_weakened_assumption.pv ===",
            "RESULT inj-event(WeakGetAccepted(t,v)) ==> inj-event(HonestPut(t,v)) is true.",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            rp = os.path.join(tmpdir, "report.txt")
            with open(rp, "w", encoding="utf-8") as f:
                f.write(broken_report)
            rc = vl.main([rp])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
