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

    def test_required_lemmas_enforced_for_protocol_and_unlinkability(self):
        # Missing Cover-ACK / Introducer lemmas in pqchat_protocol.pv must fail
        incomplete_proto = "\n".join([
            "=== MODEL: pqchat_protocol.pv ===",
            "RESULT not attacker(secret_master_key[]) is true.",
        ])
        ev_proto = vl.evaluate_models(vl.parse_proverif_report_by_model(incomplete_proto))
        self.assertEqual(ev_proto["overall_status"], "FAIL")

        # Missing Observational equivalence in pqchat_unlinkability.pv must fail
        incomplete_unlink = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT not attacker(secret_master_key[]) is true.",
        ])
        ev_unlink = vl.evaluate_models(vl.parse_proverif_report_by_model(incomplete_unlink))
        self.assertEqual(ev_unlink["overall_status"], "FAIL")

        # Complete required lemmas pass
        complete_report = "\n".join([
            "=== MODEL: pqchat_protocol.pv ===",
            "RESULT not attacker(secret_read_bitmap[]) is true.",
            "RESULT not attacker(secret_read_base_seq[]) is true.",
            "RESULT inj-event(AliceRecvReadReceipt(t,s,b,r)) ==> inj-event(BobSentReadReceipt(t,s,b,r)) is true.",
            "RESULT not attacker(secret_introducer_card[]) is true.",
            "RESULT not attacker(secret_introducer_seed_C[]) is true.",
            "RESULT inj-event(AliceAcceptedIntroducer(a,ck,cx,sc)) ==> inj-event(BobIntroducedContact(a,ck,cx,sc)) is true.",
            "RESULT event(BobAcceptedHybridRevocation(edPk,sqiPk,revEp,newEp,newPkHash)) ==> event(AliceIssuedHybridRevocation(edPk,sqiPk,revEp,newEp,newPkHash)) is true.",
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT Observational equivalence is true.",
        ])
        ev_ok = vl.evaluate_models(vl.parse_proverif_report_by_model(complete_report))
        self.assertEqual(ev_ok["overall_status"], "PASS")
        self.assertEqual(ev_ok["models_count"], 2)


if __name__ == "__main__":
    unittest.main()
