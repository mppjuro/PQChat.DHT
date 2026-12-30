#!/usr/bin/env python3
"""Unit tests for docs/formal/verify_lemmas.py dynamic ProVerif parser, fail-closed checks, and traceability."""

import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from docs.formal import verify_lemmas as vl


class TestVerifyLemmas(unittest.TestCase):
    """Validate dynamic ProVerif parsing, fail-closed error handling, reachability, control model, and sync."""

    def test_every_model_has_kotlin_test_and_observer_traceability(self):
        repo_root = Path(__file__).resolve().parents[1]
        pv_files = sorted(p.name for p in (repo_root / "docs" / "formal").glob("*.pv"))
        self.assertIn("pqchat_dht_public_ops_and_reachability.pv", pv_files)
        self.assertIn("pqchat_control_weakened_assumption.pv", pv_files)
        self.assertIn("pqchat_ecc_broken.pv", pv_files)
        self.assertEqual(len(pv_files), 11)
        for pv in pv_files:
            self.assertIn(pv, vl.MODEL_TRACEABILITY, f"Missing traceability entry for {pv}")
            self.assertIn(pv, vl.REQUIRED_LEMMA_PATTERNS, f"Missing required lemma patterns for {pv}")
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
            "RESULT inj-event(GroupFrameAccepted(t,gid,sid,m)) ==> inj-event(GroupFrameSent(t,gid,sid,m)) is true.",
            "RESULT inj-event(Resync0x0EAccepted(t,s,st)) ==> inj-event(Resync0x0ESent(t,s,st)) is true.",
            "RESULT not event(DhtGetVerified(t,p,s,v)) is false.",
            "RESULT not event(GroupFrameAccepted(t,gid,sid,m)) is false.",
            "RESULT not event(Resync0x0EAccepted(t,s,st)) is false.",
            "=== MODEL: pqchat_control_weakened_assumption.pv ===",
            "RESULT inj-event(WeakGetAccepted(t,v)) ==> inj-event(HonestPut(t,v)) is false.",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(synthetic_report)
        self.assertEqual(parse_errors, {})
        ev = vl.evaluate_models(by_model, parse_errors=parse_errors)
        self.assertEqual(ev["overall_status"], "PASS")
        self.assertEqual(ev["total_lemmas"], 9)
        self.assertEqual(ev["passed_lemmas"], 9)
        self.assertEqual(ev["failed_lemmas"], 0)

        pub = next(m for m in ev["models"] if m["model"] == "pqchat_dht_public_ops_and_reachability.pv")
        self.assertEqual(pub["reachability_checks_passed"], 3)
        ctrl = next(m for m in ev["models"] if m["model"] == "pqchat_control_weakened_assumption.pv")
        self.assertEqual(ctrl["control_falsifications_passed"], 1)

        md = vl.render_markdown_summary(ev)
        self.assertIn("blinded_private_dht_experiment.md", md)
        self.assertIn("DhtLeafNode.kt::putMutable/getMutable", md)

    def test_empty_model_fails_overall_status(self):
        report = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT Observational equivalence is true.",
            "=== MODEL: pqchat_secrecy.pv ===",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(report)
        ev = vl.evaluate_models(by_model, parse_errors=parse_errors)
        self.assertEqual(ev["overall_status"], "FAIL")
        self.assertGreater(ev["failed_lemmas"], 0)
        secrecy = next(m for m in ev["models"] if m["model"] == "pqchat_secrecy.pv")
        self.assertEqual(secrecy["status"], "FAIL")
        self.assertEqual(secrecy["total_lemmas"], 0)

    def test_missing_expected_model_fails_cli_and_evaluate(self):
        partial_report = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT Observational equivalence is true.",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(partial_report)
        ev = vl.evaluate_models(
            by_model,
            expected_models=["pqchat_unlinkability.pv", "pqchat_ecc_broken.pv"],
            parse_errors=parse_errors,
        )
        self.assertEqual(ev["overall_status"], "FAIL")
        missing = next(m for m in ev["models"] if m["model"] == "pqchat_ecc_broken.pv")
        self.assertEqual(missing["status"], "FAIL")

        with tempfile.TemporaryDirectory() as tmpdir:
            rp = os.path.join(tmpdir, "report.txt")
            with open(rp, "w", encoding="utf-8") as f:
                f.write(partial_report)
            self.assertEqual(vl.main([rp]), 1)
            self.assertEqual(vl.main([rp, "--allow-partial"]), 0)

    def test_unrecognized_result_and_syntax_error_fail(self):
        bad_result = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT Observational equivalence is true.",
            "RESULT Something weird happened without verdict",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(bad_result)
        ev = vl.evaluate_models(by_model, parse_errors=parse_errors)
        self.assertEqual(ev["overall_status"], "FAIL")

        syntax_err = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            'File "docs/formal/pqchat_unlinkability.pv", line 42, characters 1-5:',
            "Syntax error",
            "RESULT Observational equivalence is true.",
        ])
        by_model2, parse_errors2 = vl.parse_proverif_report_detailed(syntax_err)
        ev2 = vl.evaluate_models(by_model2, parse_errors=parse_errors2)
        self.assertEqual(ev2["overall_status"], "FAIL")

    def test_cannot_be_proved_and_unknown_model_fail(self):
        cannot_prove = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT Observational equivalence is cannot be proved.",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(cannot_prove)
        ev = vl.evaluate_models(by_model, parse_errors=parse_errors)
        self.assertEqual(ev["overall_status"], "FAIL")

        cannot_prove_bare = "\n".join([
            "=== MODEL: pqchat_ecc_broken.pv ===",
            "RESULT not event(AliceFinishedBrokenEcc(pkk,s)) cannot be proved.",
        ])
        by_model_bare, parse_errors_bare = vl.parse_proverif_report_detailed(cannot_prove_bare)
        self.assertEqual(parse_errors_bare, {})
        self.assertEqual(
            by_model_bare["pqchat_ecc_broken.pv"],
            [("not event(AliceFinishedBrokenEcc(pkk,s))", "cannot be proved")],
        )
        ev_bare = vl.evaluate_models(by_model_bare, parse_errors=parse_errors_bare)
        self.assertEqual(ev_bare["overall_status"], "FAIL")

        orphan_result = "RESULT Observational equivalence is true.\n"
        by_model2, parse_errors2 = vl.parse_proverif_report_detailed(orphan_result)
        ev2 = vl.evaluate_models(by_model2, parse_errors=parse_errors2)
        self.assertEqual(ev2["overall_status"], "FAIL")
        self.assertEqual(ev2["models"][0]["model"], "unknown_model.pv")

    def test_control_model_unexpected_true_fails_verification(self):
        broken_report = "\n".join([
            "=== MODEL: pqchat_control_weakened_assumption.pv ===",
            "RESULT inj-event(WeakGetAccepted(t,v)) ==> inj-event(HonestPut(t,v)) is true.",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            rp = os.path.join(tmpdir, "report.txt")
            with open(rp, "w", encoding="utf-8") as f:
                f.write(broken_report)
            rc = vl.main([rp, "--allow-partial"])
            self.assertEqual(rc, 1)

    def test_reachability_true_and_security_invariant_false_fail(self):
        unreachable = "\n".join([
            "=== MODEL: pqchat_post_compromise.pv ===",
            "RESULT not attacker(secret_new_chain_key[]) is true.",
            "RESULT not attacker(secret_msg_post_rekey[]) is true.",
            "RESULT event(AliceAcceptedRekey(ep,pkk,pkx,ct,eph)) ==> event(BobConfirmedRekey(ep,pkk,pkx,ct,eph)) is true.",
            "RESULT not event(AliceAcceptedRekey(ep,pkk,pkx,ct,eph)) is true.",
        ])
        by_model, parse_errors = vl.parse_proverif_report_detailed(unreachable)
        ev = vl.evaluate_models(by_model, parse_errors=parse_errors)
        self.assertEqual(ev["overall_status"], "FAIL")

        broken_group_invariant = "\n".join([
            "=== MODEL: pqchat_group_protocol.pv ===",
            "RESULT not attacker(secret_sender_group_chain_key[]) is true.",
            "RESULT inj-event(BobRecvGroupMsg(t,g,s,m)) ==> inj-event(AliceSentGroupMsg(t,g,s,m)) is true.",
            "RESULT not attacker(secret_group_msg_pre_leave[]) is true.",
            "RESULT not attacker(secret_group_msg_post_leave[]) is true.",
            "RESULT inj-event(CharlieRecvGroupMsgEpoch2(t,g,s,e,m)) ==> inj-event(BobSentGroupMsgEpoch2(t,g,s,e,m)) is true.",
            "RESULT not event(DepartedMemberMsgAccepted(g,d,e,m)) is false.",
            "RESULT not event(BobRecvGroupMsg(t,g,s,m)) is false.",
            "RESULT not event(CharlieRecvGroupMsgEpoch2(t,g,s,e,m)) is false.",
        ])
        by_model2, parse_errors2 = vl.parse_proverif_report_detailed(broken_group_invariant)
        ev2 = vl.evaluate_models(by_model2, parse_errors=parse_errors2)
        self.assertEqual(ev2["overall_status"], "FAIL")
        self.assertFalse(
            vl.is_expected_false_query("pqchat_group_protocol.pv", "not event(DepartedMemberMsgAccepted(g,d,e,m))")
        )
        self.assertFalse(
            vl.is_expected_false_query("pqchat_duress_wipe.pv", "not event(SwappedRecordDecrypted(secret_db_payload[]))")
        )

    def test_required_lemmas_enforced_for_protocol_and_unlinkability(self):
        incomplete_proto = "\n".join([
            "=== MODEL: pqchat_protocol.pv ===",
            "RESULT not attacker(secret_master_key[]) is true.",
        ])
        ev_proto = vl.evaluate_models(vl.parse_proverif_report_by_model(incomplete_proto))
        self.assertEqual(ev_proto["overall_status"], "FAIL")

        incomplete_unlink = "\n".join([
            "=== MODEL: pqchat_unlinkability.pv ===",
            "RESULT not attacker(secret_master_key[]) is true.",
        ])
        ev_unlink = vl.evaluate_models(vl.parse_proverif_report_by_model(incomplete_unlink))
        self.assertEqual(ev_unlink["overall_status"], "FAIL")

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

    def test_checked_in_summaries_match_and_pass_all_models(self):
        repo_root = Path(__file__).resolve().parents[1]
        formal_dir = repo_root / "docs" / "formal"
        summary_json = json.loads((formal_dir / "verification_summary.json").read_text(encoding="utf-8"))
        summary_md = (formal_dir / "verification_summary.md").read_text(encoding="utf-8")

        self.assertEqual(summary_json["overall_status"], "PASS")
        self.assertEqual(summary_json["models_count"], 11)
        self.assertEqual(summary_json["failed_lemmas"], 0)
        self.assertEqual(summary_json["passed_lemmas"], summary_json["total_lemmas"])
        self.assertGreater(summary_json["total_lemmas"], 0)

        m = re.search(
            r"\*\*Overall Verdict:\*\*\s*`([A-Z]+)`\s*\((\d+)/(\d+)\s+queries verified across\s+(\d+)\s+models\)\.",
            summary_md,
        )
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(1), summary_json["overall_status"])
        self.assertEqual(int(m.group(2)), summary_json["passed_lemmas"])
        self.assertEqual(int(m.group(3)), summary_json["total_lemmas"])
        self.assertEqual(int(m.group(4)), summary_json["models_count"])


if __name__ == "__main__":
    unittest.main()
