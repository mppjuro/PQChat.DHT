#!/usr/bin/env python3
"""Regression tests for tools/e2e_emulator_orchestrator.py and CI E2E workflow configs."""

import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import e2e_emulator_orchestrator as e2e


class TestE2eOrchestratorAndWorkflows(unittest.TestCase):
    """Validates strict required assertions, JUnit XML, anonymized screenshots, and CI workflow syntax."""

    def test_production_profile_dry_run_passes_and_emits_junit_xml(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args([
                "--nodes", "3",
                "--dry-run",
                "--full",
                "--no-fast-mode",
                "--no-manual-sync",
                "--verify-cover-ack",
                "--verify-network-loss",
                "--verify-doze-delivery",
                "--output-dir", tmpdir,
            ])
            orch = e2e.MultiEmulatorOrchestrator(args)
            self.assertFalse(orch.sync_if_allowed(orch.alice))
            ok = orch.run()
            self.assertTrue(ok)
            junit_path = Path(tmpdir) / "junit-e2e.xml"
            self.assertTrue(junit_path.is_file())
            tree = ET.parse(junit_path)
            self.assertEqual(tree.getroot().attrib.get("failures"), "0")
            self.assertTrue((Path(tmpdir) / "anonymized_screenshots").is_dir())
            expected_thesis = [
                "01_handshake_qr.png",
                "02_sas_verification.png",
                "03_pqc_chat.png",
                "04_poll_and_voice.png",
                "05_diagnostics.png",
                "06_decoy_notes.png",
            ]
            for png_name in expected_thesis:
                self.assertTrue(
                    (Path(tmpdir) / "thesis_screenshots" / png_name).is_file(),
                    f"Missing thesis screenshot {png_name}",
                )
            passed_steps = {entry["step"] for entry in orch.report_entries if entry["status"] == "PASS"}
            for expected_step in (
                "Group Emoji Reaction (0x07)",
                "Group Location Pin (0x08)",
                "Group Ephemeral Message (MAGIC_EPHEMERAL)",
                "Duress PIN & DecoyNotesScreen",
            ):
                self.assertIn(expected_step, passed_steps)

    def test_missing_required_assertion_fails_orchestration(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args([
                "--nodes", "2",
                "--dry-run",
                "--verify-cover-ack",
                "--verify-doze-delivery",
                "--output-dir", tmpdir,
            ])
            orch = e2e.MultiEmulatorOrchestrator(args)
            # Only log 1 step -> missing required assertions (SAS 8-Digit Match, Direct Message, Cover-ACK, Post-Doze)
            orch.log_step("Dummy Step", "PASS", "Not enough")
            req_ok, missing = orch.evaluate_required_assertions()
            self.assertFalse(req_ok)
            self.assertIn("SAS 8-Digit Match (alice_bob)", missing)
            self.assertIn("Sender Cover-ACK State", missing)
            self.assertIn("Post-Doze Delivery", missing)
            junit_path = orch.write_junit_xml(missing)
            tree = ET.parse(junit_path)
            self.assertGreater(int(tree.getroot().attrib["failures"]), 0)

    def test_nightly_and_commit_workflows_have_valid_profiles_and_clean_matrix(self):
        repo_root = Path(__file__).resolve().parents[1]
        nightly = (repo_root / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        commit_wf = (repo_root / ".github" / "workflows" / "commit_tests.yml").read_text(encoding="utf-8")

        self.assertNotIn("Multi-Emulator ${{ matrix.mode }}", nightly)
        self.assertIn("Multi-Emulator E2E — ${{ matrix.label }}", nightly)
        self.assertIn("--no-fast-mode --no-manual-sync", nightly)
        self.assertIn("junit-e2e.xml", nightly)
        self.assertIn("anonymized_screenshots/", nightly)
        self.assertIn("thesis-ui-screenshots.zip", nightly)
        self.assertIn("scripts/audit_logcat_security.py", nightly)

        self.assertIn('branches: [ "**" ]', commit_wf)
        self.assertIn("pull_request:", commit_wf)
        self.assertIn("junit-e2e.xml", commit_wf)
        self.assertIn("scripts/audit_logcat_security.py", commit_wf)


if __name__ == "__main__":
    unittest.main()
