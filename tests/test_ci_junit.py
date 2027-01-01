"""Regression coverage for the CI evidence gate and offline process restart."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call

import yaml

from scripts import check_ci_junit as gate
from tools import e2e_emulator_orchestrator as driver


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_single_artifact_extracted_into_download_root(self):
        path = self.root / "TEST-org.pqchat.dht.dht.fuzz.JazzerFuzzTest.xml"
        cases = "".join(f'<testcase classname="JazzerFuzzTest" name="{name}"/>' for name in gate.SMOKE)
        path.write_text(f'<testsuite tests="5">{cases}</testsuite>')
        subprocess.run([sys.executable, "-m", "scripts.check_ci_junit", "tier1", str(self.root)], check=True)

    def test_require_named_cases_in_the_right_class(self):
        expected = {"Suite": {"one"}}
        with self.assertRaises(ValueError):
            gate.require(self.root, "*.xml", expected)
        path = self.root / "cases.xml"
        for case in (
            '', '<testcase classname="Suite" name="two"/>',
            '<testcase classname="Other" name="one"/>',
            '<testcase classname="Suite" name="one" simulation="true"/>',
            '<testcase classname="Suite" name="one"><skipped/></testcase>',
            '<testcase classname="Suite" name="one"><failure/></testcase>',
            '<testcase classname="Suite" name="one"><system-out>Advisory warning</system-out></testcase>',
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                path.write_text(f'<testsuite tests="1">{case}</testsuite>')
                gate.require(self.root, "*.xml", expected)
        path.write_text('<testsuite tests="1"><testcase classname="org.pqchat.Suite" name="one()"/></testsuite>')
        gate.require(self.root, "*.xml", expected)

    def test_matrix_requires_all_android_versions_and_four_party_delivery(self):
        jobs = yaml.safe_load(Path(".github/workflows/nightly.yml").read_text())["jobs"]
        matrix = jobs["android-api-matrix-e2e"]["strategy"]["matrix"]
        self.assertEqual(matrix["api_level"], ["26", "29", "33", "35", "36"])
        scenarios = jobs["multi-emulator-byzantine-scenarios"]["strategy"]["matrix"]["include"]
        self.assertIn(("four_party_group", 4), [(s["mode"], s["nodes"]) for s in scenarios])
        args = driver.parse_args(["--full", "--nodes", "4", "--dry-run", "--output-dir", str(self.root)])
        orch = driver.MultiEmulatorOrchestrator(args)
        self.assertTrue(orch.run())
        orch.report_entries = [e for e in orch.report_entries if e["step"] != "Alice Received Msg 4"]
        self.assertEqual(orch.evaluate_required_assertions(), (False, ["Alice Received Msg 4"]))
        with self.assertRaisesRegex(ValueError, "dry-run"):
            gate.read_cases(self.root / "junit-e2e.xml")

    def test_process_must_change_and_network_is_restored_on_failure(self):
        args = driver.parse_args(["--verify-network-loss", "--verify-process-restart",
                                  "--nodes", "2", "--output-dir", str(self.root)])
        orch = driver.MultiEmulatorOrchestrator(args)
        orch.sleep = Mock()
        orch.alice = Mock()
        orch.bob = Mock()
        orch.bob.checked.side_effect = ["", "", "123", "", "123"]
        orch.bob.shell.side_effect = [(0, "123", ""), (1, "", ""), (0, "", ""), (0, "", "")]
        orch._ensure_direct_chat_alice_bob = Mock(return_value=True)
        with self.assertRaisesRegex(RuntimeError, "process death"):
            orch._phase_network_loss_and_doze_recovery()
        orch.bob.shell.assert_has_calls([
            call("pidof org.pqchat.dht", timeout=3), call("pidof org.pqchat.dht", timeout=3),
            call("svc wifi enable"), call("svc data enable"),
        ])
        self.assertIn("Offline process restart", orch.evaluate_required_assertions()[1])
