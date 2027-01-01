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

    def test_connected_android_wrapper_and_child_totals(self):
        path = self.root / "TEST-device.xml"
        xml = (
            '<testsuites tests="2"><testsuite tests="1"><testcase classname="A" name="a"/></testsuite>'
            '<testsuite tests="1"><testcase classname="B" name="b"/></testsuite></testsuites>'
        )
        path.write_text(xml)
        gate.require(self.root, "*.xml", {"A": {"a"}, "B": {"b"}})
        for invalid in (
            xml.replace('tests="2"', 'tests="1"'), xml.replace('tests="1"', 'tests="2"'),
            xml.replace('<testsuites ', '<testsuites errors="1" '),
            xml.replace('<testsuite ', '<testsuite skipped="1" '),
            xml.replace('name="b"/>', 'name="b"><failure/></testcase>'),
        ):
            with self.subTest(xml=invalid), self.assertRaises(ValueError):
                path.write_text(invalid)
                gate.read_cases(path)

    def test_pin_setup_near_bottom_uses_short_scroll_and_rechecks_bounds(self):
        orch = driver.MultiEmulatorOrchestrator(driver.parse_args(["--output-dir", str(self.root)]))
        orch.sleep = Mock()
        orch.bob = Mock(screen_width=1080, screen_height=2400)
        orch.bob.find_node.side_effect = [None, (800, 2150, 980, 2300), (800, 1560, 980, 1710)]
        self.assertTrue(orch._click_pin_setting("settings_pin_setup_button"))
        self.assertEqual(orch.bob.swipe.call_count, 2)
        _, y1, _, y2, duration = orch.bob.swipe.call_args.args
        self.assertLess(y1 - y2, 480)
        self.assertGreaterEqual(duration, 700)
        orch.bob.click_element.assert_called_once_with(test_tag="settings_pin_setup_button", auto_scroll=False)

    def test_extended_runs_require_a_green_tier1_and_explicit_main_push(self):
        workflows = Path(".github/workflows")
        jobs = yaml.safe_load((workflows / "commit_tests.yml").read_text())["jobs"]
        prerequisites = {key for key in jobs if not key.startswith("extended-")}
        for name, tier in (("nightly", 2), ("performance", 5)):
            job = jobs[f"extended-{name}"]
            self.assertEqual(set(job["needs"]), prerequisites)
            self.assertEqual(job["if"], "github.event_name == 'push' && github.ref == 'refs/heads/main' "
                             f"&& contains(github.event.head_commit.message, '[tier{tier}]')")
            self.assertEqual(job["uses"], f"./.github/workflows/{name}.yml")
            self.assertNotIn("secrets", job)
            workflow = yaml.safe_load((workflows / f"{name}.yml").read_text())
            events = workflow.get("on", workflow.get(True))
            self.assertEqual(events["workflow_call"], {})
            self.assertIn("schedule", events)
            self.assertIn("workflow_dispatch", events)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.physical",
                      workflow["jobs"]["phone"]["if"])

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
