#!/usr/bin/env python3
"""Tests for formal-to-implementation conformance and 4-tier GitHub Actions YAML invariants."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from docs.formal.check_conformance import check_formal_conformance
from docs.formal.check_conformance import main as check_conformance_main


class FormalConformanceAndWorkflowTests(unittest.TestCase):
    """Verify ProVerif conformance checks and structural invariants of the 4-tier CI system."""

    def test_formal_conformance_passes(self):
        report = check_formal_conformance(REPO_ROOT)
        self.assertEqual(report["overall_status"], "PASS", f"Formal conformance failures: {report['errors']}")
        self.assertEqual(report["models_count"], 10)

    def test_formal_conformance_cli_accepts_json_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "conformance-report.json"
            exit_code = check_conformance_main(["--json-out", str(out_json)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_json.is_file())
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["overall_status"], "PASS")

    def test_all_workflows_and_actions_parse_as_valid_yaml(self):
        wf_dir = REPO_ROOT / ".github" / "workflows"
        action_dir = REPO_ROOT / ".github" / "actions"

        self.assertFalse((wf_dir / "dht_retention_24h.yml").exists())
        self.assertFalse((wf_dir / "release.yml").exists())

        expected_workflows = [
            "commit_tests.yml",
            "nightly.yml",
            "live_dht_release.yml",
            "research_dht_study.yml",
            "research_dht_ticker.yml",
            "formal_verification.yml",
            "libp2p_interop.yml",
            "docs.yml",
        ]
        for name in expected_workflows:
            data = yaml.safe_load((wf_dir / name).read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, f"Invalid YAML object in {name}")
            self.assertIn("jobs", data)

        for action_yml in sorted(action_dir.glob("*/action.yml")):
            data = yaml.safe_load(action_yml.read_text(encoding="utf-8"))
            self.assertIn("runs", data, f"Missing runs section in {action_yml}")

    def test_tier1_uses_simulated_dht_only_and_zero_emulators(self):
        wf_text = (REPO_ROOT / ".github" / "workflows" / "commit_tests.yml").read_text(encoding="utf-8")
        wf = yaml.safe_load(wf_text)
        on_cfg = wf.get("on", wf.get(True, {}))
        self.assertIn("push", on_cfg)
        self.assertIn("pull_request", on_cfg)
        self.assertIn("-DuseFakeDht=true -DrunRealDhtTests=false", wf_text)
        self.assertNotIn("launch-emulators", wf_text)
        self.assertNotIn("--real-dht", wf_text)
        self.assertIn("summarize_jacoco.py", wf_text)
        self.assertIn("check_conformance.py", wf_text)

    def test_tier3_live_release_strict_single_execution_invariants(self):
        wf_text = (REPO_ROOT / ".github" / "workflows" / "live_dht_release.yml").read_text(encoding="utf-8")
        wf = yaml.safe_load(wf_text)
        on_cfg = wf.get("on", wf.get(True, {}))
        self.assertEqual(list(on_cfg.keys()), ["workflow_dispatch"])
        self.assertEqual(wf["concurrency"]["group"], "live-dht-single-execution")
        self.assertEqual(wf["concurrency"]["cancel-in-progress"], False)

        jobs = wf["jobs"]
        for job_id, job in jobs.items():
            self.assertEqual(job.get("strategy", {}).get("max-parallel"), 1, f"{job_id} must set max-parallel: 1")
        self.assertIn("needs", jobs["phase-2-live-dht-core"])
        self.assertIn("needs", jobs["phase-3-live-groups-media-privacy"])
        self.assertIn("needs", jobs["phase-4-live-background-audit"])
        self.assertEqual(jobs["publish-release"]["if"], "success()")

    def test_tier4_research_workflows_use_state_branch_and_gate(self):
        study_wf = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "research_dht_study.yml").read_text(encoding="utf-8")
        )
        ticker_wf = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "research_dht_ticker.yml").read_text(encoding="utf-8")
        )
        self.assertEqual(study_wf["concurrency"]["group"], "research-dht-campaign-state")
        self.assertEqual(ticker_wf["concurrency"]["group"], "research-dht-campaign-state")
        on_study = study_wf.get("on", study_wf.get(True, {}))
        self.assertEqual(on_study["workflow_dispatch"]["inputs"]["duration_days"]["default"], "7")
        self.assertEqual(on_study["workflow_dispatch"]["inputs"]["sample_interval_minutes"]["default"], "30")
        self.assertEqual(ticker_wf["jobs"]["execute-tick"]["if"], "needs.preflight.outputs.run_tick == 'true'")


if __name__ == "__main__":
    unittest.main()
