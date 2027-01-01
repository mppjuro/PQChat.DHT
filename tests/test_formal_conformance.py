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
        self.assertEqual(report["models_count"], 11)

    def test_formal_conformance_detects_summary_drift_and_empty_model(self):
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "docs" / "formal", tmp_root / "docs" / "formal")
            # Symlink Kotlin/tools/scripts trees so only formal summaries differ
            for rel in ("app", "tools", "scripts", "tests"):
                os_src = REPO_ROOT / rel
                if os_src.exists():
                    (tmp_root / rel).symlink_to(os_src)

            md_path = tmp_root / "docs" / "formal" / "verification_summary.md"
            orig_md = md_path.read_text(encoding="utf-8")
            drifted_md = orig_md.replace("PASS", "PASS", 1)
            drifted_md = drifted_md.replace("queries verified across 11 models", "queries verified across 10 models")
            md_path.write_text(drifted_md, encoding="utf-8")
            drift_report = check_formal_conformance(tmp_root)
            self.assertEqual(drift_report["overall_status"], "FAIL")
            self.assertTrue(any("does not match verification_summary.json" in e for e in drift_report["errors"]))

            # Restore MD and corrupt JSON with a zero-lemma model
            md_path.write_text(orig_md, encoding="utf-8")
            json_path = tmp_root / "docs" / "formal" / "verification_summary.json"
            data = json.loads(json_path.read_text(encoding="utf-8"))
            data["models"][0]["total_lemmas"] = 0
            data["models"][0]["passed_lemmas"] = 0
            json_path.write_text(json.dumps(data), encoding="utf-8")
            empty_report = check_formal_conformance(tmp_root)
            self.assertEqual(empty_report["overall_status"], "FAIL")
            self.assertTrue(any("total_lemmas <= 0" in e for e in empty_report["errors"]))

    def test_formal_verification_workflow_runs_conformance_and_verifier_tests(self):
        wf_text = (REPO_ROOT / ".github" / "workflows" / "formal_verification.yml").read_text(encoding="utf-8")
        self.assertIn("check_conformance.py", wf_text)
        self.assertIn("git diff --exit-code docs/formal/verification_summary.json docs/formal/verification_summary.md", wf_text)
        self.assertIn("tests/test_verify_lemmas.py", wf_text)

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
        # Isolated from campaign control so status/abort/finalize_now never block behind a 5h ticker session.
        self.assertEqual(ticker_wf["concurrency"]["group"], "research-dht-ticker-session")
        self.assertEqual(ticker_wf["concurrency"]["cancel-in-progress"], False)
        self.assertEqual(study_wf["jobs"]["manage-campaign"]["permissions"]["actions"], "write")
        self.assertEqual(ticker_wf["jobs"]["execute-tick"]["permissions"]["actions"], "write")
        on_study = study_wf.get("on", study_wf.get(True, {}))
        self.assertEqual(on_study["workflow_dispatch"]["inputs"]["duration_days"]["default"], "7")
        self.assertEqual(on_study["workflow_dispatch"]["inputs"]["sample_interval_minutes"]["default"], "30")
        self.assertEqual(ticker_wf["jobs"]["execute-tick"]["if"], "needs.preflight.outputs.run_tick == 'true'")

    def test_ci_regression_go_sdk_pipefail_and_zip_guards(self):
        """Ensure Go toolchain, libp2p flags, sdkmanager pipefail guards, and artifact dirs are valid."""
        wf_files = list((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
        action_files = list((REPO_ROOT / ".github" / "actions").glob("*/action.yml"))

        for path in wf_files + action_files:
            content = path.read_text(encoding="utf-8")
            self.assertNotIn('go-version: "1.24"', content, f"Stale Go 1.24 version found in {path.name}")
            self.assertNotIn("--port 19101", content, f"Invalid --port flag found in {path.name}")
            if "libp2p-interop-bin" in content and "--bridge-port" in content:
                self.assertIn("--libp2p-port 19101", content, f"Missing --libp2p-port 19101 in {path.name}")
            if "actions/setup-go" in content:
                self.assertIn(
                    "go-version-file: tools/libp2p_interop/go.mod",
                    content,
                    f"Expected go.mod version in {path.name}",
                )

        for rel in (
            ".github/actions/setup-local-dht-stack/action.yml",
            ".github/workflows/research_dht_study.yml",
            ".github/workflows/libp2p_interop.yml",
        ):
            content = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("go-version-file: tools/libp2p_interop/go.mod", content, f"Expected go.mod version in {rel}")

        # Tier-4 cron ticker must never launch an ephemeral localhost libp2p bridge across ticks
        ticker_text = (REPO_ROOT / ".github" / "workflows" / "research_dht_ticker.yml").read_text(encoding="utf-8")
        self.assertNotIn("libp2p-interop-bin", ticker_text)
        self.assertNotIn("127.0.0.1:19100", ticker_text)

        sdk_action = (REPO_ROOT / ".github" / "actions" / "setup-android-sdk" / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("\n        yes 2>/dev/null | sdkmanager", sdk_action)
        self.assertNotIn('echo "no" | avdmanager', sdk_action)
        self.assertIn("(yes 2>/dev/null || true) | sdkmanager", sdk_action)
        self.assertIn('(echo "no" || true) | avdmanager', sdk_action)
        self.assertIn("hw.ramSize", sdk_action)

        nightly_text = (REPO_ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        nightly_data = yaml.safe_load(nightly_text)
        self.assertIn("zip_path.parent.mkdir(parents=True, exist_ok=True)", nightly_text)

        testbed_steps = nightly_data["jobs"]["emulated-byzantine-dht-testbed"]["steps"]
        testbed_env_step = next(s for s in testbed_steps if s.get("uses") == "./.github/actions/setup-build-env")
        self.assertIn("tools/threat_sim/requirements.txt", testbed_env_step["with"]["pip-requirements"])

        summary_steps = nightly_data["jobs"]["generate-thesis-artifacts"]["steps"]
        summary_env_step = next(s for s in summary_steps if s.get("uses") == "./.github/actions/setup-build-env")
        self.assertIn("tools/threat_sim/requirements.txt", summary_env_step["with"]["pip-requirements"])

        audit_action = (REPO_ROOT / ".github" / "actions" / "audit-logcat" / "action.yml").read_text(encoding="utf-8")
        self.assertIn('--input "$f"', audit_action)
        self.assertNotIn('audit_logcat_security.py "$f"', audit_action)

        self.assertIn("hw-keyboard:", sdk_action)
        launch_action = (REPO_ROOT / ".github" / "actions" / "launch-emulators" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("disable-ime:", launch_action)

        api_steps = nightly_data["jobs"]["android-api-matrix-e2e"]["steps"]
        api_sdk_step = next(s for s in api_steps if s.get("uses") == "./.github/actions/setup-android-sdk")
        api_launch_step = next(s for s in api_steps if s.get("uses") == "./.github/actions/launch-emulators")
        self.assertEqual(api_sdk_step["with"]["hw-keyboard"], "no")
        self.assertEqual(api_launch_step["with"]["disable-ime"], "false")

        single_avd_sh = (REPO_ROOT / "scripts" / "run_single_avd_tests.sh").read_text(encoding="utf-8")
        self.assertIn("show_ime_with_hard_keyboard 1", single_avd_sh)

        # Tier 2 nightly workflow must run sequentially (one job and one emulator matrix entry at a time)
        self.assertEqual(nightly_data["concurrency"]["group"], "tier2-nightly-sequential")
        self.assertEqual(nightly_data["concurrency"]["cancel-in-progress"], False)
        nightly_jobs = nightly_data["jobs"]
        self.assertEqual(nightly_jobs["android-api-matrix-e2e"]["strategy"]["max-parallel"], 1)
        self.assertEqual(nightly_jobs["multi-emulator-byzantine-scenarios"]["strategy"]["max-parallel"], 1)
        self.assertIn("slow-chaos-and-byzantine-jvm", nightly_jobs["emulated-byzantine-dht-testbed"]["needs"])
        self.assertIn("emulated-byzantine-dht-testbed", nightly_jobs["android-api-matrix-e2e"]["needs"])
        self.assertIn("android-api-matrix-e2e", nightly_jobs["multi-emulator-byzantine-scenarios"]["needs"])

        # Instrumentation timeout watchdog & deferred local DHT stack startup in API matrix
        app_gradle = (REPO_ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('testInstrumentationRunnerArguments["timeout_msec"]', app_gradle)
        self.assertIn("timeout ", single_avd_sh)
        self.assertIn("connectedDebugAndroidTest", single_avd_sh)
        self.assertIn("-Xmx2048m", single_avd_sh)
        step_names = [s.get("name", "") for s in api_steps]
        single_idx = next(i for i, n in enumerate(step_names) if n.startswith("Run Single-AVD Instrumentation Suite"))
        stack_idx = next(i for i, n in enumerate(step_names) if n == "Start Local Emulated Byzantine DHT + libp2p + Tor Stack")
        self.assertLess(single_idx, stack_idx)
        self.assertIn("timeout-minutes", api_steps[single_idx])

        # Guard against API 29 Espresso.onIdle() deadlock after setOrientationLeft()
        ui_test_kt = (
            REPO_ROOT / "app" / "src" / "androidTest" / "java" / "org" / "pqchat" / "dht" / "PqChatUiAutomatorTest.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("rotateAndAwaitUiReady(", ui_test_kt)
        self.assertIn("pumpComposeFrameWithoutEspresso(", ui_test_kt)
        self.assertNotIn("By.textContains(rotationProbe)", ui_test_kt)
        self.assertNotIn("By.descContains(rotationProbe)", ui_test_kt)
        self.assertNotIn(
            "uiDevice.setOrientationLeft()\n            runQuietly { uiDevice.waitForIdle(1_000L) }\n            composeTestRule.waitForIdle()",
            ui_test_kt,
        )
        bep44_storage_kt = (
            REPO_ROOT / "app" / "src" / "main" / "java" / "org" / "pqchat" / "dht" / "dht" / "leaf" / "Bep44MutableStorage.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("!DhtLeafNode.enableLocalPutVerificationAudit", bep44_storage_kt)


if __name__ == "__main__":
    unittest.main()
