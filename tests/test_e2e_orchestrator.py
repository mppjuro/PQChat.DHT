#!/usr/bin/env python3
"""Regression tests for tools/e2e_emulator_orchestrator.py and CI E2E workflow configs."""

import io
import os
import tempfile
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import e2e_emulator_orchestrator as e2e


class TestE2eOrchestratorAndWorkflows(unittest.TestCase):
    """Validates strict required assertions, JUnit XML, anonymized screenshots, and CI workflow syntax."""

    def test_thesis_pairing_masks_cover_qr_target_and_sas_and_strip_metadata(self):
        from PIL import Image, PngImagePlugin

        with tempfile.TemporaryDirectory() as tmpdir:
            device = e2e.MultiEmulatorOrchestrator(e2e.parse_args(["--dry-run", "--output-dir", tmpdir])).alice
            device.dry_run = False
            device.allow_artifact_screenshots = False
            device.screen_width, device.screen_height = 100, 160
            stream = io.BytesIO()
            meta = PngImagePlugin.PngInfo()
            meta.add_text("Comment", "synthetic input")
            Image.new("RGB", (100, 160), "red").save(stream, "PNG", pnginfo=meta)
            device._capture_png_bytes = Mock(return_value=stream.getvalue())
            device.find_node = Mock(return_value=(15, 20, 85, 90))
            for filename, tag in (("01_handshake_qr.png", "handshake_qr_code_card"),
                                  ("02_sas_verification.png", "handshake_sas_code")):
                path = device.capture_thesis_screenshot(filename, Path(tmpdir), tag)
                device._capture_png_bytes.assert_called_with(memory_only=True)
                with Image.open(path) as result:
                    self.assertNotIn("Comment", result.info)
                    self.assertEqual(result.getpixel((40, 40)), (18, 24, 34))
                    self.assertEqual(result.getpixel((10, 10)), (255, 0, 0))
                    if filename.startswith("01"):
                        self.assertEqual(result.getpixel((8, 130)), (18, 24, 34))
                self.assertTrue(path.with_suffix(".mask.json").exists())
                self.assertIsNone(device.capture_thesis_screenshot(filename, Path(tmpdir)))
                self.assertFalse(path.exists())
                self.assertFalse(path.with_suffix(".mask.json").exists())
            self.assertIsNone(device.capture_thesis_screenshot("03_pqc_chat.png", Path(tmpdir)))

    def test_thesis_pairing_rejects_moving_or_invalid_masks_without_disk_fallback(self):
        from PIL import Image

        with tempfile.TemporaryDirectory() as tmpdir:
            device = e2e.MultiEmulatorOrchestrator(e2e.parse_args(["--dry-run", "--output-dir", tmpdir])).alice
            device.dry_run = False
            device.screen_width, device.screen_height = 100, 160
            stream = io.BytesIO()
            Image.new("RGB", (100, 160), "red").save(stream, "PNG")
            valid = (10, 20, 90, 60)
            device.shell = Mock()
            args = ("02_sas_verification.png", Path(tmpdir), "handshake_sas_code")
            device.find_node = Mock(return_value=valid)
            with patch.object(e2e.subprocess, "run", return_value=Mock(returncode=1)):
                self.assertIsNone(device.capture_thesis_screenshot(*args))
                device.shell.assert_not_called()
            device._capture_png_bytes = Mock(return_value=stream.getvalue())
            for bounds in (None, (1, 0, 101, 42), (10, 0, 10, 25), (-1, 0, 50, 25)):
                device.find_node = Mock(return_value=bounds)
                self.assertIsNone(device.capture_thesis_screenshot(*args))
            device.find_node = Mock(side_effect=[valid, (10, 21, 90, 61)])
            self.assertIsNone(device.capture_thesis_screenshot(*args))
            self.assertFalse(list(Path(tmpdir).rglob("*.png")))

    def test_rekey_does_not_send_more_taps_while_the_counter_catches_up(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--nodes", "4", "--dry-run", "--output-dir", tmpdir])
            orch = e2e.MultiEmulatorOrchestrator(args)
            orch.alice = Mock()
            orch.alice.find_node.return_value = (10, 10, 30, 30)
            elapsed = [0.0]
            orch.sleep = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
            # Reproduce the lag observed in the four-emulator run starting at TX 7.
            states = [(1, 7), (1, 12), (1, 15), (1, 23), (1, 31), (1, 39),
                      (1, 44), (1, 47), (1, 49), (1, 50), (2, 0), (2, 0), (2, 1)]
            orch.alice.get_group_epoch_and_tx.side_effect = states
            with patch.object(e2e.time, "monotonic", side_effect=lambda: elapsed[0]):
                self.assertEqual(orch._drive_rekey_burst(7), (2, 1))
            sends = [c.args[-1] for c in orch.alice.checked.call_args_list if c.args[2] == "text"]
            self.assertEqual(sends, [f"R{i:02d}" for i in range(1, 45)])

    def test_rekey_retries_only_the_missing_send_after_a_stall(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--nodes", "4", "--dry-run", "--output-dir", tmpdir])
            orch = e2e.MultiEmulatorOrchestrator(args)
            orch.alice = Mock()
            orch.alice.find_node.return_value = (10, 10, 30, 30)
            elapsed = [0.0]
            orch.sleep = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
            orch.alice.get_group_epoch_and_tx.side_effect = [(1, 50)] * 16 + [(2, 1)]
            with patch.object(e2e.time, "monotonic", side_effect=lambda: elapsed[0]):
                self.assertEqual(orch._drive_rekey_burst(49), (2, 1))
            sends = [c.args[-1] for c in orch.alice.checked.call_args_list if c.args[2] == "text"]
            self.assertEqual(sends, ["R01", "R02", "R03"])
            self.assertGreaterEqual(elapsed[0], 15)

    def test_rekey_requires_a_committed_new_epoch_send(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--nodes", "4", "--dry-run", "--output-dir", tmpdir])
            orch = e2e.MultiEmulatorOrchestrator(args)
            orch.alice = Mock()
            orch.alice.find_node.return_value = (10, 10, 30, 30)
            orch.alice.get_group_epoch_and_tx.return_value = (2, 0)
            elapsed = [0.0]
            orch.sleep = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
            with patch.object(e2e.time, "monotonic", side_effect=lambda: elapsed[0]):
                self.assertIsNone(orch._drive_rekey_burst(50))
            self.assertLess(elapsed[0], 241)
            self.assertEqual(orch.alice.checked.call_count, 3)

    def test_no_manual_sync_blocks_all_devices_before_ui_interaction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--nodes", "4", "--dry-run", "--no-manual-sync", "--output-dir", tmpdir])
            orch = e2e.MultiEmulatorOrchestrator(args)
            for device in orch.active_devices:
                device.dry_run = False
                with patch.object(device, "find_node") as find, patch.object(device, "tap") as tap:
                    self.assertFalse(device.trigger_sync())
                    for tag in ("chat_sync_chip", "contact_list_sync_chip"):
                        self.assertFalse(device.click_element(test_tag=tag))
                    find.assert_not_called()
                    tap.assert_not_called()

    def test_live_core_requires_standalone_receipt_before_reply_and_rekey(self):
        for receipt_after in (110, 301):
            with self.subTest(receipt_after=receipt_after), tempfile.TemporaryDirectory() as tmpdir:
                args = e2e.parse_args(["--real-dht", "--live-phase", "core", "--dry-run", "--output-dir", tmpdir])
                orch = e2e.MultiEmulatorOrchestrator(args)
                orch.args.dry_run = False
                orch.alice, orch.bob = Mock(), Mock()
                elapsed = [0.0]
                orch.sleep = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
                orch.log_step = Mock()
                orch.record_thesis_screenshot = Mock()
                orch.alice.check_sender_cover_ack_state.side_effect = lambda: elapsed[0] >= receipt_after + 10
                orch.alice.find_node.side_effect = lambda text: text == "TX: 2  RX: 2"
                with patch.object(e2e.time, "monotonic", side_effect=lambda: elapsed[0]):
                    orch._phase_2_direct_messaging_and_rekey()
                results = {c.args[0]: c.args[1] for c in orch.log_step.call_args_list}
                if receipt_after == 110:
                    self.assertEqual(results["Sender Cover-ACK State"], "PASS")
                    self.assertEqual(results["ML-KEM-512 Rekey"], "PASS")
                    orch.bob.type_text.assert_called_once()
                else:
                    self.assertEqual(results["Sender Cover-ACK State"], "FAIL")
                    orch.bob.type_text.assert_not_called()
                    self.assertNotIn("ML-KEM-512 Rekey", results)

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
            summary_path = Path(tmpdir) / "e2e_summary.json"
            self.assertTrue(summary_path.is_file())
            import json
            summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertTrue(summary_data["overall_passed"])
            self.assertEqual(summary_data["nodes"], 3)
            self.assertEqual(summary_data["failed"], 0)
            expected_thesis = [
                "00_onboarding.png",
                "07_research_export.png",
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
        live_wf = (repo_root / ".github" / "workflows" / "live_dht_release.yml").read_text(encoding="utf-8")

        self.assertNotIn("Multi-Emulator ${{ matrix.mode }}", nightly)
        self.assertIn("Multi-Emulator E2E — ${{ matrix.label }}", nightly)
        self.assertIn("mode: blind_republish", nightly)
        self.assertIn("--blind-republish", nightly)
        self.assertIn("--no-fast-mode --no-manual-sync", nightly)
        self.assertIn("anonymized_screenshots", nightly)
        self.assertIn("thesis-ui-screenshots.zip", nightly)
        self.assertIn("./.github/actions/audit-logcat", nightly)
        self.assertIn("byzantine_dht_harness.py", nightly)
        self.assertNotIn("--real-dht", nightly)
        self.assertNotIn("org.pqchat.dht.fuzz.*", nightly)
        self.assertNotIn("Fuzz targets executed", nightly)
        for target in ("fuzzBencode", "fuzzKrpcMessage", "fuzzBinaryFrameCodec", "fuzzPng8Compressor", "fuzzKeystoreCrypto"):
            self.assertIn(target, nightly)
        self.assertIn("org.pqchat.dht.dht.fuzz.JazzerFuzzTest.${TARGET}", nightly)

        self.assertIn('branches: [ "**" ]', commit_wf)
        self.assertIn("pull_request:", commit_wf)
        self.assertIn("-DuseFakeDht=true -DrunRealDhtTests=false", commit_wf)
        self.assertIn("jacocoDebugUnitTestReport", commit_wf)
        self.assertIn("check_conformance.py", commit_wf)

        self.assertIn("--real-dht", live_wf)
        self.assertIn("publish-release", live_wf)

    def test_handshake_diag_redaction_and_node_state_helpers(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dev = e2e.AdbDevice("emulator-5560", "Dave", Path(tmpdir), dry_run=True)
            dev.dry_run = False
            xml_tree = ET.fromstring(
                '<hierarchy>'
                '<node resource-id="handshake_encapsulate_button" enabled="false" text="Encapsulate" />'
                '<node resource-id="bob_handshake_status" enabled="true">'
                '<node text="Put failed target=0123456789abcdef0123456789abcdef sas=1234-5678" />'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=xml_tree):
                self.assertFalse(dev.is_node_enabled("handshake_encapsulate_button"))
                self.assertTrue(dev.is_node_enabled("bob_handshake_status"))
                self.assertIsNone(dev.is_node_enabled("missing_tag"))
                status_text = dev.get_node_subtree_text("bob_handshake_status")
                sanitized = e2e._sanitize_handshake_diag(status_text)
                self.assertIn("<hex>", sanitized)
                self.assertIn("<sas>", sanitized)
                self.assertNotIn("0123456789abcdef0123456789abcdef", sanitized)
                self.assertNotIn("1234-5678", sanitized)
            self.assertEqual(e2e._sanitize_handshake_diag(None), "<none>")

    def test_perform_pair_handshake_retaps_dropped_encapsulate_tap(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--nodes", "4", "--dry-run", "--full", "--output-dir", tmpdir])
            orch = e2e.MultiEmulatorOrchestrator(args)
            orch.args.dry_run = False
            orch.dry_run = False
            for dev in (orch.alice, orch.dave):
                dev.dry_run = False

            taps = []

            def fake_click(dev):
                def _click(**kwargs):
                    taps.append((dev.name, kwargs.get("test_tag") or kwargs.get("text")))
                    return True
                return _click

            # Simulate: first 1 check finds no SAS & button still enabled without status -> triggers re-tap -> then SAS appears on both
            poll_count = {"dave_status_checks": 0}

            def dave_find_node(**kwargs):
                tag = kwargs.get("test_tag")
                text = kwargs.get("text")
                if tag == "handshake_bob_tab":
                    return (0, 0, 10, 10)
                if tag == "bob_handshake_status":
                    poll_count["dave_status_checks"] += 1
                    return None
                if tag == "handshake_confirm_verified_button" or text == "Confirm identity":
                    return (0, 0, 10, 10) if poll_count["dave_status_checks"] >= 1 else None
                return (0, 0, 10, 10)

            monotonic_values = iter([
                0.0,   # encapsulate_tap_time initial
                0.0,   # deadline = now + 90
                9.0,   # first while check -> elapsed since tap >= 8.0 -> triggers re-tap!
                9.0,   # encapsulate_tap_time reset
                11.0,  # second while check -> SAS ready
                11.0,
            ])
            from contextlib import ExitStack
            patches = [
                patch.object(orch, "sleep"),
                patch.object(orch, "_transfer_pairing_image", return_value=True),
                patch.object(orch.alice, "wake_and_unlock"),
                patch.object(orch.alice, "ensure_app_foreground", return_value=True),
                patch.object(orch.alice, "find_node", return_value=(0, 0, 10, 10)),
                patch.object(orch.alice, "wait_for_element", return_value=True),
                patch.object(orch.alice, "click_element", side_effect=fake_click(orch.alice)),
                patch.object(orch.alice, "clear_focused_text"),
                patch.object(orch.alice, "type_text"),
                patch.object(orch.alice, "navigate_to_contact_list", return_value=True),
                patch.object(orch.alice, "shell", return_value=(0, "", "")),
                patch.object(orch.alice, "extract_sas_8_digits", return_value="12345678"),
                patch.object(orch.dave, "wake_and_unlock"),
                patch.object(orch.dave, "ensure_app_foreground", return_value=True),
                patch.object(orch.dave, "find_node", side_effect=dave_find_node),
                patch.object(orch.dave, "is_node_enabled", return_value=True),
                patch.object(orch.dave, "wait_for_element", return_value=True),
                patch.object(orch.dave, "click_element", side_effect=fake_click(orch.dave)),
                patch.object(orch.dave, "clear_focused_text"),
                patch.object(orch.dave, "type_text"),
                patch.object(orch.dave, "close_keyboard"),
                patch.object(orch.dave, "scroll_up"),
                patch.object(orch.dave, "navigate_to_contact_list", return_value=True),
                patch.object(orch.dave, "shell", return_value=(0, "", "")),
                patch.object(orch.dave, "extract_sas_8_digits", return_value="12345678"),
                patch("tools.e2e_emulator_orchestrator.time.monotonic", side_effect=lambda: next(monotonic_values, 12.0)),
            ]
            with ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                ok = orch._perform_pair_handshake(orch.alice, orch.dave, "alice_dave", is_retryable=True)

            self.assertTrue(ok)
            dave_encap_taps = [t for t in taps if t == ("Dave", "handshake_encapsulate_button")]
            self.assertGreaterEqual(len(dave_encap_taps), 2)

    def test_find_gallery_image_node_supports_photopicker_and_documentsui(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dev = e2e.AdbDevice("emulator-5556", "Bob", Path(tmpdir), dry_run=True)

            # Android 14 PhotoPicker photo tile ("Photo taken on ...")
            photopicker_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.google.android.providers.media.module" class="android.widget.ImageView" '
                'content-desc="Photo taken on Dec 1, 2026" bounds="[36,520][356,840]" clickable="true" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=photopicker_xml):
                self.assertEqual(dev._find_gallery_image_node("pqchat-e2e-abc.png"), (36, 520, 356, 840))

            # Android PhotoPicker unlabeled grid tile fallback
            grid_tile_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.google.android.providers.media.module" class="android.widget.ImageView" '
                'bounds="[400,520][720,840]" clickable="true" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=grid_tile_xml):
                self.assertEqual(dev._find_gallery_image_node("pqchat-e2e-abc.png"), (400, 520, 720, 840))

            # DocumentsUI icon_thumbnail resource-id
            docs_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/icon_thumbnail" '
                'bounds="[48,400][288,640]" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=docs_xml):
                self.assertEqual(dev._find_gallery_image_node("pqchat-e2e-abc.png"), (48, 400, 288, 640))

            # API 29 DocumentsUI with chip "Images", corner preview_icon, and icon_thumb tile
            api29_docs_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" text="Images" content-desc="Images" '
                'bounds="[42,250][260,340]" clickable="true" />'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview the file pqchat-e2e-abc.png" bounds="[890,595][1016,721]" clickable="true" />'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/icon_thumb" '
                'bounds="[42,460][520,940]" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_docs_xml):
                self.assertEqual(dev._find_gallery_image_node("pqchat-e2e-abc.png"), (42, 460, 520, 940))

            # API 29 DocumentsUI fallback to item_root when icon_thumb is absent (still skips preview_icon)
            api29_item_root_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview the file pqchat-e2e-abc.png" bounds="[890,595][1016,721]" clickable="true" />'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/item_root" '
                'bounds="[42,460][520,940]" clickable="true" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_item_root_xml):
                self.assertEqual(dev._find_gallery_image_node("pqchat-e2e-abc.png"), (42, 460, 520, 940))

            # API 29 DocumentsUI full-width list row with ellipsized filename and right-edge preview_icon
            api29_ellipsized_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/dir_list" '
                'bounds="[0,231][1080,2274]">'
                '<node package="com.android.documentsui" class="android.widget.LinearLayout" '
                'bounds="[0,580][1080,740]" clickable="true">'
                '<node package="com.android.documentsui" resource-id="android:id/title" '
                'text="pqchat-e2e-4211dff9\u2026" bounds="[180,610][860,670]" />'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview the file pqchat-e2e-4211dff9d3fd4b508f457d6223db6124.png" '
                'bounds="[890,595][1016,721]" clickable="true" />'
                '</node>'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_ellipsized_xml):
                self.assertEqual(
                    dev._find_gallery_image_node("pqchat-e2e-4211dff9d3fd4b508f457d6223db6124.png"),
                    (180, 610, 860, 670),
                )

            # API 29 DocumentsUI dir_list child without icon_thumb or filename match trims away preview_icon
            api29_dir_list_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/dir_list" '
                'bounds="[0,231][1080,2274]">'
                '<node package="com.android.documentsui" class="android.widget.LinearLayout" '
                'bounds="[0,580][1080,740]" clickable="true">'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview" bounds="[890,595][1016,721]" clickable="true" />'
                '</node>'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_dir_list_xml):
                row_bounds = dev._find_gallery_image_node("pqchat-e2e-9999aaaa.png")
                self.assertIsNotNone(row_bounds)
                self.assertLess((row_bounds[0] + row_bounds[2]) // 2, 890)

            # API 29 DocumentsUI standalone preview_icon fallback taps to the left of preview_icon
            api29_preview_only_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview" bounds="[890,595][1016,721]" clickable="true" />'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_preview_only_xml):
                adj_bounds = dev._find_gallery_image_node("pqchat-e2e-9999aaaa.png")
                self.assertIsNotNone(adj_bounds)
                self.assertLess((adj_bounds[0] + adj_bounds[2]) // 2, 890)

            # API 29 DocumentsUI empty-state view inside dir_list must be rejected (never tap center 540,1505)
            api29_empty_state_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/dir_list" '
                'bounds="[0,736][1080,2274]">'
                '<node package="com.android.documentsui" class="android.widget.LinearLayout" '
                'bounds="[0,736][1080,2274]" clickable="false">'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/message" '
                'text="No items" bounds="[200,1450][880,1560]" />'
                '</node>'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_empty_state_xml):
                self.assertIsNone(dev._find_gallery_image_node("pqchat-e2e-081db38860db4978a6fb81703787b458.png"))

            # Oversized container inside dir_list without empty-state text must also be rejected
            api29_oversized_container_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/dir_list" '
                'bounds="[0,736][1080,2274]">'
                '<node package="com.android.documentsui" class="android.widget.FrameLayout" '
                'bounds="[0,736][1080,2274]" clickable="true" />'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_oversized_container_xml):
                self.assertIsNone(dev._find_gallery_image_node("pqchat-e2e-081db38860db4978a6fb81703787b458.png"))

            # Pass 2b: preview_icon naming the staged file takes priority over generic dir_list children
            api29_named_preview_xml = ET.fromstring(
                '<hierarchy>'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/dir_list" '
                'bounds="[0,231][1080,2274]">'
                '<node package="com.android.documentsui" class="android.widget.LinearLayout" '
                'bounds="[0,300][1080,460]" clickable="true">'
                '<node package="com.android.documentsui" resource-id="android:id/title" '
                'text="other_photo.png" bounds="[180,330][860,390]" />'
                '</node>'
                '<node package="com.android.documentsui" class="android.widget.LinearLayout" '
                'bounds="[0,580][1080,740]" clickable="true">'
                '<node package="com.android.documentsui" resource-id="com.android.documentsui:id/preview_icon" '
                'content-desc="Preview the file pqchat-e2e-4211dff9d3fd4b508f457d6223db6124.png" '
                'bounds="[890,595][1016,721]" clickable="true" />'
                '</node>'
                '</node>'
                '</hierarchy>'
            )
            with patch.object(dev, "dump_ui", return_value=api29_named_preview_xml):
                named_bounds = dev._find_gallery_image_node("pqchat-e2e-4211dff9d3fd4b508f457d6223db6124.png")
                self.assertIsNotNone(named_bounds)
                self.assertEqual((named_bounds[1], named_bounds[3]), (595, 721))
                self.assertLess((named_bounds[0] + named_bounds[2]) // 2, 890)

    def test_scan_pairing_image_broadcasts_media_scan_and_dismisses_picker_on_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            img = Path(tmpdir) / "pairing.png"
            img.write_bytes(b"png")
            dev = e2e.AdbDevice("emulator-5556", "Bob", Path(tmpdir), dry_run=True)
            dev.dry_run = False
            shell_cmds = []

            def fake_shell(cmd, timeout=30):
                shell_cmds.append(cmd)
                if "MEDIA_SCANNER_SCAN_FILE" in cmd:
                    self.assertLessEqual(timeout, 5)
                    return -1, "", "TIMEOUT"
                return 0, "", ""

            with (
                patch.object(dev, "checked", return_value=""),
                patch.object(dev, "push_file"),
                patch.object(dev, "shell", side_effect=fake_shell),
                patch.object(dev, "sleep"),
                patch.object(dev, "click_element", return_value=True),
                patch.object(dev, "_wait_for_gallery_image", return_value=None),
                patch.object(dev, "_dismiss_external_picker") as dismiss_mock,
                patch.object(dev, "wait_for_element") as wait_for_validation,
            ):
                ok = dev.scan_pairing_image(img)

            self.assertFalse(ok)
            dismiss_mock.assert_called_once()
            wait_for_validation.assert_not_called()
            self.assertTrue(any(
                "am broadcast --receiver-foreground -a android.intent.action.MEDIA_SCANNER_SCAN_FILE "
                "-d file:///sdcard/Pictures/" in c
                for c in shell_cmds
            ))
            self.assertTrue(any(
                "am broadcast --receiver-foreground -a android.intent.action.MEDIA_SCANNER_SCAN_FILE "
                "-d file:///sdcard/Download/" in c
                for c in shell_cmds
            ))
            self.assertTrue(any("am force-stop com.android.documentsui" in c for c in shell_cmds))
            self.assertTrue(any(c.startswith("rm -f /sdcard/Pictures/pqchat-e2e-") for c in shell_cmds))
            self.assertTrue(any(c.startswith("rm -f /sdcard/Download/pqchat-e2e-") for c in shell_cmds))


if __name__ == "__main__":
    unittest.main()
