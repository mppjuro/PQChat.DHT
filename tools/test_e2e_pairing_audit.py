"""Exercise the E2E publication gate with synthetic pairing material."""

import argparse
import base64
from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch
import xml.etree.ElementTree as ET

from tools.e2e_emulator_orchestrator import AdbDevice, MultiEmulatorOrchestrator
from tools.e2e_pairing_audit import PairingAudit


class PairingAuditTest(unittest.TestCase):
    """Unit tests for synthetic pairing leak detection and E2E publication gating."""

    def setUp(self):
        """Create synthetic pairing payload, audit instance, and temporary output dir."""
        #: Synthetic 864-byte pairing QR payload for leak detection tests.
        self.payload = bytes((index * 17 + 3) % 256 for index in range(864))
        #: ``PairingAudit`` tracker pre-populated with ``self.payload``.
        self.audit = PairingAudit()
        self.audit.register_invitation(self.payload)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        #: Temporary artifact directory cleaned up after each test case.
        self.output_dir = Path(directory.name)

    def test_scans_pairing_fields_and_exact_values_in_logcat_and_artifacts(self):
        """Verify logcat, markdown, and emulator logs containing pairing material are flagged."""
        logcat = self.output_dir / "alice_logcat.txt"
        report = self.output_dir / "report.md"
        emulator_log = self.output_dir / "alice_emulator.log"
        clean = self.output_dir / "clean.txt"
        logcat.write_bytes(b"Pairing diagnostic: " + self.payload[-32:].hex().encode("ascii"))
        report.write_bytes(b"QR: " + base64.b64encode(self.payload))
        emulator_log.write_bytes(b"TARGET0=" + bytes(range(20)).hex().encode("ascii"))
        clean.write_text("The handshake completed.", encoding="utf-8")

        self.assertEqual(self.audit.find_leaks([clean, logcat, report, emulator_log]),
                         [logcat, report, emulator_log])

    def test_rejects_pairing_qr_embedded_in_screenshot(self):
        """Verify PNG screenshots embedding a 864-byte pairing QR code are rejected."""
        import zxingcpp
        from PIL import Image

        screenshot = self.output_dir / "screenshot.png"
        barcode = zxingcpp.create_barcode(base64.b64encode(self.payload).decode("ascii"),
                                          zxingcpp.BarcodeFormat.QRCode)
        Image.fromarray(barcode.to_image(scale=5)).save(screenshot)

        self.assertEqual(PairingAudit().find_leaks([screenshot]), [screenshot])

    def test_failed_orchestration_still_scans_and_blocks_publication(self):
        """Verify failed E2E runs still scan logcats and withhold the audit marker on leak."""
        self.assert_failed_run_publication(leak=True)

    def test_failed_orchestration_can_publish_clean_diagnostics(self):
        """Verify failed E2E runs write the audit marker when diagnostics contain no leaks."""
        self.assert_failed_run_publication(leak=False)

    def assert_failed_run_publication(self, leak: bool):
        """Run a mocked failing orchestration and assert publication gate behavior."""
        args = argparse.Namespace(nodes=2, output_dir=str(self.output_dir), dry_run=True,
                                  alice="emulator-5554", bob="emulator-5556")
        orchestrator = MultiEmulatorOrchestrator(args)
        orchestrator.dry_run = False
        orchestrator.pairing_audit = self.audit
        self.audit.expected_invitations = 1
        for dev in orchestrator.active_devices:
            log_path = self.output_dir / f"{dev.name.lower()}_logcat.txt"
            log_path.write_bytes(base64.b64encode(self.payload) if leak else b"Clean diagnostic")
            self.enterContext(patch.object(dev, "dump_logcat", return_value=log_path))

        console = io.StringIO()
        with patch.object(orchestrator, "run_scenario", side_effect=RuntimeError("Failed scenario")):
            with redirect_stdout(console):
                self.assertFalse(orchestrator.run())
        self.assertEqual(orchestrator.audit_marker.is_file(), not leak)
        self.assertIn("[Pairing audit] Scanned", console.getvalue())
        self.assertTrue(base64.b64encode(self.payload).decode("ascii") not in console.getvalue(),
                        "Pairing data appeared in console output")


class PairingImageScanTest(unittest.TestCase):
    """Regression tests for the Android gallery handoff used by E2E pairing."""

    def setUp(self):
        """Use real picker matching with scripted UIAutomator snapshots and no ADB calls."""
        #: Responder with simulated device I/O and the standard emulator screen geometry.
        self.device = AdbDevice("emulator-5556", "Bob", Path("."), dry_run=True)
        self.device.dry_run = False
        token = "0123456789abcdef0123456789abcdef"
        #: Exact image name expected in the simulated DocumentsUI listing.
        self.filename = f"pqchat-e2e-{token}.png"
        self.enterContext(patch("tools.e2e_emulator_orchestrator.uuid.uuid4")).return_value.hex = token
        for method in ("checked", "push_file", "broadcast_media_scan", "refresh_documents_picker_cache",
                       "sleep", "tap", "_dismiss_external_picker", "shell", "dump_ui", "wait_for_element"):
            self.enterContext(patch.object(self.device, method))
        self.enterContext(patch.object(self.device, "click_element", return_value=True))
        self.enterContext(patch.object(self.device, "is_app_in_foreground", return_value=True))

    @staticmethod
    def picker(xml, package="com.android.documentsui"):
        """Build a compressed UI hierarchy as returned by the system picker."""
        root = ET.fromstring(f"<hierarchy>{xml}</hierarchy>")
        for node in root.iter("node"):
            node.set("package", package)
        return root

    def test_api29_empty_recent_opens_downloads_and_selects_exact_grid_cell(self):
        """Navigate the API 29 drawer even when Recent never lists an indexed image."""
        self.device.dump_ui.side_effect = [
            self.picker("""
                <node content-desc="Show roots" bounds="[21,84][168,210]"/>
                <node text="Recent"/>
                <node resource-id="com.android.documentsui:id/empty">
                    <node text="No items" bounds="[455,1459][624,1516]"/>
                </node>"""),
            self.picker("""
                <node resource-id="com.android.documentsui:id/roots_list">
                    <node text="Recent" bounds="[168,258][714,309]"/>
                    <node text="Downloads" bounds="[168,405][714,456]"/>
                </node>"""),
            self.picker(f"""
                <node resource-id="com.android.documentsui:id/dir_list">
                    <node content-desc="pqchat-e2e-01234old.png, 60 kB" bounds="[64,400][366,702]"/>
                    <node content-desc="{self.filename}, 64 kB, 11:09 AM" bounds="[380,400][682,702]"/>
                </node>"""),
        ]
        self.device.wait_for_element.return_value = True
        self.assertTrue(self.device.scan_pairing_image(Path("pairing.png")))
        self.assertEqual(self.device.tap.call_args_list, [call(94, 147), call(441, 430), call(531, 551)])
        self.device.wait_for_element.assert_called_once_with(text="Valid Hybrid Handshake", timeout=15)
        self.assert_cleanup()

    def test_list_title_beats_unrelated_thumbnail_and_requires_app_validation(self):
        """A tap alone must not count as a successful decode."""
        self.device.dump_ui.return_value = self.picker(f"""
            <node resource-id="android:id/icon_thumb" bounds="[20,200][100,280]"/>
            <node resource-id="android:id/preview_icon" content-desc="{self.filename}" bounds="[950,400][1050,500]"/>
            <node resource-id="android:id/title" text="{self.filename}" bounds="[189,433][1038,490]"/>
        """, "com.google.android.documentsui")
        self.device.wait_for_element.return_value = False
        self.assertFalse(self.device.scan_pairing_image(Path("pairing.png")))
        self.device.tap.assert_called_once_with(613, 461)
        self.assert_cleanup()

    def test_missing_image_cannot_pass_by_cancelling_the_picker(self):
        """Fail and clean up without trusting stale app state or tapping an unrelated image."""
        self.device.dump_ui.return_value = self.picker("""
            <node resource-id="android:id/icon_thumb" bounds="[20,200][100,280]"/>
            <node text="other.png" bounds="[20,300][350,430]"/>""")
        with patch("tools.e2e_emulator_orchestrator.time.monotonic", side_effect=[0, 1, 19]):
            self.assertFalse(self.device.scan_pairing_image(Path("pairing.png")))
        self.device.tap.assert_not_called()
        self.device.wait_for_element.assert_not_called()
        self.assert_cleanup()

    def test_empty_photo_picker_browses_files_and_ignores_stale_menu(self):
        """Android 35 can index both copies and still report no photos in PhotoPicker."""
        package = "com.google.android.providers.media.module"
        empty = self.picker("""
            <node text="No photos or videos"/>
            <node content-desc="More options" bounds="[954,1114][1080,1240]"/>
        """, package)
        self.device.dump_ui.side_effect = [
            empty, empty,
            self.picker('<node text="Browse…" bounds="[597,1170][1028,1227]"/>', package),
            self.picker('<node content-desc="Show roots" bounds="[0,128][147,254]"/>'),
            self.picker("""
                <node resource-id="com.google.android.documentsui:id/roots_list">
                    <node text="Downloads" bounds="[168,617][714,668]"/>
                </node>""", "com.google.android.documentsui"),
            self.picker(f'<node content-desc="{self.filename}, 64 kB" bounds="[64,675][366,977]"/>'),
        ]
        self.assertEqual(self.device._wait_for_gallery_image(self.filename, 18), (64, 675, 366, 977))
        self.assertEqual(self.device.tap.call_args_list, [
            call(1017, 1177), call(812, 1198), call(73, 191), call(441, 642),
        ])

    def test_photo_picker_without_filenames(self):
        """Use the PhotoPicker thumbnail without trying to open a DocumentsUI drawer."""
        self.device.dump_ui.return_value = self.picker("""
            <node resource-id="com.android.providers.media.module:id/thumbnail" bounds="[0,500][320,820]"/>
        """, "com.android.providers.media.module")
        self.assertEqual(self.device._wait_for_gallery_image(self.filename, 18), (0, 500, 320, 820))
        self.device.tap.assert_not_called()

    def assert_cleanup(self):
        """Both staged copies must be removed after success, timeout or decode failure."""
        self.device._dismiss_external_picker.assert_called_once()
        for folder in ("Pictures", "Download"):
            path = f"/sdcard/{folder}/{self.filename}"
            self.device.shell.assert_any_call(f"rm -f {path}")
            self.device.broadcast_media_scan.assert_any_call(path)

    def test_media_scan_uses_supported_android_broadcast(self):
        """Avoid the obsolete MediaProvider call that fails with a null URI."""
        device = AdbDevice.__new__(AdbDevice)
        device.name = "Bob"
        with patch.object(device, "shell") as shell:
            device.broadcast_media_scan("/sdcard/Pictures/pairing.png")
        shell.assert_called_once_with(
            "am broadcast --receiver-foreground -a android.intent.action.MEDIA_SCANNER_SCAN_FILE "
            "-d file:///sdcard/Pictures/pairing.png", timeout=5
        )


if __name__ == "__main__":
    unittest.main()
