"""Exercise the E2E publication gate with synthetic pairing material."""

import argparse
import base64
from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from e2e_emulator_orchestrator import MultiEmulatorOrchestrator
from e2e_pairing_audit import PairingAudit


class PairingAuditTest(unittest.TestCase):
    def setUp(self):
        self.payload = bytes((index * 17 + 3) % 256 for index in range(864))
        self.audit = PairingAudit()
        self.audit.register_invitation(self.payload)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output_dir = Path(directory.name)

    def test_scans_pairing_fields_and_exact_values_in_logcat_and_artifacts(self):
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
        import zxingcpp
        from PIL import Image

        screenshot = self.output_dir / "screenshot.png"
        barcode = zxingcpp.create_barcode(base64.b64encode(self.payload).decode("ascii"),
                                          zxingcpp.BarcodeFormat.QRCode)
        Image.fromarray(barcode.to_image(scale=5)).save(screenshot)

        self.assertEqual(PairingAudit().find_leaks([screenshot]), [screenshot])

    def test_failed_orchestration_still_scans_and_blocks_publication(self):
        self.assert_failed_run_publication(leak=True)

    def test_failed_orchestration_can_publish_clean_diagnostics(self):
        self.assert_failed_run_publication(leak=False)

    def assert_failed_run_publication(self, leak: bool):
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


if __name__ == "__main__":
    unittest.main()
