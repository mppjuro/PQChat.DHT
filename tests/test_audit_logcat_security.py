#!/usr/bin/env python3
"""Unit tests for scripts/audit_logcat_security.py."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import audit_logcat_security as auditor


class AuditLogcatSecurityTest(unittest.TestCase):
    """Validates logcat/emulator security scanning rules and zero-echo guarantees."""

    def test_clean_logs_pass_including_benign_strictmode_mentions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir)
            (log_dir / "alice_logcat.txt").write_text(
                "01-01 12:00:00.000 I/ChatRepo: Dispatched 900B encrypted frame\n"
                "01-01 12:00:01.000 D/StrictMode: StrictMode thread policy initialized\n",
                encoding="utf-8",
            )
            # Non-log artifacts such as report.md inside an output directory must be skipped
            (log_dir / "report.md").write_text(
                "| PASS | Bob received 'Hello_Bob_PQ_Direct_Message' |\n",
                encoding="utf-8",
            )
            files = auditor.collect_target_files([str(log_dir)])
            self.assertEqual(len(files), 1)
            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                rc = auditor.main(["--input", str(log_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("discovered 0 finding(s)", stdout_buf.getvalue())

    def test_detects_keys_seeds_target0_and_pairing_payload_without_echoing_secret(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "emu_5554.log"
            secret_hex = "a1b2c3d4" * 8
            target0_hex = "0123456789abcdef" * 2 + "deadbeef"
            qr_b64 = base64.b64encode(bytes((i * 11) % 256 for i in range(864))).decode("ascii")
            log_file.touch()
            sample = io.StringIO(
                f"seedInit={secret_hex}\n"
                f"privateKey: {secret_hex}\n"
                f"TARGET0={target0_hex}\n"
                f"-----BEGIN PRIVATE KEY-----\n"
                f"QR_PAYLOAD={qr_b64}\n"
            )
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                patch.object(Path, "open", return_value=sample),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = auditor.main(["--input", str(log_file)])
            self.assertEqual(rc, 1)
            output = stdout_buf.getvalue() + stderr_buf.getvalue()
            self.assertIn("discovered 5 finding(s)", output)
            self.assertIn("pairing_qr_864b_base64", output)
            self.assertIn("target0_digest", output)
            self.assertNotIn(secret_hex, output)
            self.assertNotIn(target0_hex, output)
            self.assertNotIn(qr_b64, output)
            self.assertIn("PRIVATE_KEY_OR_SEED_LEAK", output)

    def test_pairing_scan_requires_a_complete_token(self):
        token = base64.b64encode(bytes(864)).decode("ascii")
        for value in (token[1:], "A" + token, token + "A", token + "="):
            self.assertEqual(auditor.scan_line("QR_PAYLOAD=" + value, "logcat.txt", 1, ()), [])

    def test_detects_plaintext_aead_and_strictmode_violations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "alice_logcat.txt"
            log_file.write_text(
                "E/ChatRepo: payload=Hello_Bob_PQ_Direct_Message\n"
                "E/Crypto: javax.crypto.AEADBadTagException: Tag mismatch\n"
                "D/StrictMode: StrictMode policy violation: duration=85 ms\n",
                encoding="utf-8",
            )
            findings = auditor.audit_files([log_file], forbidden_plaintexts=["CustomSecretProbe"])
            categories = {f.category for f in findings}
            self.assertEqual(
                categories,
                {"PLAINTEXT_MESSAGE_LEAK", "CRYPTO_AEAD_EXCEPTION", "STRICT_MODE_VIOLATION"},
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(auditor.main(["--input", str(log_file)]), 1)

    def test_appends_markdown_summary_without_leaking_values(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "single-avd-logcat.txt"
            summary_file = Path(tmpdir) / "step_summary.md"
            custom_secret = "Sensitive_Canary_Plaintext_Probe"
            log_file.touch()
            output = io.StringIO()
            with (
                patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_file)}),
                patch.object(Path, "open", return_value=io.StringIO(f"D/Leak: {custom_secret}\n")),
                redirect_stdout(output),
                redirect_stderr(output),
            ):
                rc = auditor.main([
                    "--input", str(log_file),
                    "--forbidden-text", custom_secret,
                    "--summary-title", "Test Security Audit",
                    "--append-github-summary",
                ])
            self.assertEqual(rc, 1)
            summary_md = summary_file.read_text(encoding="utf-8")
            self.assertIn("### 🔒 Test Security Audit", summary_md)
            self.assertIn("PLAINTEXT_MESSAGE_LEAK", summary_md)
            self.assertNotIn(custom_secret, summary_md)
            self.assertNotIn(custom_secret, output.getvalue())

    def test_exempts_android_contacts_provider_finalizer_strictmode_pair(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "single_avd_logcat.txt"
            log_file.write_text(
                "12-20 20:45:09.678  1658  1756 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.SqliteObjectLeakedViolation: Finalizing a Cursor that has not been deactivated or closed. "
                "database = /data/user/0/com.android.providers.contacts/databases/contacts2.db, table = raw_contacts\n"
                "12-20 20:45:09.680  1658  1756 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.LeakedClosableViolation: A resource was acquired at attached stack trace but never released.\n"
                "12-25 23:27:20.231  2043  2070 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.SqliteObjectLeakedViolation: Finalizing a Cursor that has not been deactivated or closed. "
                "database = /data/user_de/0/com.android.providers.contacts/databases/contacts2.db, table = raw_contacts\n"
                "12-25 23:27:20.234  2043  2070 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.LeakedClosableViolation: A resource was acquired at attached stack trace but never released.\n",
                encoding="utf-8",
            )
            findings = auditor.audit_files([log_file])
            self.assertEqual(findings, [])

    def test_only_complete_contacts_boot_receiver_disk_stacks_are_exempt(self):
        prefix = "01-01 07:27:16.988  1628  1628 D StrictMode: "
        report = prefix + "StrictMode policy violation; ~duration=90 ms: android.os.strictmode.DiskReadViolation\n"
        frame = prefix + "at com.android.providers.contacts.ContactsUpgradeReceiver.onReceive(ContactsUpgradeReceiver.java:55)\n"
        end = prefix + "at com.android.internal.os.ZygoteInit.main(ZygoteInit.java:971)\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "logcat.txt"
            path.write_text(report + frame + end + report.replace("DiskRead", "DiskWrite") + frame + end)
            self.assertEqual(auditor.audit_files([path]), [])
            for invalid in (
                frame, frame.replace("1628", "1700") + end, frame.replace(".988", ".989") + end,
                frame.replace("contacts.", "contacts.spoof.") + end,
                frame + prefix + "at org.pqchat.dht.App.start(App.kt:1)\n" + end,
            ):
                with self.subTest(stack=invalid):
                    path.write_text(report + invalid)
                    self.assertEqual(auditor.audit_files([path])[0].category, "STRICT_MODE_VIOLATION")
            without_tid = (report + frame + end).replace(" 1628  1628 D StrictMode:", "D/StrictMode( 1628):")
            path.write_text(without_tid)
            self.assertEqual(auditor.audit_files([path])[0].category, "STRICT_MODE_VIOLATION")
            self.assertIn("logcat -d -v threadtime", Path(".github/actions/audit-logcat/action.yml").read_text())
            path.write_text(report + frame + end)
            self.assertTrue(auditor.audit_files([path], ["ContactsUpgradeReceiver"]))

    def test_still_flags_other_pid_or_pqchat_strictmode_violations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "single_avd_logcat.txt"
            log_file.write_text(
                "12-20 20:45:09.678  1658  1756 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.SqliteObjectLeakedViolation: Finalizing a Cursor that has not been deactivated or closed. "
                "database = /data/user/0/com.android.providers.contacts/databases/contacts2.db, table = raw_contacts\n"
                "12-20 20:45:09.682  5966  5980 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.LeakedClosableViolation: A resource was acquired at attached stack trace but never released.\n"
                "12-20 20:45:09.690  1658  1756 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.DiskReadViolation: org.pqchat.dht database = /data/user/0/com.android.providers.contacts/databases/contacts2.db\n"
                "12-25 23:27:20.231  2043  2070 D StrictMode: StrictMode policy violation: "
                "android.os.strictmode.SqliteObjectLeakedViolation: Finalizing a Cursor that has not been deactivated or closed. "
                "database = /data/user_de/0/com.android.providers.contacts.spoof/databases/contacts2.db, table = raw_contacts\n",
                encoding="utf-8",
            )
            findings = auditor.audit_files([log_file])
            self.assertEqual([f.line_number for f in findings], [2, 3, 4])
            self.assertTrue(all(f.category == "STRICT_MODE_VIOLATION" for f in findings))


if __name__ == "__main__":
    unittest.main()
