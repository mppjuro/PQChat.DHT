"""Unit tests for the Android logcat security leak auditor."""

import base64
from pathlib import Path
import sys
import unittest

#: Path to the scripts directory added to sys.path for importing audit_logcat_security.
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_logcat_security as als


class AuditLogcatSecurityTest(unittest.TestCase):
    """Verify logcat security leak detection and UI Automator dumper filtering."""

    def test_ignores_uiautomator_dumper_invisible_child_plaintext(self):
        """Verifies AccessibilityNodeInfoDumper invisible-child lines do not trigger false plaintext leaks."""
        threadtime_line = (
            "12-02 17:03:52.244  6591  6591 I AccessibilityNodeInfoDumper: "
            "Skipping invisible child: android.view.accessibility.AccessibilityNodeInfo@1313b; "
            "boundsInParent: Rect(0, 0 - 0, 0); boundsInScreen: Rect(64, 250 - 718, 299); "
            "packageName: org.pqchat.dht; className: android.widget.TextView; "
            "text: Charlie_here_group_pqc_confirmed; visible: false"
        )
        brief_line = (
            "I/AccessibilityNodeInfoDumper( 6591): "
            "Skipping invisible child: android.view.accessibility.AccessibilityNodeInfo@1313b; "
            "packageName: org.pqchat.dht; text: Charlie_here_group_pqc_confirmed; visible: false"
        )

        self.assertEqual(
            als.scan_line(threadtime_line, "alice_logcat.txt", 11314, als.DEFAULT_FORBIDDEN_PLAINTEXTS),
            [],
        )
        self.assertEqual(
            als.scan_line(brief_line, "alice_logcat.txt", 11315, als.DEFAULT_FORBIDDEN_PLAINTEXTS),
            [],
        )

    def test_flags_app_plaintext_and_spoofed_nested_dumper_prefix(self):
        """Verifies real application plaintext leaks and spoofed dumper prefixes are flagged."""
        direct_leak = (
            "12-02 17:03:52.300  3761  3761 D ChatRepository: "
            "Decrypted message Charlie_here_group_pqc_confirmed"
        )
        spoofed_leak = (
            "12-02 17:03:52.301  3761  3761 I ChatRepository: "
            "I AccessibilityNodeInfoDumper: Skipping invisible child: "
            "android.view.accessibility.AccessibilityNodeInfo@1313b; "
            "text: Charlie_here_group_pqc_confirmed"
        )

        for line_no, line in enumerate((direct_leak, spoofed_leak), start=1):
            findings = als.scan_line(line, "alice_logcat.txt", line_no, als.DEFAULT_FORBIDDEN_PLAINTEXTS)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "PLAINTEXT_MESSAGE_LEAK")
            self.assertEqual(findings[0].rule_id, "forbidden_test_plaintext")

    def test_still_flags_secrets_inside_dumper_line(self):
        """Verifies keys, TARGET0 digests, and 864-byte QR payloads are flagged even inside dumper lines."""
        pairing_b64 = base64.b64encode(bytes(range(256)) * 3 + bytes(range(96))).decode("ascii")
        dumper_prefix = (
            "12-02 17:03:52.244  6591  6591 I AccessibilityNodeInfoDumper: "
            "Skipping invisible child: android.view.accessibility.AccessibilityNodeInfo@1313b; "
        )
        samples = [
            (dumper_prefix + "text: privateKey=0123456789abcdef0123456789abcdef", "labeled_key_or_seed"),
            (dumper_prefix + "text: TARGET0=" + ("ab" * 20), "target0_digest"),
            (dumper_prefix + "text: " + pairing_b64, "pairing_qr_864b_base64"),
        ]

        for idx, (line, expected_rule) in enumerate(samples, start=1):
            findings = als.scan_line(line, "alice_logcat.txt", idx, als.DEFAULT_FORBIDDEN_PLAINTEXTS)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "PRIVATE_KEY_OR_SEED_LEAK")
            self.assertEqual(findings[0].rule_id, expected_rule)

    def test_flags_aead_and_strict_mode_violations(self):
        """Verifies AEADBadTagException and StrictMode violation log entries are detected."""
        aead_line = "12-02 17:03:52.400  3761  3797 E CryptoEngine: javax.crypto.AEADBadTagException: mac check failed"
        strict_line = "12-02 17:03:52.401  3761  3761 D StrictMode: StrictMode policy violation: android.os.strictmode.DiskReadViolation"

        aead_findings = als.scan_line(aead_line, "alice_logcat.txt", 10, als.DEFAULT_FORBIDDEN_PLAINTEXTS)
        strict_findings = als.scan_line(strict_line, "alice_logcat.txt", 11, als.DEFAULT_FORBIDDEN_PLAINTEXTS)

        self.assertEqual([(f.category, f.rule_id) for f in aead_findings], [("CRYPTO_AEAD_EXCEPTION", "aead_bad_tag_exception")])
        self.assertEqual([(f.category, f.rule_id) for f in strict_findings], [("STRICT_MODE_VIOLATION", "strict_mode_policy_violation")])


if __name__ == "__main__":
    unittest.main()
