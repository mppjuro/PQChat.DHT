#!/usr/bin/env python3
"""Unit tests for scripts/verify_release_apk.py."""

from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import verify_release_apk as verifier


CERT_A = "a" * 64
CERT_B = "b" * 64


def _make_apk(path: Path, dex_bytes: bytes = b"clean bytecode\x00") -> Path:
    with ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", dex_bytes)
    return path


class VerifyReleaseApkTest(unittest.TestCase):
    """Validates static checks, optional --previous handling, and upgrade/fresh flows."""

    def test_verify_without_previous_succeeds_and_reports_skip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            apk = _make_apk(Path(tmpdir) / "candidate.apk")
            stdout_buf = io.StringIO()
            with (
                patch.object(verifier, "manifest", return_value=(verifier.PACKAGE, 2, "0.0.1", False)) as mock_manifest,
                patch.object(verifier, "signer", return_value=CERT_A) as mock_signer,
                redirect_stdout(stdout_buf),
            ):
                rc = verifier.main([
                    "--apk", str(apk),
                    "--aapt2", "aapt2",
                    "--apksigner", "apksigner",
                    "--version-code", "2",
                    "--version-name", "0.0.1",
                    "--cert-sha256", CERT_A,
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(mock_manifest.call_count, 1)
            self.assertEqual(mock_signer.call_count, 1)
            self.assertIn("upgrade delta check skipped", stdout_buf.getvalue())

    def test_verify_without_previous_still_rejects_test_hooks_and_debuggable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hook_apk = _make_apk(Path(tmpdir) / "hook.apk", b"prefix use_real_dht\x00suffix")
            stderr_buf = io.StringIO()
            with (
                patch.object(verifier, "manifest", return_value=(verifier.PACKAGE, 2, "0.0.1", False)),
                patch.object(verifier, "signer", return_value=CERT_A),
                redirect_stderr(stderr_buf),
            ):
                rc = verifier.main([
                    "--apk", str(hook_apk),
                    "--aapt2", "aapt2",
                    "--apksigner", "apksigner",
                    "--version-code", "2",
                    "--version-name", "0.0.1",
                    "--cert-sha256", CERT_A,
                ])
            self.assertEqual(rc, 1)
            self.assertIn("Test launch hooks remain", stderr_buf.getvalue())

            clean_apk = _make_apk(Path(tmpdir) / "debuggable.apk")
            stderr_buf = io.StringIO()
            with (
                patch.object(verifier, "manifest", return_value=(verifier.PACKAGE, 2, "0.0.1", True)),
                patch.object(verifier, "signer", return_value=CERT_A),
                redirect_stderr(stderr_buf),
            ):
                rc = verifier.main([
                    "--apk", str(clean_apk),
                    "--aapt2", "aapt2",
                    "--apksigner", "apksigner",
                    "--version-code", "2",
                    "--version-name", "0.0.1",
                    "--cert-sha256", CERT_A,
                ])
            self.assertEqual(rc, 1)
            self.assertIn("debuggable", stderr_buf.getvalue())

    def test_verify_with_previous_enforces_version_increase_and_matching_cert(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            apk = _make_apk(Path(tmpdir) / "candidate.apk")
            prev = _make_apk(Path(tmpdir) / "previous.apk")

            stderr_buf = io.StringIO()
            with (
                patch.object(
                    verifier,
                    "manifest",
                    side_effect=[
                        (verifier.PACKAGE, 2, "0.0.2", False),
                        (verifier.PACKAGE, 2, "0.0.1", False),
                    ],
                ),
                patch.object(verifier, "signer", return_value=CERT_A),
                redirect_stderr(stderr_buf),
            ):
                rc = verifier.main([
                    "--apk", str(apk),
                    "--previous", str(prev),
                    "--aapt2", "aapt2",
                    "--apksigner", "apksigner",
                    "--version-code", "2",
                    "--version-name", "0.0.2",
                    "--cert-sha256", CERT_A,
                ])
            self.assertEqual(rc, 1)
            self.assertIn("versionCode must increase", stderr_buf.getvalue())

            stderr_buf = io.StringIO()
            with (
                patch.object(
                    verifier,
                    "manifest",
                    side_effect=[
                        (verifier.PACKAGE, 3, "0.0.2", False),
                        (verifier.PACKAGE, 2, "0.0.1", False),
                    ],
                ),
                patch.object(verifier, "signer", side_effect=[CERT_A, CERT_B]),
                redirect_stderr(stderr_buf),
            ):
                rc = verifier.main([
                    "--apk", str(apk),
                    "--previous", str(prev),
                    "--aapt2", "aapt2",
                    "--apksigner", "apksigner",
                    "--version-code", "3",
                    "--version-name", "0.0.2",
                    "--cert-sha256", CERT_A,
                ])
            self.assertEqual(rc, 1)
            self.assertIn("differs from candidate", stderr_buf.getvalue())

    def test_exercise_upgrade_fresh_install_without_previous(self):
        events = []

        def fake_adb(*args, timeout=60):
            events.append(("adb", args))
            if args == ("get-serialno",):
                return "emulator-5554\n"
            if args == ("shell", "pidof", verifier.PACKAGE):
                return "4242\n"
            return ""

        args = Namespace(apk=Path("candidate.apk"), previous=None)
        stdout_buf = io.StringIO()
        with (
            patch.object(verifier, "adb", side_effect=fake_adb),
            patch.object(verifier, "start_activity", side_effect=lambda *extras: events.append(("start", extras))),
            patch.object(verifier, "expect_no_bootstrap", side_effect=lambda _udp, _port, phase: events.append(("no_bootstrap", phase))),
            patch.object(verifier, "write_and_verify_note", side_effect=lambda note: events.append(("write_note", bool(note)))),
            redirect_stdout(stdout_buf),
        ):
            verifier.exercise_upgrade(args)

        self.assertIn(("adb", ("install", "-g", "candidate.apk")), events)
        self.assertIn(("no_bootstrap", "cold"), events)
        self.assertIn(("no_bootstrap", "warm"), events)
        self.assertIn(("write_note", True), events)
        self.assertIn("Fresh install verified", stdout_buf.getvalue())

    def test_exercise_upgrade_with_previous_preserves_in_place_flow(self):
        events = []

        def fake_adb(*args, timeout=60):
            events.append(("adb", args))
            if args == ("get-serialno",):
                return "emulator-5554\n"
            if args == ("shell", "pidof", verifier.PACKAGE):
                return "5151\n"
            return ""

        args = Namespace(apk=Path("candidate.apk"), previous=Path("previous.apk"))
        stdout_buf = io.StringIO()
        with (
            patch.object(verifier, "adb", side_effect=fake_adb),
            patch.object(verifier, "start_activity", side_effect=lambda *extras: events.append(("start", extras))),
            patch.object(verifier, "expect_no_bootstrap", side_effect=lambda _udp, _port, phase: events.append(("no_bootstrap", phase))),
            patch.object(verifier, "write_and_verify_note", side_effect=lambda note: events.append(("write_note", note))),
            patch.object(verifier, "open_notes", side_effect=lambda: events.append(("open_notes",))),
            patch.object(verifier, "wait_for_note", side_effect=lambda note: events.append(("wait_note", note))),
            redirect_stdout(stdout_buf),
        ):
            verifier.exercise_upgrade(args)

        self.assertIn(("adb", ("install", "-g", "previous.apk")), events)
        self.assertIn(("adb", ("install", "-r", "-g", "candidate.apk")), events)
        self.assertIn(("no_bootstrap", "cold"), events)
        self.assertIn(("no_bootstrap", "warm"), events)
        self.assertIn(("open_notes",), events)
        written_notes = [entry[1] for entry in events if entry[0] == "write_note"]
        waited_notes = [entry[1] for entry in events if entry[0] == "wait_note"]
        self.assertEqual(written_notes, waited_notes)
        self.assertIn("survived adb install -r", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
