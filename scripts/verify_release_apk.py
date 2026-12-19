"""Verify a signed APK and exercise its upgrade and launch behavior from ADB."""

import argparse
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from zipfile import ZipFile


#: Android application ID expected on release APKs.
PACKAGE = "org.pqchat.dht"
#: Exported launcher activity component name exercised during upgrade checks.
ACTIVITY = f"{PACKAGE}/.ui.MainActivity"
#: Debug/E2E test launch hook markers that must be stripped from release DEX bytecode.
TEST_HOOKS = (
    "use_real_dht",
    "is_local_testbed",
    "dht_bootstrap_host",
    "dht_bootstrap_port",
    "e2e_fast_mode",
    "e2e_qr_image_capture",
    "network-chaos",
    "ChaosProbe",
)


def run(*args, timeout=60):
    """Run an Android tool and retain its output for verification."""
    result = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stdout.strip()} {result.stderr.strip()}".strip())
    return result.stdout


def manifest(aapt2, apk):
    """Read package, version and debuggability from the finished APK."""
    output = run(aapt2, "dump", "badging", apk)
    package = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']*)'", output, re.M)
    if not package:
        raise RuntimeError(f"Cannot determine APK package and version from {apk}")
    return package[1], int(package[2]), package[3], "application-debuggable" in output


def signer(apksigner, apk):
    """Validate the APK signature and return its single certificate fingerprint."""
    output = run(apksigner, "verify", "--print-certs", apk)
    fingerprints = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$", output, re.M | re.I)
    if len(fingerprints) != 1:
        raise RuntimeError(f"Expected exactly one verified signer in {apk}")
    return fingerprints[0].lower()


def verify_apks(args):
    """Reject non-production wiring and APKs that cannot update the previous install."""
    package, version_code, version_name, debuggable = manifest(args.aapt2, args.apk)
    if package != PACKAGE:
        raise RuntimeError("Candidate APK must retain the production package name")
    if debuggable:
        raise RuntimeError("The candidate APK is debuggable")
    if version_code != args.version_code or version_name != args.version_name:
        raise RuntimeError("The signed APK does not contain the requested version metadata")

    expected = args.cert_sha256.lower().replace(":", "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise RuntimeError("Set the expected signing certificate SHA-256 fingerprint")
    certificate = signer(args.apksigner, args.apk)
    if certificate != expected:
        raise RuntimeError(f"Candidate certificate SHA-256 {certificate} differs from the expected fingerprint")

    if args.previous is not None:
        previous_package, previous_code, _, _ = manifest(args.aapt2, args.previous)
        if previous_package != package:
            raise RuntimeError("Both APKs must retain the production package name")
        if version_code <= previous_code:
            raise RuntimeError(f"Android versionCode must increase from the previous APK ({previous_code})")
        previous_certificate = signer(args.apksigner, args.previous)
        if certificate != previous_certificate:
            raise RuntimeError(
                f"Previous APK certificate SHA-256 {previous_certificate} differs from candidate {certificate}. "
                "Android cannot install this APK over the previous version while retaining its private data."
            )

    with ZipFile(args.apk) as archive:
        dex_files = [name for name in archive.namelist() if re.fullmatch(r"classes\d*\.dex", name)]
        if not dex_files:
            raise RuntimeError("No Android bytecode found in the candidate APK")
        for name in dex_files:
            dex = archive.read(name)
            found = [marker for marker in TEST_HOOKS if marker.encode() + b"\x00" in dex]
            if found:
                raise RuntimeError(f"Test launch hooks remain in {name}: {', '.join(found)}")
    if args.previous is not None:
        print(f"Verified non-debuggable APK {version_name} ({version_code}), certificate SHA-256 {certificate}.")
    else:
        print(
            f"Verified non-debuggable APK {version_name} ({version_code}), certificate SHA-256 {certificate} "
            "(no previous signed release APK supplied; upgrade delta check skipped)."
        )


def adb(*args, timeout=60):
    """Run ADB against the release verification emulator."""
    return run("adb", *args, timeout=timeout)


def start_activity(*extras):
    """Start the exported launcher component from outside the application."""
    result = adb("shell", "am", "start", "-W", "-n", ACTIVITY, *extras)
    if "Error:" in result or ("Status: ok" not in result and "intent has been delivered" not in result):
        raise RuntimeError(f"Could not start the launcher activity: {result.strip()}")


def wait_for_node(description, matches):
    """Find a visible accessibility node on the installed APK."""
    deadline = time.monotonic() + 40
    dump_path = "/data/local/tmp/pqchat-release-window.xml"
    while time.monotonic() < deadline:
        try:
            result = adb("shell", "uiautomator", "dump", dump_path, timeout=12)
            if "ERROR:" in result:
                raise RuntimeError(result.strip())
            root = ET.fromstring(adb("exec-out", "cat", dump_path, timeout=5))
        except (ET.ParseError, RuntimeError, subprocess.TimeoutExpired):
            time.sleep(0.25)
            continue
        for node in root.iter("node"):
            if matches(node):
                bounds = [int(value) for value in re.findall(r"\d+", node.get("bounds", ""))]
                if len(bounds) == 4 and bounds[0] < bounds[2] and bounds[1] < bounds[3]:
                    return (bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2
        time.sleep(0.25)
    raise RuntimeError(f"Could not find {description} in the app")


def has_test_tag(tag):
    """Match a Compose test tag exposed as an Android resource ID."""
    return lambda node: node.get("resource-id", "").rsplit("/", 1)[-1] == tag


def tap(point):
    """Tap the center of an accessibility node."""
    adb("shell", "input", "tap", str(point[0]), str(point[1]))


def open_notes():
    """Open the existing self-conversation with the public app UI."""
    tap(wait_for_node("the self-notes shortcut", lambda node: "My Notes (" in node.get("text", "")))


def wait_for_note(note):
    """Confirm the app decrypts the saved message from its database."""
    is_composer = has_test_tag("chat_message_input")
    wait_for_node("the saved self-note", lambda node: node.get("text") == note and not is_composer(node))


def expect_no_bootstrap(udp, port, phase):
    """Reject outbound traffic to the injected bootstrap endpoint."""
    try:
        udp.recvfrom(4096)
    except TimeoutError:
        return
    raise RuntimeError(f"The {phase} launch sent a packet to the supplied bootstrap port {port}")


def write_and_verify_note(note):
    """Write a self-note and confirm it decrypts across a full process restart."""
    open_notes()
    tap(wait_for_node("the message field", has_test_tag("chat_message_input")))
    adb("shell", "input", "text", note)
    tap(wait_for_node("the send button", has_test_tag("chat_send_button")))
    wait_for_note(note)
    adb("shell", "am", "force-stop", PACKAGE)
    start_activity()
    open_notes()
    wait_for_note(note)


def exercise_upgrade(args):
    """Preserve a real encrypted note across install/restart and probe intent isolation."""
    if not adb("get-serialno").strip().startswith("emulator-"):
        raise RuntimeError("The APK upgrade check requires an Android emulator")
    note = f"ReleaseUpgradeProbe{uuid.uuid4().hex}"
    if args.previous is not None:
        print("Writing a test note in the previous APK.", flush=True)
        adb("install", "-g", str(args.previous), timeout=120)
        start_activity()
        write_and_verify_note(note)
        adb("shell", "am", "force-stop", PACKAGE)
        adb("install", "-r", "-g", str(args.apk), timeout=120)
        print("Checking launch options and saved data in the upgraded APK.", flush=True)
    else:
        print("No previous signed release APK supplied; verifying fresh install of the candidate APK.", flush=True)
        adb("install", "-g", str(args.apk), timeout=120)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(5)
        port = udp.getsockname()[1]
        extras = (
            "--ez", "use_real_dht", "false",
            "--ez", "is_local_testbed", "true",
            "--es", "dht_bootstrap_host", "10.0.2.2",
            "--ei", "dht_bootstrap_port", str(port),
            "--ez", "e2e_fast_mode", "true",
            "--ez", "e2e_qr_image_capture", "true",
        )
        start_activity(*extras)
        expect_no_bootstrap(udp, port, "cold")
        process_id = adb("shell", "pidof", PACKAGE).strip()
        start_activity(*extras)
        if not process_id or adb("shell", "pidof", PACKAGE).strip() != process_id:
            raise RuntimeError("The app process restarted during the warm launch check")
        expect_no_bootstrap(udp, port, "warm")
        if args.previous is not None:
            open_notes()
            wait_for_note(note)
        else:
            write_and_verify_note(note)
    if args.previous is not None:
        print("The encrypted note survived adb install -r. Cold and warm launch extras did not redirect bootstrap traffic.")
    else:
        print("Fresh install verified: encrypted note survived force-stop. Cold and warm launch extras did not redirect bootstrap traffic.")


def main(argv=None):
    """Run artifact verification or the emulator upgrade check."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--previous", type=Path, default=None)
    parser.add_argument("--aapt2", required=True)
    parser.add_argument("--apksigner", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--cert-sha256", required=True)
    parser.add_argument("--exercise-upgrade", action="store_true")
    args = parser.parse_args(argv)
    try:
        verify_apks(args)
        if args.exercise_upgrade:
            exercise_upgrade(args)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Release APK verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
