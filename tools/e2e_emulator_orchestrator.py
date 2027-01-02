#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
E2E Multi-Emulator Orchestrator for PQChat.DHT
==============================================
Coordinates 2, 3, or 4 Android emulators simultaneously:
  - Alice   (default: emulator-5554)
  - Bob     (default: emulator-5556)
  - Charlie (default: emulator-5558)
  - Dave    (default: emulator-5560)

Performs physical screen interactions via ADB:
  - Fresh installations (pm clear, install APK, grant permissions)
  - Full PQC handshake (X25519 + ML-KEM-512) via a private QR image transfer
  - Decodes the pairing image through the Android gallery scanner
  - Encapsulates and publishes BEP 44 TYPE_HANDSHAKE_FINALIZE (900 B)
  - Obtains SAS identity match on both sides and enters Chat
  - Creates decentralized Group Conversation with participants
  - Exchanges multi-turn group messages over Post-Quantum Sender Keys (BEP 44)
  - Collects logcat, saves screenshots, and writes GitHub Actions Job Summary ($GITHUB_STEP_SUMMARY)
"""

import argparse
import base64
import csv
from contextlib import ExitStack
import datetime
import hashlib
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable, Dict, List, NamedTuple, Optional, Set, Tuple

if __package__:
    from .release_checks import PHASE_NODES, release_steps
    from .nightly_steps import BLIND_REPUBLISH_ASSERTIONS, FOURTH_MEMBER_ASSERTIONS
    from .e2e_pairing_audit import AUDIT_MARKER, PairingAudit, pairing_payloads
else:
    from release_checks import PHASE_NODES, release_steps
    from nightly_steps import BLIND_REPUBLISH_ASSERTIONS, FOURTH_MEMBER_ASSERTIONS
    from e2e_pairing_audit import AUDIT_MARKER, PairingAudit, pairing_payloads

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


#: File pickers that expose document names and storage roots.
DOCUMENTS_UI_PACKAGES = {"com.android.documentsui", "com.google.android.documentsui"}

#: System photo pickers that can omit filenames from the accessibility tree.
PHOTO_PICKER_PACKAGES = {"com.android.providers.media.module", "com.google.android.providers.media.module"}

#: Emulator console speed preset and one-way latency in milliseconds.
NETWORK_PROFILES = {"3g": ("umts", "150"), "edge": ("edge", "350"),
                    "wifi": ("full", "0"), "roaming": ("umts", "250")}

#: Scenario checkpoint names required in the transport-fault report.
TRANSPORT_FAULT_ASSERTIONS = [
    "SAS 8-Digit Match (alice_bob)",
    "Handshake fallback to libp2p",
    "Text fallback to libp2p",
    "Cover ACK fallback to libp2p",
    "Voice fallback to DHT",
    "Image fallback to DHT chunks",
    "Coordinate touch chaos",
    "Primary transports recovered",
]

#: Synthetic plaintext probe delivered via an unrelated third emulator in blind-republish E2E.
BLIND_REPUBLISH_PROBE_MESSAGE = "BlindRepublish_Relay_PQC_Probe"


def redacted_slot_token(target_hex: str) -> str:
    """Return the 16-hex redacted SHA-256 token matching SecureLog.sha256Token(targetHex)."""
    return hashlib.sha256(target_hex.encode("utf-8")).hexdigest()[:16]


def _sanitize_handshake_diag(text: Optional[str]) -> str:
    """Redact hex identifiers (>=16 chars) and 8-digit SAS strings from handshake UI status."""
    if not text:
        return "<none>"
    redacted = re.sub(r"\b[0-9a-fA-F]{16,}\b", "<hex>", text)
    redacted = re.sub(r"\b\d{4}[\s\-]?\d{4}\b", "<sas>", redacted)
    return redacted[:160]


def parse_blind_republish_probe_logs(output: str) -> Tuple[Set[str], Set[str]]:
    """Extract redacted slot tokens harvested and blindly republished from BlindRepublishE2E logs."""
    harvested: Set[str] = set()
    republished: Set[str] = set()
    harvest_re = re.compile(r"\bharvested\s+([a-f0-9]{16})\s+\d+\s+\d+\b")
    republish_re = re.compile(r"\brepublished\s+([a-f0-9]{16})\s+900\s+true\b")
    for line in output.splitlines():
        h_match = harvest_re.search(line)
        if h_match:
            harvested.add(h_match.group(1))
        r_match = republish_re.search(line)
        if r_match:
            republished.add(r_match.group(1))
    return harvested, republished


def find_alice_stored_records(
    status: Dict[str, object],
    alice_node_ids: Set[str],
    since_ms: int,
    excluded_targets: Optional[Set[str]] = None,
) -> Dict[str, Dict[str, object]]:
    """Collect 900-byte BEP-44 records stored on the cluster by Alice at or after since_ms."""
    stored_targets = status.get("stored_targets") or {}
    put_events = status.get("put_events") or []
    excluded = excluded_targets or set()
    records: Dict[str, Dict[str, object]] = {}
    for evt in put_events:
        if not isinstance(evt, dict):
            continue
        if evt.get("sender_node_id") not in alice_node_ids:
            continue
        if int(evt.get("timestamp_ms", 0)) < since_ms:
            continue
        if int(evt.get("v_size", 0)) != 900:
            continue
        target_hex = str(evt.get("target_hex", ""))
        if not target_hex or target_hex in excluded or target_hex not in stored_targets:
            continue
        evt_seq = int(evt.get("seq", 0))
        current = stored_targets.get(target_hex)
        if isinstance(current, dict) and int(current.get("seq", evt_seq)) != evt_seq:
            continue
        prev = records.get(target_hex)
        if prev is not None and int(prev.get("seq", -1)) > evt_seq:
            continue
        records[target_hex] = {
            "seq": evt_seq,
            "v_size": int(evt.get("v_size", 0)),
            "v_sha256": str(evt.get("v_sha256", "")),
            "k_sha256": str(evt.get("k_sha256", "")),
            "sig_sha256": str(evt.get("sig_sha256", "")),
        }
    return records


def verify_charlie_republish(
    status: Dict[str, object],
    alice_records: Dict[str, Dict[str, object]],
    charlie_node_ids: Set[str],
    forbidden_node_ids: Set[str],
    evicted_at_ms: int,
) -> Tuple[bool, List[str]]:
    """Verify Charlie (and no forbidden peer) blindly republished every Alice record after eviction."""
    if not alice_records or not charlie_node_ids:
        return False, []
    stored_targets = status.get("stored_targets") or {}
    put_events = status.get("put_events") or []

    for evt in put_events:
        if not isinstance(evt, dict):
            continue
        if int(evt.get("timestamp_ms", 0)) < evicted_at_ms:
            continue
        sender = str(evt.get("sender_node_id", ""))
        target_hex = str(evt.get("target_hex", ""))
        if target_hex in alice_records and sender in forbidden_node_ids:
            return False, []

    republished_targets: List[str] = []
    for target_hex, expected in alice_records.items():
        current = stored_targets.get(target_hex)
        if not isinstance(current, dict):
            continue
        if (
            int(current.get("v_size", 0)) != 900
            or int(current.get("seq", -1)) != int(expected["seq"])
            or str(current.get("v_sha256", "")) != str(expected["v_sha256"])
            or str(current.get("k_sha256", "")) != str(expected["k_sha256"])
            or str(current.get("sig_sha256", "")) != str(expected["sig_sha256"])
        ):
            continue
        charlie_put = any(
            isinstance(evt, dict)
            and str(evt.get("target_hex", "")) == target_hex
            and str(evt.get("sender_node_id", "")) in charlie_node_ids
            and int(evt.get("timestamp_ms", 0)) >= evicted_at_ms
            and int(evt.get("v_size", 0)) == 900
            and int(evt.get("seq", -1)) == int(expected["seq"])
            and str(evt.get("v_sha256", "")) == str(expected["v_sha256"])
            and str(evt.get("k_sha256", "")) == str(expected["k_sha256"])
            and str(evt.get("sig_sha256", "")) == str(expected["sig_sha256"])
            for evt in put_events
        )
        if charlie_put:
            republished_targets.append(target_hex)

    return len(republished_targets) == len(alice_records), republished_targets


class TransportAttempt(NamedTuple):
    """Redacted debug telemetry for one write attempt on a real backend."""

    #: Operation reported by the backend, such as PUT or DIRECT_PUT.
    operation: str
    #: Packet classification selected by the application's routing policy.
    packet_type: str
    #: Backend on which the operation was attempted.
    backend: str
    #: Redacted slot digest used to correlate attempts in the same scenario.
    slot: str
    #: Mutable-record sequence number.
    sequence: int
    #: Attempted payload size in bytes.
    size: int
    #: Whether the selected backend accepted the operation.
    success: bool
    #: Whether the attempt was routed through a fallback path.
    fallback: bool
    #: Whether the write used a direct libp2p stream.
    direct: bool

    @classmethod
    def parse(cls, output: str) -> List["TransportAttempt"]:
        """Decode well-formed probe lines in log order, ignoring other output."""
        attempts = []
        pattern = re.compile(
            r"\battempt ([A-Z_]+) ([A-Z0-9_]+) ([A-Z0-9_]+) ([a-f0-9]{16}) "
            r"(\d+) (\d+) (true|false) (true|false) (true|false)$"
        )
        for line in output.splitlines():
            match = pattern.search(line)
            if match:
                operation, kind, backend, slot, seq, size, success, fallback, direct = match.groups()
                attempts.append(cls(operation, kind, backend, slot, int(seq), int(size),
                                    success == "true", fallback == "true", direct == "true"))
        return attempts


def has_slot_fallback(attempts: List[TransportAttempt], packet_type: str, to_libp2p: bool) -> bool:
    """Match an ordered primary failure and fallback for the same record or segment batch."""
    primary = "MAINLINE_BEP44" if to_libp2p else "LIBP2P_KADEMLIA"
    secondary = "LIBP2P_KADEMLIA" if to_libp2p else "MAINLINE_BEP44"
    primary_operation = "PUT" if to_libp2p else "DIRECT_PUT"
    fallback_operation = "DIRECT_PUT" if to_libp2p else "FRAGMENTED_DHT_PUT"
    failed_sizes = {}
    remaining = 0
    recovered = set()
    for attempt in attempts:
        if attempt.packet_type != packet_type:
            continue
        slot = attempt.slot, attempt.sequence
        if (attempt.backend == primary and attempt.operation == primary_operation
                and not attempt.success and not attempt.fallback and attempt.size > 0 and attempt.size % 900 == 0):
            failed_sizes[slot] = attempt.size // 900
            remaining = 0
            recovered.clear()
        if (attempt.backend == secondary and attempt.operation == fallback_operation and attempt.size == 900
                and attempt.success and attempt.fallback and attempt.direct == to_libp2p):
            if not remaining:
                remaining = failed_sizes.get(slot, 0)
            if remaining and slot not in recovered:
                recovered.add(slot)
                remaining -= 1
                if remaining == 0:
                    return True
    return False


def image_fallback_chunks(attempts: List[TransportAttempt]) -> set[str]:
    """Collect distinct successful DHT chunks after an unchunked direct image failure."""
    failed = False
    chunks = set()
    for attempt in attempts:
        if attempt.packet_type != "VECTOR_GRAPHIC":
            continue
        if (attempt.operation == "DIRECT_MEDIA_PUT" and attempt.backend == "LIBP2P_KADEMLIA"
                and not attempt.success and not attempt.fallback and attempt.size > 900):
            failed = True
        if (failed and attempt.operation == "FRAGMENTED_DHT_PUT" and attempt.backend == "MAINLINE_BEP44"
                and attempt.success and attempt.fallback and not attempt.direct and attempt.size == 900):
            chunks.add(attempt.slot)
    return chunks


def composer_points(width: int, height: int, density: int, navigation_top: int) -> Dict[str, Tuple[int, int]]:
    """Compute portrait chat hit points from display metrics and the bottom system inset."""
    dp = density / 160
    # The composer has 8dp outer padding, a 56dp input, and a 44dp rightmost action.
    y = round(navigation_top - 36 * dp)
    text_left = round(196 * dp)
    text_right = width - round(100 * dp)
    if not (0 < text_left < text_right < width < height and height / 2 < y < navigation_top <= height):
        raise RuntimeError("Display geometry cannot fit the portrait composer")
    return {
        "draft": ((text_left + text_right) // 2, y),
        "action": (width - round(30 * dp), y),
        "message_area": (width // 2, height // 2),
    }


def tc(*args: str) -> str:
    """Configure or inspect the dedicated Linux runner's loopback queue."""
    return subprocess.run(["sudo", "-n", "tc", *args], check=True, capture_output=True,
                          text=True, timeout=10).stdout


def shape_cluster_replies(cleanup: ExitStack, cluster, loss: int):
    """Apply netem packet loss to UDP replies from the local DHT cluster on loopback."""
    # Add (never replace) a root. Unmatched traffic, including ADB, stays in band 1.
    tc("qdisc", "add", "dev", "lo", "root", "handle", "7711:", "prio",
       "bands", "3", "priomap", *(["0"] * 16))
    cleanup.callback(tc, "qdisc", "del", "dev", "lo", "root", "handle", "7711:")
    tc("qdisc", "add", "dev", "lo", "parent", "7711:3", "handle", "7712:",
       "netem", "loss", f"{loss}%")
    for port in range(cluster.base_port, cluster.base_port + cluster.num_nodes):
        tc("filter", "add", "dev", "lo", "protocol", "ip", "parent", "7711:",
           "prio", "1", "flower", "ip_proto", "udp", "src_ip", "127.0.0.1",
           "src_port", str(port), "classid", "7711:3")


def dropped_replies() -> int:
    """Return the cumulative count of dropped packets from the netem loopback qdisc."""
    stats = tc("-s", "qdisc", "show", "dev", "lo")
    match = re.search(r"qdisc netem 7712:[^\n]*\n\s*Sent .*?\(dropped (\d+)", stats)
    if not match:
        raise RuntimeError("Missing netem packet counters")
    return int(match[1])


class LocalDhtClusterManager:
    """Manages an in-process or background isolated DHT cluster for real UDP routing."""

    def __init__(
        self,
        base_port: int = 30000,
        num_nodes: int = 20,
        output_dir: Optional[Path] = None,
        dry_run: bool = False,
        enabled: bool = True,
        control_port: int = 0,
        byzantine_profile: str = "none",
        byzantine_fraction: float = 0.0,
        churn_interval_seconds: float = 0.0,
        churn_fraction: float = 0.0,
    ):
        """Initialize a local DHT cluster manager with port, node count, Byzantine profile, and logging settings."""
        #: Base UDP port for the local DHT cluster nodes.
        self.base_port = base_port
        #: Number of simulated DHT nodes to spawn in the cluster.
        self.num_nodes = num_nodes
        #: Directory where cluster logs and artifacts are written.
        self.output_dir = output_dir or Path("build")
        #: Whether to simulate cluster lifecycle without spawning processes.
        self.dry_run = dry_run
        #: Whether the local DHT cluster is enabled instead of the real DHT network.
        self.enabled = enabled
        #: Optional loopback HTTP port for cluster inspection and eviction control.
        self.control_port = control_port
        #: Byzantine fault profile forwarded to ``tools/testbed/dht_cluster.py``.
        self.byzantine_profile = byzantine_profile
        #: Fraction of non-bootstrap nodes exhibiting Byzantine faults.
        self.byzantine_fraction = byzantine_fraction
        #: Automated churn restart interval in seconds (0 disables).
        self.churn_interval_seconds = churn_interval_seconds
        #: Fraction of nodes restarted per churn interval.
        self.churn_fraction = churn_fraction
        #: Subprocess handle for the running local DHT cluster server.
        self.process: Optional[subprocess.Popen] = None
        #: Open file handle capturing cluster stdout and stderr logs.
        self.log_file = None

    def is_healthy(self) -> bool:
        """Check whether the local DHT cluster responds to a KRPC ping query (and control HTTP if enabled)."""
        if not self.enabled:
            return True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.6)
            sock.sendto(b"d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:aa1:y1:qe", ("127.0.0.1", self.base_port))
            data, _ = sock.recvfrom(1024)
            if not data:
                return False
        except Exception:
            return False
        finally:
            sock.close()

        if self.control_port > 0:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.control_port}/status", timeout=1.0) as resp:
                    return resp.status == 200
            except Exception:
                return False
        return True

    def get_control_status(self) -> Dict[str, object]:
        """Fetch stored BEP-44 target digests and put/get events from the loopback control server."""
        if self.dry_run or self.control_port <= 0:
            return {"now_ms": int(time.time() * 1000), "stored_targets": {}, "put_events": [], "get_events": []}
        with urllib.request.urlopen(f"http://127.0.0.1:{self.control_port}/status", timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def evict_all(self) -> Dict[str, object]:
        """Evict all stored BEP-44 records across every node in the local DHT cluster."""
        if self.dry_run or self.control_port <= 0:
            return {"evicted_records": 0, "evicted_at_ms": int(time.time() * 1000)}
        req = urllib.request.Request(f"http://127.0.0.1:{self.control_port}/evict", data=b"{}", method="POST")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def start(self):
        """Launch the local DHT cluster subprocess and wait until it answers KRPC pings."""
        if not self.enabled:
            print("[DHT Cluster] Local cluster disabled (using real DHT network).", flush=True)
            return

        if self.dry_run:
            print(f"[DHT Cluster DRY-RUN] Would start local DHT cluster on base_port {self.base_port}", flush=True)
            return

        if self.is_healthy():
            print(f"[DHT Cluster] Detected running cluster on port {self.base_port}, reusing it.", flush=True)
            return

        script = Path(__file__).parent / "testbed" / "dht_cluster.py"
        cmd = [
            sys.executable,
            str(script),
            "--base-port", str(self.base_port),
            "--nodes", str(self.num_nodes),
            "--advertised-ip", "10.0.2.2"
        ]
        if self.control_port > 0:
            cmd.extend(["--control-port", str(self.control_port)])
        if self.byzantine_profile != "none":
            cmd.extend([
                "--byzantine-profile", self.byzantine_profile,
                "--byzantine-fraction", str(self.byzantine_fraction),
            ])
        if self.churn_interval_seconds > 0 and self.churn_fraction > 0:
            cmd.extend([
                "--churn-interval-seconds", str(self.churn_interval_seconds),
                "--churn-fraction", str(self.churn_fraction),
            ])
        print(f"[DHT Cluster] Launching local cluster: {' '.join(cmd)}", flush=True)
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.output_dir / "dht_cluster.log"
            self.log_file = open(log_path, "w", encoding="utf-8")
            self.process = subprocess.Popen(
                cmd,
                stdout=self.log_file,
                stderr=subprocess.STDOUT,
                text=True
            )

            start = time.time()
            while time.time() - start < 8.0:
                if self.is_healthy():
                    print(f"[DHT Cluster] Local cluster is active and serving KRPC queries on port {self.base_port}.", flush=True)
                    return
                time.sleep(0.3)
            print("[DHT Cluster] Warning: Cluster spawned but did not respond to initial ping in 8s.", flush=True)
        except Exception as e:
            print(f"[DHT Cluster] Failed to launch background cluster: {e}", flush=True)

    def stop(self):
        """Terminate the local DHT cluster subprocess and close its log file."""
        if self.process:
            print("[DHT Cluster] Terminating local cluster...", flush=True)
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except Exception:
                self.process.kill()
            self.process = None
        if self.log_file:
            try:
                self.log_file.close()
            except Exception:
                pass
            self.log_file = None


class AdbDevice:
    """Controls an Android emulator instance via physical ADB commands."""

    def __init__(self, serial: str, name: str, output_dir: Path, dry_run: bool = False, real_dht: bool = False, fast_mode: bool = True, skip_debloat: bool = False, nodes_count: int = 2):
        """Initialize an ADB device controller and detect screen geometry."""
        #: ADB device serial identifier (for example, emulator-5554).
        self.serial = serial
        #: Human-readable persona name assigned to this device.
        self.name = name
        #: Directory for saving device screenshots and logcat dumps.
        self.output_dir = output_dir
        #: Whether ADB commands are logged only without executing.
        self.dry_run = dry_run
        #: Whether the app targets the live BitTorrent Mainline DHT.
        self.real_dht = real_dht
        #: Whether deterministic fast traffic and polling mode is enabled.
        self.fast_mode = fast_mode
        #: Whether emulator debloating and optimization steps are skipped.
        self.skip_debloat = skip_debloat
        #: Total number of active emulator nodes in the orchestration.
        self.nodes_count = nodes_count
        #: Whether the scenario permits tapping either manual synchronization control.
        self.allow_manual_sync = True
        #: Detected device screen width in pixels.
        self.screen_width = 1080
        #: Detected device screen height in pixels.
        self.screen_height = 2400
        #: Detected device screen density in DPI.
        self.screen_density = 420
        #: Cached root XML element from the latest UIAutomator dump.
        self._cached_ui: Optional[ET.Element] = None
        #: Unix timestamp of the most recent UI hierarchy dump.
        self._last_dump_time: float = 0.0
        #: Whether single-shot emulator debloating has already run.
        self._is_debloated: bool = False
        #: Whether saving artifact screenshots is currently permitted.
        self.allow_artifact_screenshots: bool = True
        self._detect_screen_size()

    def get_app_start_flags(self) -> str:
        """Build intent extra flags for launching the app in testbed or real-DHT mode."""
        flags = ["--ez e2e_qr_image_capture true"]
        if self.real_dht:
            flags.append("--ez use_real_dht true --ez is_local_testbed false")
        else:
            flags.append("--ez is_local_testbed true --ei dht_bootstrap_port 30000 --es dht_bootstrap_host 10.0.2.2")
        if self.fast_mode:
            flags.append("--ez e2e_fast_mode true")
        return " ".join(flags)

    def invalidate_ui_cache(self):
        """Clear the cached UIAutomator XML hierarchy."""
        self._cached_ui = None

    def sleep(self, seconds: float):
        """Pause execution for the given duration unless running in dry-run mode."""
        if not self.dry_run:
            time.sleep(seconds)

    def run_cmd(self, args: List[str], timeout: int = 30) -> Tuple[int, str, str]:
        """Execute an ADB subcommand against this device and return (code, stdout, stderr)."""
        cmd = ["adb", "-s", self.serial] + args
        if self.dry_run:
            print(f"[{self.name} DRY-RUN] {' '.join(cmd)}", flush=True)
            return 0, "", ""
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False
            )
            return res.returncode, res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            print(f"[{self.name} TIMEOUT] {' '.join(cmd)}", flush=True)
            return -1, "", "TIMEOUT"
        except Exception as e:
            return -1, "", str(e)

    def shell(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        """Execute a shell command on the device via ADB."""
        return self.run_cmd(["shell", cmd], timeout=timeout)

    def checked(self, *args: str) -> str:
        """Run an ADB command and raise RuntimeError on non-zero exit or KO output."""
        code, out, err = self.run_cmd(list(args))
        if code or any(line.startswith("KO") for line in (out + err).splitlines()):
            raise RuntimeError(f"{self.name}: ADB {args[0]} failed (exit code {code})")
        return out

    def start_transport_probe(self, *extras: str):
        """Deliver debug-only peer or reset options to the emulator's running app."""
        self.checked("shell", "am", "start", "-W", "-n", "org.pqchat.dht/.ui.MainActivity", *extras)

    def transport_checkpoint(self) -> str:
        """Read the Android clock for a logcat time filter unaffected by log rotation."""
        stamp = self.checked("shell", "date '+%Y-%m-%d %H:%M:%S.%3N'").strip()
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}", stamp):
            raise RuntimeError(f"{self.name}: invalid transport log timestamp")
        return stamp

    def transport_attempts(self, since: str) -> List[TransportAttempt]:
        """Read transport outcomes emitted at or after a device log checkpoint."""
        output = self.checked("logcat", "-d", "-T", since, "-v", "brief", "-s", "TransportE2E:I", "*:S")
        return TransportAttempt.parse(output)

    def reject_transport_port(self, cleanup: ExitStack, protocol: str, port: str) -> Callable[[], int]:
        """Reject TCP or UDP to a test port on the emulator host and return its packet counter."""
        label = f"pqchat-e2e-{uuid.uuid4().hex[:12]}"
        command = ("shell", "iptables", "-w", "5")
        rule = ("-d", "10.0.2.2/32", "-p", protocol, "--dport", port,
                "-m", "comment", "--comment", label, "-j", "REJECT")
        self.checked(*command, "-I", "OUTPUT", "1", *rule)
        cleanup.callback(self.checked, *command, "-D", "OUTPUT", *rule)
        self.checked(*command, "-C", "OUTPUT", *rule)

        def hits() -> int:
            rules = self.checked(*command, "-n", "-v", "-x", "-L", "OUTPUT")
            for line in rules.splitlines():
                if label in line:
                    return int(line.split()[0])
            raise RuntimeError(f"{self.name}: missing {protocol} port fault rule")

        return hits

    def touch_points(self) -> Dict[str, Tuple[int, int]]:
        """Read screen size, density and navigation insets without reading the view hierarchy."""
        size = re.findall(r"(\d+)x(\d+)", self.checked("shell", "wm", "size"))
        density = re.findall(r"density: (\d+)", self.checked("shell", "wm", "density"))
        if not size or not density:
            raise RuntimeError(f"{self.name}: missing Android display metrics")
        width, height = map(int, size[-1])
        insets = self.checked("shell", "dumpsys", "window", "displays")
        nav = re.search(r"type=navigationBars frame=\[0,(\d+)\]\[(\d+),(\d+)\] visible=true", insets)
        if not nav or tuple(map(int, nav.groups()[1:])) != (width, height):
            raise RuntimeError(f"{self.name}: missing bottom navigation bar geometry")
        ime = re.search(r"type=ime frame=\[0,(\d+)\]\[\d+,\d+\].*?\bvisible=true", insets)
        bottom = min(int(nav[1]), int(ime[1])) if ime else int(nav[1])
        return composer_points(width, height, int(density[-1]), bottom)

    def inject_touch(self, point: Tuple[int, int], end: Optional[Tuple[int, int]] = None, duration_ms: int = 0):
        """Inject Android touchscreen MotionEvents through InputManager at physical coordinates."""
        x, y = map(str, point)
        if end is None:
            self.checked("shell", "input", "touchscreen", "tap", x, y)
        else:
            end_x, end_y = map(str, end)
            self.checked("shell", "input", "touchscreen", "swipe", x, y, end_x, end_y, str(duration_ms))
        self.invalidate_ui_cache()

    def apply_network_profile(self, profile: str, cleanup: ExitStack):
        """Configure emulator radio speed, latency, Wi-Fi, and roaming settings with cleanup."""
        speed, delay = NETWORK_PROFILES[profile]
        wifi = self.checked("shell", "settings get global wifi_on").strip()
        cleanup.callback(self.checked, "shell", "svc wifi " + ("enable" if wifi == "1" else "disable"))
        if profile == "roaming":
            previous = self.checked("shell", "settings get global data_roaming").strip()
            restore = "delete global data_roaming" if previous == "null" else f"put global data_roaming {int(previous)}"
            cleanup.callback(self.checked, "shell", f"settings {restore}")
            self.checked("shell", "settings put global data_roaming 1")
        self.checked("shell", "svc wifi " + ("enable" if profile == "wifi" else "disable"))
        for command, value, default in [
            (("network", "speed"), speed, "full"), (("network", "delay"), delay, "none"),
            (("gsm", "data"), "roaming" if profile == "roaming" else "home", "home")
        ]:
            self.checked("emu", *command, value)
            cleanup.callback(self.checked, "emu", *command, default)

    def _detect_screen_size(self):
        """Query the device display resolution and density via wm commands."""
        if self.dry_run:
            return
        code, out, _ = self.shell("wm size")
        if code == 0:
            match = re.search(r"(\d+)x(\d+)", out)
            if match:
                self.screen_width = int(match.group(1))
                self.screen_height = int(match.group(2))
                print(f"[{self.name}] Detected screen resolution: {self.screen_width}x{self.screen_height}", flush=True)
        d_code, d_out, _ = self.shell("wm density")
        if d_code == 0:
            d_match = re.search(r"(\d+)", d_out)
            if d_match:
                self.screen_density = int(d_match.group(1))
                print(f"[{self.name}] Detected screen density: {self.screen_density} dpi", flush=True)

    def debloat(self):
        """Disables background bloatware, suppresses ANR/error popups, disables animations and IME popup."""
        if self.dry_run or self._is_debloated or self.skip_debloat:
            return
        print(f"[{self.name}] Applying single-shot debloat & performance optimizations...", flush=True)
        debloat_script = """
settings put global hide_error_dialogs 1
settings put secure immersive_mode_confirmations confirmed
settings put global window_animation_scale 0.0
settings put global transition_animation_scale 0.0
settings put global animator_duration_scale 0.0
svc power stayon true
settings put system screen_off_timeout 2147483647
settings put secure show_ime_with_hard_keyboard 0
settings put global heads_up_notifications_enabled 0
cmd notification set_dnd on
cmd media_session volume --stream 5 --set 0
cmd media_session volume --stream 2 --set 0
input keyevent 224
wm dismiss-keyguard
input keyevent 82
am broadcast --async -a android.intent.action.CLOSE_SYSTEM_DIALOGS
for pkg in com.google.android.inputmethod.latin com.android.inputmethod.latin com.google.android.settings.intelligence com.android.settings.intelligence com.google.android.dialer com.android.dialer com.google.android.apps.wellbeing com.google.android.googlequicksearchbox com.google.android.as com.google.android.as.oss com.google.android.apps.messaging com.google.android.apps.youtube.music com.google.android.youtube com.google.android.gm com.google.android.apps.maps com.google.android.apps.photos com.android.vending com.android.chrome com.google.android.configupdater com.google.android.tts com.google.android.contacts; do
  pm disable-user --user 0 $pkg 2>/dev/null || true
  am force-stop $pkg 2>/dev/null || true
done
appops set com.google.android.gms POST_NOTIFICATION ignore 2>/dev/null || true
appops set com.android.settings POST_NOTIFICATION ignore 2>/dev/null || true
appops set com.android.systemui TAKE_AUDIO_FOCUS ignore 2>/dev/null || true
logcat -G 16M
logcat -c
"""
        self.shell(debloat_script, timeout=40)
        self._is_debloated = True

    def is_app_in_foreground(self, package: str = "org.pqchat.dht") -> bool:
        """Checks whether the specified package is currently active in the foreground."""
        if self.dry_run:
            return True
        code, out, _ = self.shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
        code2, out2, _ = self.shell("dumpsys activity activities | grep ResumedActivity")
        focus_info = f"{out} {out2}"
        if package in focus_info:
            return True
        root = self.dump_ui()
        if root is not None:
            for node in root.iter("node"):
                if node.attrib.get("package") == package:
                    return True
        return False

    def is_on_child_screen(self) -> bool:
        """Checks if the device is currently displaying a child screen, dialog, or secondary sub-view."""
        child_tags = [
            "chat_back_button", "chat_message_input", "chat_sync_chip",
            "handshake_back_button", "handshake_bob_tab", "handshake_alice_tab",
            "handshake_alice_name_input", "handshake_bob_name_input",
            "diagnostics_back_button", "create_group_cancel_button",
            "sas_dialog_close_button", "handshake_confirm_verified_button",
            "handshake_encapsulate_button", "contact_settings_button",
            "poll_question_input", "poll_create_confirm_button",
            "poll_create_dismiss_button", "chat_voice_send_button", "chat_voice_cancel_button"
        ]
        for tag in child_tags:
            if self.find_node(test_tag=tag):
                return True
        return False

    def ensure_app_foreground(self, package: str = "org.pqchat.dht", activity: str = ".ui.MainActivity") -> bool:
        """Verifies that org.pqchat.dht is in the foreground. If not, brings it to the front without closing MainActivity."""
        if self.dry_run:
            return True

        self.shell("input keyevent 224")  # KEYCODE_WAKEUP
        self.shell("wm dismiss-keyguard")

        code, out, _ = self.shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
        code2, out2, _ = self.shell("dumpsys activity activities | grep ResumedActivity")
        focus_info = f"{out} {out2}"

        if package not in focus_info:
            external_picker_tokens = (
                "com.google.android.providers.media.module",
                "com.android.documentsui",
                "com.google.android.documentsui",
                "PopupWindow",
            )
            if any(tok in focus_info for tok in external_picker_tokens):
                for _ in range(2):
                    self.back()
                    self.sleep(0.5)
                    code, out, _ = self.shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
                    code2, out2, _ = self.shell("dumpsys activity activities | grep ResumedActivity")
                    focus_info = f"{out} {out2}"
                    if package in focus_info:
                        self.invalidate_ui_cache()
                        return True
            flags = self.get_app_start_flags()
            print(f"[{self.name}] App {package} not in foreground (Current: {focus_info.strip()[:100]}). Restoring with flags: {flags}...", flush=True)
            self.shell("am broadcast --async -a android.intent.action.CLOSE_SYSTEM_DIALOGS")
            self.sleep(0.3)
            self.shell(f"am start --activity-single-top -n {package}/{activity} {flags}")
            self.sleep(1.0)
            self.invalidate_ui_cache()
            return True
        return True

    def wait_for_surface_window_ready(self, timeout: float = 6.0) -> bool:
        """Determines that the surface window display is ready and focused before physical touch input."""
        if self.dry_run:
            return True
        start = time.time()
        while time.time() - start < timeout:
            code, out, _ = self.shell("dumpsys window displays", timeout=5)
            if code == 0 and out:
                if any(k in out for k in ("mCurrentFocus", "mFocusedApp", "init=", "cur=", "appReady", "mDisplayId")):
                    return True
            time.sleep(0.15)
        return False

    def tap(self, x: int, y: int):
        """Perform a physical screen tap at pixel coordinates (x, y)."""
        self.wait_for_surface_window_ready()
        print(f"[{self.name}] Physical TAP at ({x}, {y})", flush=True)
        self.shell(f"input tap {x} {y}")
        self.invalidate_ui_cache()

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300):
        """Perform a physical swipe gesture between two pixel coordinates."""
        self.wait_for_surface_window_ready()
        print(f"[{self.name}] Physical SWIPE from ({x1}, {y1}) to ({x2}, {y2})", flush=True)
        self.shell(f"input swipe {x1} {y1} {x2} {y2} {duration_ms}")
        self.invalidate_ui_cache()

    def scroll_down(self, duration_ms: int = 300):
        """Scroll the current screen downward via a vertical swipe gesture."""
        self.close_keyboard()
        cx = self.screen_width // 2
        y1 = int(self.screen_height * 0.65)
        y2 = int(self.screen_height * 0.20)
        self.swipe(cx, y1, cx, y2, duration_ms)
        self.sleep(0.5)

    def scroll_up(self, duration_ms: int = 300):
        """Scroll the current screen upward via a vertical swipe gesture."""
        cx = self.screen_width // 2
        y1 = int(self.screen_height * 0.25)
        y2 = int(self.screen_height * 0.75)
        self.swipe(cx, y1, cx, y2, duration_ms)
        self.sleep(0.5)

    def compute_display_point(self, rx: float, ry: float) -> Tuple[int, int]:
        """Computes clamped physical pixel coordinates (x, y) from normalized display ratios."""
        x = max(1, min(self.screen_width - 2, int(self.screen_width * rx)))
        y = max(1, min(self.screen_height - 2, int(self.screen_height * ry)))
        return x, y

    def long_press(self, x: int, y: int, duration_ms: int = 750):
        """Performs a physical touch-and-hold gesture via ADB input swipe."""
        self.swipe(x, y, x, y, duration_ms=max(400, duration_ms))

    def tap_ratio(self, rx: float, ry: float):
        """Tap the screen at normalized display coordinate ratios (rx, ry)."""
        x, y = self.compute_display_point(rx, ry)
        self.tap(x, y)

    def clear_focused_text(self, count: int = 50):
        """Clears existing text in the currently focused input field using KEYCODE_MOVE_END and KEYCODE_DEL."""
        if self.dry_run:
            return
        self.shell("input keyevent 123")
        del_events = " ".join(["67"] * min(count, 60))
        self.shell(f"input keyevent {del_events}")
        self.sleep(0.1)

    def type_text(self, text: str, clear_first: bool = True):
        """Enter text into the focused input field and dismiss the soft keyboard."""
        if clear_first:
            self.clear_focused_text()
        escaped = text.replace(" ", "%s").replace("&", "\\&").replace("'", "\\'")
        print(f"[{self.name}] Typing text: '{text}' (clear_first={clear_first})", flush=True)
        self.shell(f"input text {escaped}")
        self.sleep(0.3)
        self.close_keyboard()
        self.sleep(0.3)
        self.invalidate_ui_cache()

    def keyevent(self, keycode: int):
        """Send an Android keyevent code to the device and invalidate the UI cache."""
        print(f"[{self.name}] Keyevent: {keycode}", flush=True)
        self.shell(f"input keyevent {keycode}")
        self.invalidate_ui_cache()

    def back(self):
        """Send KEYCODE_BACK (4) to navigate back."""
        self.keyevent(4)

    def is_keyboard_open(self) -> bool:
        """Check whether the Android soft input keyboard is currently visible."""
        _, insets, _ = self.shell("dumpsys window displays")
        # Match both API 34+ (`type=ime`) and API 30-33 (`type=ITYPE_IME`) and require a non-empty frame.
        ime = re.search(
            r"InsetsSource[^\n]*?\btype=(?:ime|ITYPE_IME)\b[^\n]*?\bframe=\[(\d+),(\d+)\]\[(\d+),(\d+)\][^\n]*?\bvisible=(true|false)",
            insets,
        )
        if ime:
            left, top, right, bottom, visible = int(ime[1]), int(ime[2]), int(ime[3]), int(ime[4]), ime[5]
            return visible == "true" and bottom > top and right > left
        _, out, _ = self.shell("dumpsys input_method")
        # The IME can keep a previously attached view marked shown after its window closed, or keep
        # mInputShown=true with mIsInputViewShown=false when a hardware keyboard suppresses the soft view.
        current = re.search(r"\bmInputShown=(true|false)\b", out)
        if current and current[1] == "false":
            return False
        view_shown = re.search(r"\bmIsInputViewShown=(true|false)\b", out)
        if view_shown:
            return view_shown[1] == "true"
        return bool(current and current[1] == "true")

    def close_keyboard(self):
        """Dismiss a visible IME with one Back event, without leaving the current screen."""
        if not self.dry_run and self.is_keyboard_open():
            self.shell("input keyevent 4")
            self.sleep(0.25)
        self.invalidate_ui_cache()

    #: Standard 8-byte PNG file signature header.
    PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
    #: Base64-encoded 1x1 placeholder PNG used during dry runs.
    DRY_RUN_PNG_B64 = (
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    )

    @staticmethod
    def _strip_png_text_chunks(raw: bytes) -> bytes:
        """Removes tEXt/iTXt/zTXt chunks from a PNG payload so no metadata persists in artifacts."""
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            return raw
        out = bytearray(raw[:8])
        pos = 8
        while pos + 12 <= len(raw):
            length = int.from_bytes(raw[pos:pos + 4], "big")
            ctype = raw[pos + 4:pos + 8]
            chunk_end = pos + 12 + length
            if chunk_end > len(raw):
                break
            if ctype not in (b"tEXt", b"iTXt", b"zTXt"):
                out.extend(raw[pos:chunk_end])
            pos = chunk_end
        return bytes(out)

    def _capture_png_bytes(self, *, memory_only: bool = False) -> Optional[bytes]:
        """Captures raw screen PNG bytes via `adb exec-out screencap -p` with tmp pull fallback."""
        try:
            result = subprocess.run(
                ["adb", "-s", self.serial, "exec-out", "screencap", "-p"],
                capture_output=True,
                timeout=15,
                check=False,
            )
            if result.returncode == 0 and result.stdout.startswith(self.PNG_MAGIC):
                return self._strip_png_text_chunks(result.stdout)
        except Exception as e:
            print(f"[{self.name}] exec-out screencap failed: {e}", flush=True)

        if memory_only:
            return None

        remote_tmp = f"/data/local/tmp/pqchat_sc_{uuid.uuid4().hex[:8]}.png"
        local_tmp = self.output_dir / f".tmp_{uuid.uuid4().hex[:8]}.png"
        try:
            self.shell(f"screencap -p {remote_tmp}")
            code, _, _ = self.run_cmd(["pull", remote_tmp, str(local_tmp)], timeout=15)
            if code == 0 and local_tmp.exists():
                raw = local_tmp.read_bytes()
                if raw.startswith(self.PNG_MAGIC):
                    return self._strip_png_text_chunks(raw)
        except Exception as e:
            print(f"[{self.name}] Fallback screencap pull failed: {e}", flush=True)
        finally:
            self.shell(f"rm -f {remote_tmp}")
            local_tmp.unlink(missing_ok=True)
        return None

    def screencap(self, filename: str) -> Optional[Path]:
        """Capture and save a metadata-stripped PNG screenshot to the output directory."""
        if not self.allow_artifact_screenshots:
            return None
        filepath = self.output_dir / f"{filename}.png"
        print(f"[{self.name}] Capturing screenshot -> {filepath.name}", flush=True)
        if self.dry_run:
            return filepath
        raw = self._capture_png_bytes()
        if raw:
            filepath.write_bytes(raw)
            return filepath
        return None

    def capture_thesis_screenshot(
        self,
        filename: str,
        dest_dir: Path,
        redact_test_tag: Optional[str] = None,
    ) -> Optional[Path]:
        """Publish only a stable, redacted pairing screen or an approved synthetic test view."""
        screens = {
            "00_onboarding.png": None,
            "01_handshake_qr.png": "handshake_qr_code_card",
            "02_sas_verification.png": "handshake_sas_code",
            "03_pqc_chat.png": None,
            "04_poll_and_voice.png": None,
            "05_diagnostics.png": None,
            "06_decoy_notes.png": None,
            "07_research_export.png": None,
        }
        if filename not in screens:
            return None
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_path = dest_dir / filename
        mask_path = dest_path.with_suffix(".mask.json")
        dest_path.unlink(missing_ok=True)
        mask_path.unlink(missing_ok=True)
        tag = screens[filename]
        if redact_test_tag != tag or (not self.allow_artifact_screenshots and not tag):
            return None
        if self.dry_run:
            dest_path.write_bytes(base64.b64decode(self.DRY_RUN_PNG_B64))
            return dest_path

        bounds = None
        if tag:
            self.invalidate_ui_cache()
            bounds = self.find_node(test_tag=tag)
            if not bounds:
                return None
        raw = self._capture_png_bytes(memory_only=True)
        if not raw:
            return None
        if tag:
            self.invalidate_ui_cache()
            if self.find_node(test_tag=tag) != bounds:
                return None

        try:
            from PIL import Image, ImageDraw
            with Image.open(io.BytesIO(raw), formats=("PNG",)) as img:
                if img.width * img.height > 16_000_000 or img.is_animated:
                    return None
                editable = img.convert("RGB")
                editable.info.clear()
                if bounds:
                    x1, y1, x2, y2 = bounds
                    if not (0 <= x1 < x2 <= img.width and 0 <= y1 < y2 <= img.height):
                        return None
                    if img.size != (self.screen_width, self.screen_height):
                        return None
                    # The rendezvous target appears below the QR, possibly only partly on screen.
                    if tag == "handshake_qr_code_card":
                        x1, x2, y2 = 0, img.width, img.height
                    mask = (x1, y1, x2, y2)
                    ImageDraw.Draw(editable).rectangle((x1, y1, x2 - 1, y2 - 1), fill=(18, 24, 34))
                buf = io.BytesIO()
                editable.save(buf, format="PNG")
        except Exception as error:
            print(f"[{self.name}] Skipped thesis image ({type(error).__name__})", flush=True)
            return None

        if bounds:
            mask_path.write_text(json.dumps({"tag": tag, "box": mask}), encoding="utf-8")
        dest_path.write_bytes(buf.getvalue())
        return dest_path

    def receive_shared_invitation(self, path: Path) -> bool:
        """Receive a PNG via the normal Android sharesheet without capturing a protected window."""
        package = "org.pqchat.dht.test"
        self.checked("shell", "pm", "clear", package)
        try:
            if not self.click_element(test_tag="handshake_share_stego_button"):
                return False
            if not self.wait_for_element(text="PQ Test", timeout=15):
                raise RuntimeError("Infrastructure: pairing receiver missing from Android sharesheet")
            if not self.click_element(text="PQ Test", auto_scroll=False):
                return False
            for _ in range(20):
                result = subprocess.run(
                    ["adb", "-s", self.serial, "exec-out", "run-as", package, "cat", "files/pairing.png"],
                    capture_output=True, timeout=10, check=False,
                )
                if result.returncode == 0 and result.stdout.startswith(b"\x89PNG"):
                    path.write_bytes(result.stdout)
                    return True
                self.sleep(0.5)
            raise RuntimeError("Infrastructure: test receiver did not stage a PNG")
        finally:
            self.checked("shell", "pm", "clear", package)

    def capture_pairing_image(self, image_path: Path) -> bool:
        """Capture the QR card to a private location outside the artifact directory."""
        from PIL import Image, ImageOps

        bounds = self.find_node(test_tag="handshake_qr_code_card")
        if not bounds:
            return False
        result = subprocess.run(
            ["adb", "-s", self.serial, "exec-out", "screencap", "-p"],
            capture_output=True, timeout=15, check=False
        )
        if result.returncode != 0:
            return False
        with Image.open(io.BytesIO(result.stdout), formats=("PNG",)) as screenshot:
            qr = screenshot.crop(bounds).convert("RGB")
            ImageOps.expand(qr, border=16, fill="white").save(image_path)
        return True

    def dump_logcat(self, filename: str) -> Optional[Path]:
        """Dump the device logcat buffer to a text file with one retry on transient failures."""
        log_path = self.output_dir / f"{filename}.txt"
        print(f"[{self.name}] Dumping logcat -> {log_path.name}", flush=True)
        if self.dry_run:
            return log_path
        last_code = -1
        last_err = ""
        for attempt in range(1, 3):
            try:
                code, out, err = self.shell("logcat -d -v threadtime")
                if code == 0:
                    with open(log_path, "w", encoding="utf-8", errors="replace") as f:
                        f.write(out)
                    return log_path
                last_code = code
                last_err = (err or "").strip().splitlines()[0][:200] if err and err.strip() else ""
            except OSError as exc:
                last_code = -1
                last_err = str(exc)[:200]
            if attempt < 2:
                time.sleep(0.5)
        detail = f" (code={last_code}, err={last_err})" if last_err else f" (code={last_code})"
        print(f"[{self.name}] Logcat dump failed at {log_path.name}{detail}", flush=True)
        return None

    def wake_and_unlock(self):
        """Ensures device screen is turned on, unlocked, and keyguard dismissed."""
        if self.dry_run:
            return
        self.shell("input keyevent 224")  # KEYCODE_WAKEUP
        self.shell("wm dismiss-keyguard")
        self.shell("input keyevent 82")   # KEYCODE_MENU
        self.shell("svc power stayon true")
        self.shell("settings put system screen_off_timeout 2147483647")
        self.sleep(0.3)

    def dump_ui(self) -> Optional[ET.Element]:
        """Dump and parse the current UIAutomator XML hierarchy, using a short-lived cache."""
        if self.dry_run:
            return None

        # Return cached dump if recent (within 0.6s) and not invalidated
        now = time.time()
        if self._cached_ui is not None and (now - self._last_dump_time) < 0.6:
            return self._cached_ui

        dump_timeout = 20 if getattr(self, "nodes_count", 2) >= 4 else (15 if getattr(self, "nodes_count", 2) == 3 else 10)
        cat_timeout = 8 if getattr(self, "nodes_count", 2) >= 3 else 5
        dump_path = "/data/local/tmp/uidump.xml"
        code, _, _ = self.shell(f"uiautomator dump --compressed {dump_path}", timeout=dump_timeout)
        if code != 0:
            self.shell(f"uiautomator dump {dump_path}", timeout=dump_timeout)

        code, out, _ = self.shell(f"cat {dump_path}; status=$?; rm -f {dump_path}; exit $status", timeout=cat_timeout)
        if code == 0 and out.strip().startswith("<?xml"):
            try:
                root = ET.fromstring(out)
                self._cached_ui = root
                self._last_dump_time = time.time()
                return root
            except ET.ParseError:
                print(f"[{self.name}] UI XML could not be parsed", flush=True)

        return None

    def extract_sas_8_digits(self) -> Optional[str]:
        """Reads the 8-digit SAS verification code from the current UI hierarchy."""
        if self.dry_run:
            return "12345678"
        root = self.dump_ui()
        if root is None:
            return None
        sas_patterns = [
            re.compile(r"\b(\d{4})[\s\-](\d{4})\b"),
            re.compile(r"\b(\d{8})\b"),
        ]
        for node in root.iter("node"):
            for attr in ("text", "content-desc"):
                val = node.attrib.get(attr, "")
                if not val:
                    continue
                for pat in sas_patterns:
                    m = pat.search(val)
                    if m:
                        digits = "".join(m.groups())
                        if len(digits) == 8 and digits.isdigit():
                            return digits
        return None

    def check_sender_cover_ack_state(self) -> bool:
        """Verifies real Cover-ACK delivery state on the sender via UI indicator or logcat."""
        if self.dry_run:
            return True
        root = self.dump_ui()
        if root is not None:
            for node in root.iter("node"):
                desc = (node.attrib.get("content-desc") or "").strip().lower()
                text = (node.attrib.get("text") or "").strip().lower()
                rid = (node.attrib.get("resource-id") or "").strip().lower()
                if text in ("confirmed_dht", "read", "delivered") or rid.startswith("message_status_read_"):
                    return True
                if any(tok in desc or tok in text or tok in rid for tok in ("confirmed_dht", "cover-ack", "cover_ack", "double check", "ack_delivered")):
                    return True
        code, out, _ = self.shell("logcat -d -s CoverAckProtocol:I ChatRepository:I DirectMessageRepository:I")
        if code == 0 and any(tok in out for tok in ("CONFIRMED_DHT", "COVER_ACK_RECEIVED", "Cover-ACK verified", "DeliveryState.DELIVERED", "status=DELIVERED")):
            return True
        return False

    @staticmethod
    def parse_bounds(bounds_str: str) -> Optional[Tuple[int, int, int, int]]:
        """Parse an Android UIAutomator bounds string '[x1,y1][x2,y2]' into a 4-tuple."""
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds_str)
        if m:
            return int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        return None

    def _find_xml_node_by_tag(self, test_tag: str) -> Optional[ET.Element]:
        """Locate the first UIAutomator XML element matching an exact test_tag or resource-id."""
        root = self.dump_ui()
        if root is None:
            return None
        for node in root.iter("node"):
            n_id = node.attrib.get("resource-id", "")
            n_desc = node.attrib.get("content-desc", "")
            n_text = node.attrib.get("text", "")
            if (
                n_id == test_tag
                or n_id.endswith(f":id/{test_tag}")
                or n_id.endswith(f"/{test_tag}")
                or n_desc == test_tag
                or n_text == test_tag
            ):
                return node
        return None

    def is_node_enabled(self, test_tag: str) -> Optional[bool]:
        """Return whether the XML node matching test_tag is enabled, or None if not present."""
        if self.dry_run:
            return True
        node = self._find_xml_node_by_tag(test_tag)
        if node is None:
            return None
        val = node.attrib.get("enabled")
        if val is None:
            return None
        return val.lower() == "true"

    def get_node_subtree_text(self, test_tag: str) -> Optional[str]:
        """Collect concatenated non-empty text attributes inside the XML node matching test_tag."""
        if self.dry_run:
            return None
        node = self._find_xml_node_by_tag(test_tag)
        if node is None:
            return None
        parts = []
        for elem in node.iter():
            t = (elem.attrib.get("text") or "").strip()
            if t:
                parts.append(t)
        return " | ".join(parts) if parts else ""

    def find_node(
        self,
        text: Optional[str] = None,
        content_desc: Optional[str] = None,
        resource_id: Optional[str] = None,
        test_tag: Optional[str] = None,
        allow_substring: Optional[bool] = None,
        test_tag_prefix: Optional[str] = None,
        test_tag_suffix: Optional[str] = None
    ) -> Optional[Tuple[int, int, int, int]]:
        """Locates a UI node bounding rectangle matching exact tag, prefix/suffix tag, text, or content-desc."""
        root = self.dump_ui()
        if root is None:
            return None

        # Pass 0: Match dynamic test_tag by prefix/suffix (e.g. poll_option_<uuid>_0, voice_note_play_button_<id>)
        if test_tag_prefix or test_tag_suffix:
            pref = test_tag_prefix or ""
            suff = test_tag_suffix or ""
            for node in root.iter("node"):
                candidates = [
                    node.attrib.get("resource-id", "").split("/")[-1].split(":id/")[-1],
                    node.attrib.get("content-desc", ""),
                    node.attrib.get("text", ""),
                ]
                if any(c.startswith(pref) and c.endswith(suff) and len(c) >= len(pref) + len(suff) for c in candidates if c):
                    bounds_str = node.attrib.get("bounds", "")
                    if bounds_str:
                        bounds = self.parse_bounds(bounds_str)
                        if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                            return bounds

        # Pass 1: Match by test_tag or resource_id (EXACT match only)
        target_tag = test_tag or resource_id
        if target_tag:
            for node in root.iter("node"):
                n_id = node.attrib.get("resource-id", "")
                n_desc = node.attrib.get("content-desc", "")
                n_text = node.attrib.get("text", "")
                if (
                    n_id == target_tag
                    or n_id.endswith(f":id/{target_tag}")
                    or n_id.endswith(f"/{target_tag}")
                    or n_desc == target_tag
                    or n_text == target_tag
                ):
                    bounds_str = node.attrib.get("bounds", "")
                    if bounds_str:
                        bounds = self.parse_bounds(bounds_str)
                        if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                            return bounds

        # Pass 2: Exact text or content_desc
        for node in root.iter("node"):
            n_text = node.attrib.get("text", "").strip()
            n_desc = node.attrib.get("content-desc", "").strip()
            if text and (n_text.lower() == text.lower() or n_desc.lower() == text.lower()):
                bounds_str = node.attrib.get("bounds", "")
                if bounds_str:
                    bounds = self.parse_bounds(bounds_str)
                    if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                        return bounds
            if content_desc and n_desc.lower() == content_desc.lower():
                bounds_str = node.attrib.get("bounds", "")
                if bounds_str:
                    bounds = self.parse_bounds(bounds_str)
                    if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                        return bounds

        # Pass 3: Substring text or content_desc
        # When test_tag is explicitly provided, do NOT fall through to Pass 3 substring matching
        # unless allow_substring is explicitly set to True.
        should_allow_substring = allow_substring if allow_substring is not None else (test_tag is None and test_tag_prefix is None)
        if should_allow_substring:
            for node in root.iter("node"):
                n_text = node.attrib.get("text", "")
                n_desc = node.attrib.get("content-desc", "")
                if text and (text.lower() in n_text.lower() or text.lower() in n_desc.lower()):
                    bounds_str = node.attrib.get("bounds", "")
                    if bounds_str:
                        bounds = self.parse_bounds(bounds_str)
                        if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                            return bounds
                if content_desc and content_desc.lower() in n_desc.lower():
                    bounds_str = node.attrib.get("bounds", "")
                    if bounds_str:
                        bounds = self.parse_bounds(bounds_str)
                        if bounds and (bounds[2] > bounds[0]) and (bounds[3] > bounds[1]):
                            return bounds

        return None

    def get_group_epoch_and_tx(self) -> Optional[Tuple[int, int]]:
        """Parses active group chat Epoch and TX counters from the ChatScreen header."""
        if self.dry_run:
            return (1, 0)
        self.invalidate_ui_cache()
        root = self.dump_ui()
        if root is None:
            return None
        for node in root.iter("node"):
            n_text = node.attrib.get("text", "")
            m = re.search(r"Epoch\s+(\d+)\s*[^\d]+TX:\s*(\d+)", n_text)
            if m:
                return int(m.group(1)), int(m.group(2))
        return None

    def click_element(
        self,
        text: Optional[str] = None,
        content_desc: Optional[str] = None,
        resource_id: Optional[str] = None,
        test_tag: Optional[str] = None,
        fallback_ratio: Optional[Tuple[float, float]] = None,
        auto_scroll: bool = True,
        capture_on_fail: bool = True,
        allow_substring: Optional[bool] = None,
        test_tag_prefix: Optional[str] = None,
        test_tag_suffix: Optional[str] = None
    ) -> bool:
        """Locate a UI element by tag, text, or description and tap its center."""
        if not self.allow_manual_sync and test_tag in {"chat_sync_chip", "contact_list_sync_chip"}:
            return False
        desc = (
            f"{test_tag_prefix or ''}*{test_tag_suffix or ''}" if (test_tag_prefix or test_tag_suffix)
            else (test_tag or text or content_desc or resource_id or "element")
        )
        if self.dry_run:
            print(f"[{self.name} DRY-RUN] click_element '{desc}' -> simulated click", flush=True)
            return True
        bounds = self.find_node(
            text=text,
            content_desc=content_desc,
            resource_id=resource_id,
            test_tag=test_tag,
            allow_substring=allow_substring,
            test_tag_prefix=test_tag_prefix,
            test_tag_suffix=test_tag_suffix
        )
        if not bounds:
            # Ensure app focus was not lost to launcher or system dialogs
            self.ensure_app_foreground()
            bounds = self.find_node(
                text=text,
                content_desc=content_desc,
                resource_id=resource_id,
                test_tag=test_tag,
                allow_substring=allow_substring,
                test_tag_prefix=test_tag_prefix,
                test_tag_suffix=test_tag_suffix
            )

        if bounds and auto_scroll:
            x1, y1, x2, y2 = bounds
            if y1 >= self.screen_height - 120 or y2 <= 120:
                print(f"[{self.name}] '{desc}' bounds {bounds} near screen edge. Adjusting scroll...", flush=True)
                if y1 >= self.screen_height - 120:
                    self.scroll_down()
                else:
                    self.scroll_up()
                bounds = self.find_node(
                    text=text,
                    content_desc=content_desc,
                    resource_id=resource_id,
                    test_tag=test_tag,
                    allow_substring=allow_substring,
                    test_tag_prefix=test_tag_prefix,
                    test_tag_suffix=test_tag_suffix
                )

        if not bounds and auto_scroll:
            self.scroll_down()
            bounds = self.find_node(
                text=text,
                content_desc=content_desc,
                resource_id=resource_id,
                test_tag=test_tag,
                allow_substring=allow_substring,
                test_tag_prefix=test_tag_prefix,
                test_tag_suffix=test_tag_suffix
            )
            if not bounds:
                self.scroll_up()

        if bounds:
            x1, y1, x2, y2 = bounds
            cx = (x1 + x2) // 2
            cy = (y1 + y2) // 2
            print(f"[{self.name}] Located '{desc}' at bounds {bounds} -> center ({cx}, {cy})", flush=True)
            self.tap(cx, cy)
            return True
        elif fallback_ratio:
            rx, ry = fallback_ratio
            print(f"[{self.name}] '{desc}' not found in XML. Tapping fallback ratio ({rx}, {ry})", flush=True)
            self.tap_ratio(rx, ry)
            return True
        else:
            print(f"[{self.name}] Failed to locate element: {desc}", flush=True)
            if capture_on_fail:
                safe_desc = re.sub(r'[^a-zA-Z0-9_]', '_', desc)[:24]
                self.screencap(f"failure_click_{safe_desc}")
            return False

    def wait_for_element(
        self,
        text: Optional[str] = None,
        content_desc: Optional[str] = None,
        resource_id: Optional[str] = None,
        test_tag: Optional[str] = None,
        timeout: int = 30,
        sync_chip_tag: Optional[str] = None,
        allow_substring: Optional[bool] = None,
        on_tick: Optional[Callable[[], None]] = None,
        test_tag_prefix: Optional[str] = None,
        test_tag_suffix: Optional[str] = None
    ) -> bool:
        """Poll the UI hierarchy until a matching element appears or timeout expires."""
        if not self.allow_manual_sync:
            sync_chip_tag = None
        scale = 1.6 if getattr(self, "nodes_count", 2) >= 4 else (1.3 if getattr(self, "nodes_count", 2) == 3 else 1.0)
        effective_timeout = int(timeout * scale)
        desc = (
            f"{test_tag_prefix or ''}*{test_tag_suffix or ''}" if (test_tag_prefix or test_tag_suffix)
            else (test_tag or text or content_desc or resource_id or "element")
        )
        if self.dry_run:
            print(f"[{self.name} DRY-RUN] wait_for_element '{desc}' -> simulated found", flush=True)
            return True
        start = time.time()
        print(f"[{self.name}] Waiting for element '{desc}' (timeout={effective_timeout}s)...", flush=True)
        last_sync_time = start
        last_on_tick_time = start
        last_scroll_time = start
        last_fg_time = start
        sync_cadence = 18.0 if self.real_dht else 12.0
        while time.time() - start < effective_timeout:
            bounds = self.find_node(
                text=text,
                content_desc=content_desc,
                resource_id=resource_id,
                test_tag=test_tag,
                allow_substring=allow_substring,
                test_tag_prefix=test_tag_prefix,
                test_tag_suffix=test_tag_suffix
            )
            if bounds:
                print(f"[{self.name}] Found '{desc}'!", flush=True)
                return True

            elapsed = time.time()
            # If soft keyboard is open, dismiss it to reveal messages below viewport
            if self.is_keyboard_open():
                self.close_keyboard()

            # If waiting in chat, periodically scroll down in case message arrived below fold
            if (elapsed - last_scroll_time) >= 12.0:
                self.scroll_down()
                last_scroll_time = time.time()

            # If sync_chip_tag is specified, tap it periodically to trigger immediate DHT polling
            if sync_chip_tag and (time.time() - last_sync_time) >= sync_cadence:
                print(f"[{self.name}] Triggering {sync_chip_tag} while waiting for '{desc}'...", flush=True)
                self.click_element(test_tag=sync_chip_tag, auto_scroll=False, capture_on_fail=False)
                last_sync_time = time.time()

            if on_tick and (time.time() - last_on_tick_time) >= sync_cadence:
                try:
                    on_tick()
                    last_on_tick_time = time.time()
                except Exception:
                    pass

            # Periodically ensure app focus
            if (elapsed - last_fg_time) >= 10.0:
                self.ensure_app_foreground()
                last_fg_time = time.time()

            self.sleep(1.5)

        # Before giving up, close keyboard and scroll down for a final check
        if self.is_keyboard_open():
            self.close_keyboard()
        self.scroll_down()
        final_bounds = self.find_node(
            text=text,
            content_desc=content_desc,
            resource_id=resource_id,
            test_tag=test_tag,
            allow_substring=allow_substring,
            test_tag_prefix=test_tag_prefix,
            test_tag_suffix=test_tag_suffix
        )
        if final_bounds:
            print(f"[{self.name}] Found '{desc}' on final scroll check!", flush=True)
            return True

        print(f"[{self.name}] Timeout waiting for '{desc}'", flush=True)
        safe_desc = re.sub(r'[^a-zA-Z0-9_]', '_', desc)[:24]
        self.screencap(f"failure_timeout_{safe_desc}")
        return False

    def trigger_sync(self) -> bool:
        """Taps the appropriate sync chip (chat_sync_chip or contact_list_sync_chip) based on visible screen."""
        if not self.allow_manual_sync:
            return False
        if self.dry_run:
            return True
        if self.find_node(test_tag="chat_sync_chip"):
            return self.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
        elif self.find_node(test_tag="contact_list_sync_chip"):
            return self.click_element(test_tag="contact_list_sync_chip", capture_on_fail=False, auto_scroll=False)
        return False

    def wait_for_contact_list_ready(self, timeout: float = 25.0) -> bool:
        """Waits for ContactListScreen to be fully rendered and ready without destructive scrolling."""
        if self.dry_run:
            return True
        start = time.time()
        print(f"[{self.name}] Waiting for ContactListScreen readiness (timeout={timeout}s)...", flush=True)
        while time.time() - start < timeout:
            if self.is_on_contact_list():
                if (
                    self.find_node(test_tag="new_chat_fab")
                    or self.find_node(test_tag="contact_list_diagnostics_button")
                    or self.find_node(test_tag="contact_list_sync_chip")
                ):
                    print(f"[{self.name}] ContactListScreen is ready.", flush=True)
                    return True
            self.sleep(1.0)
        print(f"[{self.name}] ContactListScreen readiness timeout.", flush=True)
        return False

    def wait_for_dht_peers(self, min_peers: int = 4, timeout: float = 20.0) -> int:
        """Waits for the DHT status badge on ContactListScreen to report at least min_peers."""
        if self.dry_run:
            return min_peers
        start = time.time()
        max_seen = 0
        print(f"[{self.name}] Waiting for >= {min_peers} DHT peers (timeout={timeout}s)...", flush=True)
        while time.time() - start < timeout:
            self.invalidate_ui_cache()
            root = self.dump_ui()
            if root is not None:
                for node in root.iter("node"):
                    n_text = node.attrib.get("text", "")
                    m = re.search(r"DHT:\s*(\d+)\s+Peers", n_text)
                    if m:
                        count = int(m.group(1))
                        if count > max_seen:
                            max_seen = count
                        if count >= min_peers:
                            print(f"[{self.name}] DHT peers ready: {count}", flush=True)
                            return count
            self.sleep(1.5)
        print(f"[{self.name}] DHT peer warmup finished with {max_seen} peers.", flush=True)
        return max_seen

    def is_on_contact_list(self) -> bool:
        """Determines if the device is currently displaying ContactListScreen."""
        contact_tags = [
            "contact_list_sync_chip",
            "contact_list_diagnostics_button",
            "contact_list_settings_button",
            "new_chat_fab",
            "join_chat_fab",
            "new_group_fab",
            "contact_list_add_button",
            "contact_list_group_button",
        ]
        for tag in contact_tags:
            if self.find_node(test_tag=tag):
                return True
        if (
            self.find_node(text="New Chat")
            or self.find_node(text="Scan & Join")
            or self.find_node(text="New Group")
        ):
            return True
        return False

    def is_on_chat_screen(self) -> bool:
        """Return True if the device is currently displaying the chat conversation screen."""
        return bool(self.find_node(test_tag="chat_message_input") or self.find_node(test_tag="chat_back_button"))

    def is_on_handshake_screen(self) -> bool:
        """Return True if the device is currently displaying the handshake pairing screen."""
        return bool(
            self.find_node(test_tag="handshake_back_button")
            or self.find_node(test_tag="handshake_alice_tab")
            or self.find_node(test_tag="handshake_bob_tab")
            or self.find_node(test_tag="handshake_alice_name_input")
            or self.find_node(test_tag="handshake_bob_name_input")
        )

    def is_on_diagnostics_screen(self) -> bool:
        """Return True if the device is currently displaying the diagnostics screen."""
        return bool(self.find_node(test_tag="diagnostics_back_button"))

    def navigate_to_contact_list(self, max_attempts: int = 3) -> bool:
        """
        Safely returns the device to ContactListScreen without calling keyevent 4
        when already on ContactListScreen (which would close MainActivity).
        Prefers explicit semantic back buttons (chat_back_button, handshake_back_button,
        diagnostics_back_button) with capture_on_fail=False.
        """
        if self.dry_run:
            return True

        if not self.is_app_in_foreground():
            print(f"[{self.name}] App not in foreground before navigation. Restoring...", flush=True)
            self.ensure_app_foreground()
            self.sleep(1.0)

        for attempt in range(max_attempts):
            if self.is_on_contact_list():
                print(f"[{self.name}] Already on ContactListScreen.", flush=True)
                return True

            # Dismiss open modal dialogs first (CreatePollDialog blocks TopAppBar navigation)
            if self.find_node(test_tag="poll_create_dismiss_button"):
                print(f"[{self.name}] Dismissing CreatePollDialog via poll_create_dismiss_button", flush=True)
                self.click_element(test_tag="poll_create_dismiss_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            if self.find_node(test_tag="chat_voice_cancel_button"):
                print(f"[{self.name}] Cancelling active voice HUD via chat_voice_cancel_button", flush=True)
                self.click_element(test_tag="chat_voice_cancel_button", capture_on_fail=False)
                self.sleep(0.6)
                continue

            # Check explicit screen back buttons first
            if self.find_node(test_tag="chat_back_button"):
                print(f"[{self.name}] Navigating back from ChatScreen via chat_back_button", flush=True)
                self.click_element(test_tag="chat_back_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            if self.find_node(test_tag="handshake_back_button"):
                print(f"[{self.name}] Navigating back from HandshakeScreen via handshake_back_button", flush=True)
                self.click_element(test_tag="handshake_back_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            if self.find_node(test_tag="diagnostics_back_button"):
                print(f"[{self.name}] Navigating back from DiagnosticsScreen via diagnostics_back_button", flush=True)
                self.click_element(test_tag="diagnostics_back_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            # Dismiss create group dialog if open
            if self.find_node(test_tag="create_group_cancel_button"):
                print(f"[{self.name}] Dismissing create group dialog via create_group_cancel_button", flush=True)
                self.click_element(test_tag="create_group_cancel_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            # Dismiss SAS dialog if open without confirm/unconfirm
            if self.find_node(test_tag="sas_dialog_close_button"):
                print(f"[{self.name}] Dismissing SAS dialog via sas_dialog_close_button", flush=True)
                self.click_element(test_tag="sas_dialog_close_button", capture_on_fail=False)
                self.sleep(0.8)
                continue

            # Only fallback to keyevent 4 if strictly on a child screen and NOT on ContactListScreen
            if self.is_on_child_screen() and not self.is_on_contact_list():
                print(f"[{self.name}] On child screen without explicit back button; sending 1x keyevent 4", flush=True)
                self.back()
                self.sleep(0.8)
                if not self.is_app_in_foreground():
                    print(f"[{self.name}] Fallback keyevent 4 dropped app out of foreground. Restoring MainActivity...", flush=True)
                    self.ensure_app_foreground()
                    self.sleep(1.0)
                    break
            else:
                if not self.is_app_in_foreground():
                    self.ensure_app_foreground()
                    self.sleep(1.0)
                else:
                    self.sleep(0.5)

        is_on_cl = self.is_on_contact_list()
        if not is_on_cl:
            self.ensure_app_foreground()
            self.sleep(1.0)
            is_on_cl = self.is_on_contact_list()
        return is_on_cl

    def push_file(self, local_path: Path, remote_path: str):
        """Push a local file onto the Android device at the specified remote path."""
        print(f"[{self.name}] Pushing {local_path.name} -> {remote_path}", flush=True)
        self.checked("push", str(local_path), remote_path)

    def broadcast_media_scan(self, file_path: str):
        """Trigger Android MediaStore indexing for a pushed media file path."""
        print(f"[{self.name}] Indexing and broadcasting media scan for {file_path}", flush=True)
        # Android 13 may stall background broadcasts for minutes. The picker is the
        # readiness check, so do not wait here for all background receivers to finish.
        command = f"am broadcast --receiver-foreground -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{file_path}"
        self.shell(command, timeout=5)

    def refresh_documents_picker_cache(self):
        """Force-stop DocumentsUI before opening the picker so ProvidersCache reloads fresh roots."""
        self.shell(
            "am force-stop com.android.documentsui 2>/dev/null; "
            "am force-stop com.google.android.documentsui 2>/dev/null || true"
        )

    def _find_gallery_image_node(
        self, filename: str, root: Optional[ET.Element] = None
    ) -> Optional[Tuple[int, int, int, int]]:
        """Prefer the staged filename over anonymous picker tiles and avoid preview buttons."""
        if root is None:
            root = self.dump_ui()
        if root is None:
            return None

        thumbnail_ids = ("icon_thumb", "icon_thumbnail", "thumbnail", "icon_mime_lg", "icon_mime_sm")
        photo_tile = None
        unnamed_tiles = []
        preview_rows = []
        matching_preview = None
        truncated_title = None
        other_file_visible = False
        for node in root.iter("node"):
            package = node.get("package", "")
            if package not in DOCUMENTS_UI_PACKAGES and package not in PHOTO_PICKER_PACKAGES:
                continue
            resource = node.get("resource-id", "").split("/")[-1]
            if node.get("enabled") == "false":
                continue
            bounds = self.parse_bounds(node.get("bounds", ""))
            if not bounds or bounds[2] <= bounds[0] or bounds[3] <= bounds[1]:
                continue

            title = node.get("text", "").strip()
            description = node.get("content-desc", "").strip()
            if resource == "preview_icon":
                # Some compressed list rows expose only a right-side preview action.
                # Select the row immediately to its left, never the action itself.
                left, top, _, bottom = bounds
                if left >= 200:
                    row = (max(0, left - 360), top, left - 24, bottom)
                    if description.endswith(" " + filename):
                        matching_preview = row
                    elif description in ("", "Preview"):
                        preview_rows.append(row)
                    else:
                        other_file_visible = True
                continue

            # API 29 grid cells have no ID and expose "filename, size, time".
            if title == filename or description.partition(",")[0].strip() == filename:
                return bounds

            width, height = bounds[2] - bounds[0], bounds[3] - bounds[1]
            if package in DOCUMENTS_UI_PACKAGES:
                if title.endswith("…") and filename.startswith(title[:-1]):
                    truncated_title = bounds
                elif ".png" in (title + description).lower() or (resource == "title" and title):
                    other_file_visible = True
                elif resource in (*thumbnail_ids, "item_root") and 80 <= height < self.screen_height * 0.55:
                    unnamed_tiles.append(bounds)
            elif photo_tile is None and ".png" not in (title + description).lower():
                # PhotoPicker may expose only a capture date or an unlabeled image.
                if resource in thumbnail_ids or (
                    description.lower().startswith(("photo taken", "image taken")) and min(width, height) >= 80
                ) or (
                    not title and not description and node.get("class") == "android.widget.ImageView"
                    and node.get("clickable") == "true" and min(width, height) >= 160
                    and width < self.screen_width * 0.9 and height < self.screen_height * 0.6
                ):
                    photo_tile = bounds

        if matching_preview and truncated_title:
            if truncated_title[1] < matching_preview[3] and truncated_title[3] > matching_preview[1]:
                return truncated_title
        if not other_file_visible and len(unnamed_tiles) == 1:
            return unnamed_tiles[0]
        if matching_preview:
            return matching_preview
        if not other_file_visible and not unnamed_tiles and len(preview_rows) == 1:
            return preview_rows[0]
        return photo_tile

    @staticmethod
    def _gallery_navigation_target(root: ET.Element) -> Optional[Tuple[str, ET.Element]]:
        """Route an empty PhotoPicker through Browse, then open the Downloads root in DocumentsUI."""
        for node in root.iter("node"):
            if node.get("package") in PHOTO_PICKER_PACKAGES:
                if node.get("text", "").rstrip(".…") == "Browse":
                    return "Browse", node
                if node.get("content-desc") == "More options":
                    return "More options", node
            elif node.get("package") in DOCUMENTS_UI_PACKAGES:
                if node.get("resource-id", "").endswith("/roots_list"):
                    for item in node.iter("node"):
                        if item.get("text") == "Downloads":
                            return "Downloads", item
                if node.get("content-desc") in ("Show roots", "Open navigation drawer"):
                    return "Show roots", node
        return None

    def _wait_for_gallery_image(self, filename: str, timeout: float) -> Optional[Tuple[int, int, int, int]]:
        """Wait for the staged image, navigating each picker control at most once."""
        deadline = time.monotonic() + timeout
        tapped = set()
        while time.monotonic() < deadline:
            self.invalidate_ui_cache()
            root = self.dump_ui()
            if root is not None:
                bounds = self._find_gallery_image_node(filename, root)
                if bounds:
                    return bounds
                target = self._gallery_navigation_target(root)
                if target and target[0] not in tapped:
                    action, node = target
                    bounds = self.parse_bounds(node.get("bounds", ""))
                    if bounds and bounds[2] > bounds[0] and bounds[3] > bounds[1]:
                        print(f"[{self.name}] Image picker: {action}", flush=True)
                        self.tap((bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2)
                        tapped.add(action)
            self.sleep(0.5)
        return None

    def _dismiss_external_picker(self, package: str = "org.pqchat.dht"):
        """Presses Back until any modal system PhotoPicker/DocumentsUI overlay closes back to the app."""
        if self.dry_run:
            return
        for _ in range(3):
            if self.is_app_in_foreground(package):
                return
            self.back()
            self.sleep(0.5)
            self.invalidate_ui_cache()
        self.ensure_app_foreground(package)

    def scan_pairing_image(self, image_path: Path) -> bool:
        """Pass an image to the app's Android QR gallery decoder and remove the staged image."""
        filename = f"pqchat-e2e-{uuid.uuid4().hex}.png"
        remote_path = f"/sdcard/Pictures/{filename}"
        download_path = f"/sdcard/Download/{filename}"
        try:
            self.checked("shell", "mkdir -p /sdcard/Pictures /sdcard/Download")
            self.push_file(image_path, remote_path)
            self.push_file(image_path, download_path)
            self.broadcast_media_scan(remote_path)
            self.broadcast_media_scan(download_path)
            self.refresh_documents_picker_cache()
            self.sleep(1.0)
            if not self.click_element(test_tag="handshake_gallery_button", text="Scan QR"):
                return False

            thumbnail = self._wait_for_gallery_image(filename, timeout=18)
            if not thumbnail:
                print(f"[{self.name}] Staged QR image not found in the Android picker", flush=True)
                return False

            left, top, right, bottom = thumbnail
            self.tap((left + right) // 2, (top + bottom) // 2)
            self.sleep(0.6)
            if not self.is_app_in_foreground("org.pqchat.dht"):
                root = self.dump_ui()
                if root is not None:
                    for node in root.iter("node"):
                        if node.attrib.get("package", "") == "org.pqchat.dht":
                            continue
                        btn_text = (node.attrib.get("text") or "").strip()
                        if btn_text in ("Add", "Done", "Select", "Open") or btn_text.startswith("Add ("):
                            confirm_bounds = self.parse_bounds(node.attrib.get("bounds", ""))
                            if confirm_bounds:
                                self.tap(
                                    (confirm_bounds[0] + confirm_bounds[2]) // 2,
                                    (confirm_bounds[1] + confirm_bounds[3]) // 2,
                                )
                                break
            return self.wait_for_element(text="Valid Hybrid Handshake", timeout=15)
        finally:
            self._dismiss_external_picker()
            self.shell(f"rm -f {remote_path}")
            self.shell(f"rm -f {download_path}")
            self.broadcast_media_scan(remote_path)
            self.broadcast_media_scan(download_path)

    def clear_data(self, package: str = "org.pqchat.dht"):
        """Clear all application data and preferences for the specified Android package."""
        print(f"[{self.name}] Clearing data for {package}", flush=True)
        self.shell(f"pm clear {package}")

    def grant_app_permissions(self, package: str = "org.pqchat.dht"):
        """Grants runtime permissions (CAMERA, RECORD_AUDIO, storage, notifications) and whitelists Doze."""
        permissions = [
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.POST_NOTIFICATIONS",
        ]
        for perm in permissions:
            self.shell(f"pm grant {package} {perm}")
        self.shell(f"dumpsys deviceidle whitelist +{package}")
        self.shell(f"appops set {package} POST_NOTIFICATION allow")

    def start_app(self, package: str = "org.pqchat.dht", activity: str = ".ui.MainActivity"):
        """Launch the Android application activity with E2E intent flags and clear the UI cache."""
        dht_desc = "real BitTorrent DHT" if self.real_dht else "local DHT cluster 10.0.2.2:30000"
        flags = self.get_app_start_flags()
        print(f"[{self.name}] Starting {package}/{activity} with {dht_desc} (flags: {flags})", flush=True)
        self.shell(f"am start -W -n {package}/{activity} {flags}")
        self.invalidate_ui_cache()


def navigate_to_contact_list(node: AdbDevice) -> bool:
    """Helper to return an AdbDevice to ContactListScreen safely."""
    return node.navigate_to_contact_list()


class MultiEmulatorOrchestrator:
    """Orchestrates multi-party PQC Handshake and Group Conversations across 2, 3, or 4 nodes."""

    def __init__(self, args: argparse.Namespace):
        """Initialize emulator device controllers, DHT cluster manager, and report state."""
        #: Parsed CLI arguments controlling the orchestration run.
        self.args = args
        #: Root output directory for reports, logs, and screenshots.
        self.output_dir = Path(args.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        #: File path for the generated Markdown E2E test report.
        self.report_path = self.output_dir / "report.md"
        #: Pairing audit tracker ensuring no pairing secrets leak into artifacts.
        self.pairing_audit = PairingAudit()
        #: Marker file created when the pairing audit passes.
        self.audit_marker = self.output_dir / AUDIT_MARKER
        self.audit_marker.unlink(missing_ok=True)
        #: Number of participating emulator nodes (2, 3, or 4).
        self.nodes_count = args.nodes
        #: Whether the orchestrator runs in simulated dry-run mode.
        self.dry_run = getattr(args, "dry_run", False)

        real_dht = getattr(args, "real_dht", False)
        fast_mode = getattr(args, "e2e_fast_mode", True)
        skip_debloat = getattr(args, "skip_debloat", False)

        #: Primary initiator emulator device controller (Alice).
        self.alice = AdbDevice(args.alice, "Alice", self.output_dir, args.dry_run, real_dht=real_dht, fast_mode=fast_mode, skip_debloat=skip_debloat, nodes_count=self.nodes_count)
        #: Second participant emulator device controller (Bob).
        self.bob = AdbDevice(args.bob, "Bob", self.output_dir, args.dry_run, real_dht=real_dht, fast_mode=fast_mode, skip_debloat=skip_debloat, nodes_count=self.nodes_count)
        #: Optional third participant emulator device controller (Charlie).
        self.charlie = AdbDevice(args.charlie, "Charlie", self.output_dir, args.dry_run, real_dht=real_dht, fast_mode=fast_mode, skip_debloat=skip_debloat, nodes_count=self.nodes_count) if self.nodes_count >= 3 else None
        #: Optional fourth participant emulator device controller (Dave).
        self.dave = AdbDevice(args.dave, "Dave", self.output_dir, args.dry_run, real_dht=real_dht, fast_mode=fast_mode, skip_debloat=skip_debloat, nodes_count=self.nodes_count) if self.nodes_count >= 4 else None

        #: Ordered list of active AdbDevice instances in this run.
        self.active_devices = [self.alice, self.bob]
        if self.charlie:
            self.active_devices.append(self.charlie)
        if self.dave:
            self.active_devices.append(self.dave)

        for dev in self.active_devices:
            dev.nodes_count = self.nodes_count
            dev.allow_manual_sync = not getattr(args, "no_manual_sync", False)

        byzantine_profile = getattr(args, "byzantine_profile", "none")
        byzantine_fraction = float(getattr(args, "byzantine_fraction", 0.0))
        churn_interval = float(getattr(args, "churn_interval_seconds", 0.0))
        churn_fraction = float(getattr(args, "churn_fraction", 0.0))
        need_control = getattr(args, "blind_republish", False) or (byzantine_profile != "none")

        #: Manager for the local simulated UDP DHT cluster.
        self.dht_cluster = LocalDhtClusterManager(
            base_port=30000,
            num_nodes=20,
            output_dir=self.output_dir,
            dry_run=args.dry_run,
            enabled=not real_dht,
            control_port=30099 if need_control else 0,
            byzantine_profile=byzantine_profile,
            byzantine_fraction=byzantine_fraction,
            churn_interval_seconds=churn_interval,
            churn_fraction=churn_fraction,
        )
        #: Digests of the installed base APK keyed by independent emulator serial.
        self.installed_hashes: Dict[str, str] = {}
        #: Chronological list of recorded test step result dictionaries.
        self.report_entries: List[Dict[str, str]] = []
        #: Directory storing redacted thesis UI screenshots.
        self.thesis_screenshots_dir = self.output_dir / "thesis_screenshots"
        #: Mapping of thesis screenshot filenames to relative paths.
        self.thesis_screenshots: Dict[str, str] = {}

    def should_capture_thesis_screenshots(self) -> bool:
        """Return True if thesis UI screenshots should be captured for this run."""
        return bool(getattr(self.args, "capture_thesis_screenshots", True)) and not getattr(self.args, "network_profile", None)

    def record_thesis_screenshot(
        self,
        device: AdbDevice,
        filename: str,
        redact_test_tag: Optional[str] = None,
    ) -> Optional[Path]:
        """Capture and register a thesis screenshot if enabled for the current run."""
        if not self.should_capture_thesis_screenshots():
            return None
        self.thesis_screenshots.pop(filename, None)
        path = device.capture_thesis_screenshot(
            filename=filename,
            dest_dir=self.thesis_screenshots_dir,
            redact_test_tag=redact_test_tag,
        )
        if path is not None:
            self.thesis_screenshots[filename] = path.relative_to(self.output_dir).as_posix()
        return path

    def sleep(self, seconds: float):
        """Pause orchestration for the given duration unless running in dry-run mode."""
        if not self.args.dry_run:
            time.sleep(seconds)

    def log_step(self, step_name: str, status: str, details: str, screenshot: Optional[Path] = None):
        """Record a test step outcome, capturing failure screenshots if needed."""
        if status == "FAIL" and not screenshot:
            try:
                for dev in self.active_devices:
                    safe_step = re.sub(r'[^a-zA-Z0-9_]', '_', step_name.lower())[:24]
                    sc = dev.screencap(f"failure_{safe_step}_{dev.name.lower()}")
                    if sc and not screenshot:
                        screenshot = sc
            except Exception:
                pass
        entry = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "step": step_name,
            "status": status,
            "details": details,
            "screenshot": screenshot.name if screenshot else ""
        }
        self.report_entries.append(entry)
        symbol = "[PASS]" if status == "PASS" else ("[WARN]" if status == "WARN" else "[FAIL]")
        print(f"\n{symbol} [{entry['time']}] {step_name}: {status} - {details}\n", flush=True)

    def assert_true(self, condition: bool, step_name: str, details: str, device: Optional[AdbDevice] = None) -> bool:
        """Record PASS or FAIL for a boolean assertion and capture a failure screenshot on error."""
        if not condition:
            sc = None
            if device:
                safe_step = re.sub(r'[^a-zA-Z0-9_]', '_', step_name.lower())[:24]
                sc = device.screencap(f"assert_fail_{safe_step}")
            self.log_step(step_name, "FAIL", f"Assertion failed: {details}", sc)
            return False
        self.log_step(step_name, "PASS", details)
        return True

    def sync_if_allowed(self, device: AdbDevice, auto_scroll: bool = True) -> bool:
        """Triggers manual Sync chip only when --no-manual-sync is not set."""
        if getattr(self.args, "no_manual_sync", False):
            return False
        return device.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=auto_scroll)

    def get_required_assertions(self) -> List[str]:
        """Returns the list of mandatory assertions that must PASS for this E2E profile."""
        if getattr(self.args, "blind_republish", False):
            return BLIND_REPUBLISH_ASSERTIONS
        if getattr(self.args, "transport_faults", False):
            return TRANSPORT_FAULT_ASSERTIONS
        if getattr(self.args, "network_profile", None):
            return ["SAS 8-Digit Match (alice_bob)", "Network chaos"]
        live_phase = getattr(self.args, "live_phase", "all")
        if live_phase in PHASE_NODES:
            required = release_steps(live_phase)
        else:
            required = [
                "SAS 8-Digit Match (alice_bob)",
                "Alice -> Bob Direct Message",
            ]
            if getattr(self.args, "verify_cover_ack", True):
                required.append("Sender Cover-ACK State")
            if live_phase == "all" and getattr(self.args, "full", False) and not self.args.basic:
                required.append("Duress PIN & DecoyNotesScreen")
            if live_phase == "all" and self.nodes_count >= 3 and not self.args.basic:
                required.extend([
                    "Group Created by Alice",
                    "Group Emoji Reaction (0x07)",
                    "Group Location Pin (0x08)",
                    "Group Ephemeral Message (MAGIC_EPHEMERAL)",
                ])
                if self.nodes_count == 4:
                    required.extend(FOURTH_MEMBER_ASSERTIONS)
            if getattr(self.args, "verify_network_loss", False):
                required.append("Network Loss Recovery")
                if getattr(self.args, "verify_process_restart", False):
                    required.append("Offline process restart")
            if getattr(self.args, "verify_doze_delivery", False):
                required.append("Post-Doze Delivery")
        if getattr(self.args, "byzantine_profile", "none") != "none":
            required.append("Byzantine DHT Faults Bypassed")
        if getattr(self.args, "run_monkey_fuzz", False):
            required.append("Monkey UI Fuzz Clean")
        return required

    def evaluate_required_assertions(self) -> Tuple[bool, List[str]]:
        """Checks that every required assertion is present and has status PASS."""
        passed_steps = {e["step"] for e in self.report_entries if e["status"] == "PASS"}
        missing = [req for req in self.get_required_assertions() if req not in passed_steps]
        return (len(missing) == 0), missing

    def export_anonymized_screenshots(self) -> Dict[str, str]:
        """Copies captured step screenshots into anonymized_screenshots/ with metadata stripped."""
        anon_dir = self.output_dir / "anonymized_screenshots"
        anon_dir.mkdir(parents=True, exist_ok=True)
        exported = {}
        for entry in self.report_entries:
            sc_name = entry.get("screenshot")
            if not sc_name or sc_name in exported:
                continue
            src = self.output_dir / sc_name
            if not src.is_file():
                continue
            dst = anon_dir / f"step_{len(exported) + 1:03d}.png"
            dst.write_bytes(AdbDevice._strip_png_text_chunks(src.read_bytes()))
            exported[sc_name] = dst.relative_to(self.output_dir).as_posix()
        return exported

    def write_junit_xml(self, missing_required: List[str]) -> Path:
        """Writes standard JUnit XML report (junit-e2e.xml) for CI publishing."""
        junit_path = self.output_dir / "junit-e2e.xml"
        suite = ET.Element("testsuite")
        suite.set("name", f"PQChat.E2E.{self.nodes_count}Nodes")
        total_cases = len(self.report_entries) + len(missing_required)
        failures = sum(1 for e in self.report_entries if e["status"] == "FAIL") + len(missing_required)
        suite.set("tests", str(total_cases))
        suite.set("failures", str(failures))
        suite.set("errors", "0")

        for e in self.report_entries:
            tc_el = ET.SubElement(suite, "testcase")
            tc_el.set("classname", "org.pqchat.dht.e2e.MultiEmulatorOrchestrator")
            tc_el.set("name", e["step"])
            if e["status"] == "WARN":
                ET.SubElement(tc_el, "system-out").text = "Advisory warning"
            if self.dry_run:
                tc_el.set("simulation", "true")
            if e["status"] == "FAIL":
                fail_el = ET.SubElement(tc_el, "failure")
                fail_el.set("message", e["details"])
                fail_el.text = f"[{e['time']}] {e['step']}: {e['details']}"

        for req in missing_required:
            tc_el = ET.SubElement(suite, "testcase")
            tc_el.set("classname", "org.pqchat.dht.e2e.RequiredAssertions")
            tc_el.set("name", f"RequiredAssertion::{req}")
            fail_el = ET.SubElement(tc_el, "failure")
            fail_el.set("message", f"Missing required E2E assertion: {req}")
            fail_el.text = f"Mandatory assertion '{req}' did not complete with status PASS."

        tree = ET.ElementTree(suite)
        tree.write(junit_path, encoding="utf-8", xml_declaration=True)
        return junit_path

    def generate_report(self):
        """Write JUnit XML, anonymized screenshots, and the Markdown E2E test report."""
        _, missing_required = self.evaluate_required_assertions()
        self.write_junit_xml(missing_required)
        exported = self.export_anonymized_screenshots()
        report_text = f"# PQChat.DHT Multi-Emulator E2E Test Report ({self.nodes_count} Nodes)\n\n"
        report_text += f"- **Execution Timestamp:** {datetime.datetime.now().isoformat()}\n"
        report_text += f"- **Active Nodes Count:** {self.nodes_count}\n"
        report_text += f"- **Fast Mode:** `{getattr(self.args, 'e2e_fast_mode', True)}`\n"
        report_text += f"- **Manual Sync Allowed:** `{not getattr(self.args, 'no_manual_sync', False)}`\n"
        if missing_required:
            report_text += f"- **Missing Required Assertions (FAIL):** `{', '.join(missing_required)}`\n"
        for dev in self.active_devices:
            report_text += f"- **{dev.name} Serial:** `{dev.serial}`\n"
        report_text += "\n## Test Step Results\n\n"
        report_text += "| Time | Step | Status | Details | Screenshot |\n"
        report_text += "| :--- | :--- | :---: | :--- | :---: |\n"
        for e in self.report_entries:
            screenshot = exported.get(e["screenshot"])
            sc_md = f"[{Path(screenshot).name}]({screenshot})" if screenshot else "-"
            report_text += f"| {e['time']} | {e['step']} | {e['status']} | {e['details']} | {sc_md} |\n"

        passes = sum(1 for e in self.report_entries if e["status"] == "PASS")
        fails = sum(1 for e in self.report_entries if e["status"] == "FAIL") + len(missing_required)
        report_text += "\n\n## Summary\n\n"
        report_text += f"- **Total Steps:** {len(self.report_entries)}\n"
        report_text += f"- **Passed:** {passes}\n"
        report_text += f"- **Failed (incl. missing required assertions):** {fails}\n"
        if self.thesis_screenshots:
            report_text += f"- **Thesis UI Screenshots (`thesis_screenshots/`):** {', '.join(sorted(self.thesis_screenshots.keys()))}\n"
        report_text += "\n"

        with open(self.report_path, "w", encoding="utf-8") as f:
            f.write(report_text)

        summary_payload = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "live_phase": getattr(self.args, "live_phase", "all"),
            "nodes": self.nodes_count,
            "fast_mode": bool(getattr(self.args, "e2e_fast_mode", True)),
            "manual_sync_allowed": not bool(getattr(self.args, "no_manual_sync", False)),
            "total_steps": len(self.report_entries),
            "passed": passes,
            "failed": fails,
            "missing_required": list(missing_required),
            "overall_passed": fails == 0 and not missing_required,
            "passed_steps": [e["step"] for e in self.report_entries if e["status"] == "PASS"],
            "installed_sha256": self.installed_hashes,
            "commit": os.environ.get("GITHUB_SHA", ""),
            "real_dht": bool(getattr(self.args, "real_dht", False)) and not self.dry_run,
        }
        summary_path = self.output_dir / "e2e_summary.json"
        summary_path.write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")

    def audit_publication(self) -> bool:
        """Scan current device logs and immutable artifact snapshots before permitting upload."""
        if self.dry_run:
            return True
        logs = [dev.dump_logcat(f"{dev.name.lower()}_logcat") for dev in self.active_devices]
        all_logs_collected = None not in logs
        if not all_logs_collected:
            print("[Pairing audit] Could not collect logcat from every device", flush=True)
        try:
            if getattr(self.args, "emulator_logs_dir", None):
                for dev in self.active_devices:
                    port = dev.serial.removeprefix("emulator-")
                    source = Path(self.args.emulator_logs_dir) / f"emu_{port}.log"
                    shutil.copyfile(source, self.output_dir / f"{dev.name.lower()}_emulator.log")
            paths = [path for path in self.output_dir.rglob("*") if path.is_file()]
            if getattr(self.args, "network_profile", None):
                paths.append(Path("docs/measurements/network_chaos_results.csv"))
            leaks = self.pairing_audit.find_leaks(paths)
            for path in leaks:
                print(f"[Pairing audit] Found pairing data in {path}", flush=True)
            complete = self.pairing_audit.registered_invitations == self.pairing_audit.expected_invitations
            print(f"[Pairing audit] Scanned {len(paths)} files; {len(leaks)} with pairing data; "
                  f"{self.pairing_audit.registered_invitations}/"
                  f"{self.pairing_audit.expected_invitations} invitations recorded", flush=True)
            if leaks or not complete or not all_logs_collected:
                return False
            self.audit_marker.touch()
            return True
        except Exception as error:
            print(f"[Pairing audit] Could not finish ({type(error).__name__})", flush=True)
            return False

    def run(self) -> bool:
        """Execute the full orchestration lifecycle including cluster setup, phases, reporting, and audit."""
        print("=" * 70, flush=True)
        print(f"STARTING MULTI-EMULATOR E2E TEST ORCHESTRATION ({self.nodes_count} NODES)", flush=True)
        print("=" * 70, flush=True)

        scenario_passed = False
        try:
            self.dht_cluster.start()
            scenario_passed = self.run_scenario()
        except Exception as error:
            if str(error).startswith("Infrastructure:"):
                self.log_step("Infrastructure", "FAIL", str(error))
            else:
                self.log_step("FATAL_ERROR", "FAIL", f"Orchestration failed ({type(error).__name__})")
        finally:
            try:
                self.dht_cluster.stop()
                self.generate_report()
            finally:
                audit_passed = self.audit_publication()

        all_passed = scenario_passed and audit_passed
        print("=" * 70, flush=True)
        print(f"E2E ORCHESTRATION FINISHED: {'SUCCESS' if all_passed else 'FAILURE'}", flush=True)
        print(f"Detailed report generated at: {self.report_path}", flush=True)
        print("=" * 70, flush=True)
        return all_passed

    def run_scenario(self) -> bool:
        """Run the selected test phases before the common report and audit step."""
        if getattr(self.args, "blind_republish", False):
            try:
                self.run_blind_republish()
            except RuntimeError as error:
                self.log_step("Blind republish scenario", "FAIL", str(error))
                return False
            required, missing = self.evaluate_required_assertions()
            if missing:
                print(f"[Orchestrator] Missing required assertions: {missing}", flush=True)
            return required and all(entry["status"] in ("PASS", "WARN") for entry in self.report_entries)
        if getattr(self.args, "transport_faults", False):
            try:
                self.run_transport_faults()
            except RuntimeError as error:
                self.log_step("Transport fault scenario", "FAIL", str(error))
                return False
            required, _ = self.evaluate_required_assertions()
            return required
        if getattr(self.args, "network_profile", None):
            passed = self.run_network_chaos()
            required, _ = self.evaluate_required_assertions()
            return passed and required
        live_phase = getattr(self.args, "live_phase", "all")
        self._phase_0_init_and_health_check()
        if not self._phase_1_handshakes():
            print("[Orchestrator] Pairwise handshakes failed. Aborting further phases.", flush=True)
            return False

        if live_phase == "core":
            self._phase_2_direct_messaging_and_rekey()
        elif live_phase == "groups_media_privacy":
            if self.nodes_count >= 3:
                self._phase_3_create_group()
                self._phase_4_join_group_on_participants()
                self._phase_5_group_multi_turn_messaging()
                self._phase_5b_reactions_location_and_ephemeral()
                self._phase_6_group_polls()
                self._phase_7_group_voice_notes()
                self._phase_8_group_50_message_auto_rekey()
            self._phase_optional_diagnostics()
            self._phase_thesis_decoy_notes()
        elif live_phase == "background_audit":
            self._phase_network_loss_and_doze_recovery()
        else:
            self._phase_2_direct_messaging_and_rekey()
            if self.args.basic and self.nodes_count < 3:
                print("[Orchestrator] Basic two-node chat mode: skipping group phases.", flush=True)
            else:
                self._phase_3_create_group()
                self._phase_4_join_group_on_participants()
                self._phase_5_group_multi_turn_messaging()
                if not self.args.basic and self.nodes_count >= 3:
                    self._phase_5b_reactions_location_and_ephemeral()
                    self._phase_6_group_polls()
                    self._phase_7_group_voice_notes()
                    self._phase_8_group_50_message_auto_rekey()

            if getattr(self.args, "verify_network_loss", False) or getattr(self.args, "verify_doze_delivery", False):
                self._phase_network_loss_and_doze_recovery()

            if getattr(self.args, "full", False) and not self.args.basic:
                self._phase_optional_diagnostics()
                self._phase_thesis_decoy_notes()

        if getattr(self.args, "byzantine_profile", "none") != "none":
            self._verify_byzantine_cluster_activity()

        if getattr(self.args, "run_monkey_fuzz", False):
            self._phase_monkey_fuzz()

        required, missing = self.evaluate_required_assertions()
        if missing:
            print(f"[Orchestrator] Missing required assertions: {missing}", flush=True)
        return required and all(entry["status"] in ("PASS", "WARN") for entry in self.report_entries)

    def _verify_byzantine_cluster_activity(self):
        """Verify emulated Byzantine DHT nodes triggered adversarial faults while the app succeeded."""
        profile = getattr(self.args, "byzantine_profile", "none")
        if self.dry_run:
            self.log_step(
                "Byzantine DHT Faults Bypassed",
                "PASS",
                f"Dry-run: verified Byzantine profile '{profile}' resilience",
            )
            return
        status = self.dht_cluster.get_control_status()
        b_stats = status.get("byzantine_stats") or {}
        if not isinstance(b_stats, dict):
            b_stats = {}
        active_events = sum(
            int(b_stats.get(k, 0))
            for k in (
                "lying_storage_acks",
                "dropped_puts",
                "tampered_gets",
                "stale_replays",
                "blackhole_responses",
                "sybil_eclipse_responses",
                "restarts",
            )
        )
        if active_events > 0:
            self.log_step(
                "Byzantine DHT Faults Bypassed",
                "PASS",
                f"App bypassed {active_events} active Byzantine faults under profile '{profile}': {b_stats}",
            )
        else:
            self.log_step(
                "Byzantine DHT Faults Bypassed",
                "FAIL",
                f"Byzantine profile '{profile}' recorded zero adversarial events in cluster stats: {b_stats}",
            )

    def _phase_monkey_fuzz(self, event_count: int = 400):
        """Run controlled Android UI Monkey fuzzing on active emulators and check for crashes or ANRs."""
        print("\n--- PHASE: UI MONKEY FUZZING ---", flush=True)
        if self.dry_run:
            self.log_step(
                "Monkey UI Fuzz Clean",
                "PASS",
                f"Dry-run: simulated {event_count} Monkey UI events with 0 crashes/ANRs",
            )
            return
        crash_hits: List[str] = []
        for dev in self.active_devices[:2]:
            dev.dump_logcat(f"{dev.name.lower()}_pre_monkey_logcat")
            dev.shell("logcat -c")
            rc, out, err = dev.shell(
                f"monkey -p org.pqchat.dht --pct-syskeys 0 --pct-appswitch 0 --throttle 40 -s 2026 {event_count}",
                timeout=120,
            )
            log_dump = dev.checked("logcat", "-d", "-v", "brief")
            if "FATAL EXCEPTION" in log_dump or "ANR in org.pqchat.dht" in log_dump:
                crash_hits.append(f"{dev.name}(rc={rc})")
        if crash_hits:
            self.log_step(
                "Monkey UI Fuzz Clean",
                "FAIL",
                f"Crash/ANR detected during Monkey UI fuzzing on: {', '.join(crash_hits)}",
            )
        else:
            self.log_step(
                "Monkey UI Fuzz Clean",
                "PASS",
                f"Completed {event_count} Monkey UI events per device with zero crashes/ANRs",
            )

    def run_transport_faults(self):
        """Check each packet category across isolated UDP/TCP faults and verify UI delivery."""
        alice, bob = self.alice, self.bob
        ports = {alice: 31954, bob: 31956}
        dht_ports = f"{self.dht_cluster.base_port}:{self.dht_cluster.base_port + self.dht_cluster.num_nodes - 1}"
        if not self.dht_cluster.is_healthy():
            raise RuntimeError("The isolated DHT cluster is not answering KRPC")
        with ExitStack() as cleanup:
            for device, port in ports.items():
                device.checked("root")
                device.checked("wait-for-device")
                if device.checked("shell", "id", "-u").strip() != "0":
                    raise RuntimeError(f"{device.name}: port faults require a rootable emulator image")
                device.checked("shell", "settings", "put", "secure", "show_ime_with_hard_keyboard", "0")
                device.checked("forward", "--no-rebind", f"tcp:{port}", "tcp:19554")
                cleanup.callback(device.checked, "forward", "--remove", f"tcp:{port}")

            self._phase_0_init_and_health_check()
            for device in ports:
                cleanup.callback(device.checked, "shell", "am", "force-stop", "org.pqchat.dht")
                cleanup.callback(device.checked, "shell", "run-as", "org.pqchat.dht", "rm", "-f",
                                 "files/transport-e2e", "files/transport-e2e-node")
            for device, peer in ((alice, bob), (bob, alice)):
                peer_id = peer.checked("shell", "run-as", "org.pqchat.dht", "cat", "files/transport-e2e-node").strip()
                if not re.fullmatch(r"[a-f0-9]{40}", peer_id):
                    raise RuntimeError(f"{peer.name}: missing debug libp2p identity")
                device.start_transport_probe("--ei", "e2e_transport_peer_port", str(ports[peer]),
                                             "--es", "e2e_transport_peer_id", peer_id)
                if device.wait_for_dht_peers(min_peers=2, timeout=30) < 2:
                    raise RuntimeError(f"{device.name}: isolated DHT routing table did not warm up")

            start = bob.transport_checkpoint()
            with ExitStack() as fault:
                hits = None

                def cut_handshake_port():
                    nonlocal hits
                    if hits is None:
                        hits = bob.reject_transport_port(fault, "udp", dht_ports)

                if not self._phase_1_handshakes(before_encapsulate=cut_handshake_port) or hits is None:
                    raise RuntimeError("SAS pairing failed during the DHT port cut")
                self.require_direct_fallback(bob, start, "HANDSHAKE")
                self.require_fault_hits(hits, "handshake UDP")
            self.log_step("Handshake fallback to libp2p", "PASS", "Both peers confirmed SAS after the handshake write over TCP during the UDP cut")

            for device, peer_name in ((alice, "Bob"), (bob, "Alice")):
                if not device.click_element(test_tag=f"contact_item_{peer_name}", text=peer_name):
                    raise RuntimeError(f"{device.name}: could not open the paired conversation")
                if not device.wait_for_element(test_tag="chat_message_input", timeout=15):
                    raise RuntimeError(f"{device.name}: chat composer did not appear")
                device.start_transport_probe("--ez", "e2e_transport_reset", "true")

            alice_start, bob_start = alice.transport_checkpoint(), bob.transport_checkpoint()
            with ExitStack() as fault:
                hits = {}

                def cut_text_ports():
                    for device in (alice, bob):
                        hits[device] = device.reject_transport_port(fault, "udp", dht_ports)

                self.send_coordinate_text("E2E_port_cut_text", chaos=True, before_send=cut_text_ports)
                self.require_slot_fallback(alice, alice_start, "SMALL_TEXT", to_libp2p=True)
                self.require_direct_fallback(bob, bob_start, "COVER_AND_BACKGROUND")
                self.require_fault_hits(hits[alice], "text UDP")
                self.require_fault_hits(hits[bob], "cover ACK UDP")
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if (alice.find_node(text="DELIVERED", allow_substring=False)
                            or alice.find_node(test_tag_prefix="message_status_read_")):
                        break
                    self.sleep(0.5)
                else:
                    raise RuntimeError("Alice did not observe delivery of the text while DHT was cut")

            self.log_step("Text fallback to libp2p", "PASS", "Bob displayed the unique text after paired write attempts")
            self.log_step("Cover ACK fallback to libp2p", "PASS", "Bob used TCP for the ACK and Alice displayed a delivery confirmation")
            self.log_step("Coordinate touch chaos", "PASS", "Jittered taps and short swipes preserved the draft until its coordinate send")

            alice.start_transport_probe("--ez", "e2e_transport_reset", "true")
            start = alice.transport_checkpoint()
            with ExitStack() as fault:
                hits = alice.reject_transport_port(fault, "tcp", str(ports[bob]))
                self.send_fault_voice()
                self.require_slot_fallback(alice, start, "VOICE_NOTE_LPC10", to_libp2p=False)
                self.require_fault_hits(hits, "voice TCP")
                if not bob.wait_for_element(test_tag_prefix="voice_note_bubble_", timeout=75):
                    raise RuntimeError("Bob did not render the voice note from DHT")
            self.log_step("Voice fallback to DHT", "PASS", "The matching TCP batch failed, its segments reached DHT, and Bob rendered the note")

            start = alice.transport_checkpoint()
            with ExitStack() as fault:
                hits = None

                def cut_image_port():
                    nonlocal hits
                    hits = alice.reject_transport_port(fault, "tcp", str(ports[bob]))
                    alice.start_transport_probe("--ez", "e2e_transport_reset", "true")

                self.send_fault_image(314, before_send=cut_image_port)
                if hits is None:
                    raise RuntimeError("The image TCP fault was not installed")
                if not bob.wait_for_element(content_desc="PNG Attachment", timeout=180):
                    raise RuntimeError("Bob did not render the reassembled PNG")
                attempts = self.wait_for_transport_attempts(
                    alice, start, lambda attempts: len(image_fallback_chunks(attempts)) >= 2,
                    "Image delivery lacked an unchunked TCP failure followed by distinct DHT chunks",
                )
                chunks = image_fallback_chunks(attempts)
                self.require_fault_hits(hits, "image TCP")
            self.log_step("Image fallback to DHT chunks", "PASS", f"Bob decoded the image after {len(chunks)} distinct DHT chunk writes")

            alice.start_transport_probe("--ez", "e2e_transport_reset", "true")
            start = alice.transport_checkpoint()
            self.send_coordinate_text("E2E_ports_restored_text")
            self.send_fault_image(271)
            self.wait_for_transport_attempts(alice, start, lambda attempts: (
                any(a.packet_type == "SMALL_TEXT" and a.backend == "MAINLINE_BEP44"
                    and a.success and not a.fallback for a in attempts)
                and any(a.operation == "DIRECT_MEDIA_PUT" and a.backend == "LIBP2P_KADEMLIA"
                        and a.success and a.direct and not a.fallback and a.size > 900 for a in attempts)
            ), "Primary DHT text and direct libp2p image writes did not recover")
            self.log_step("Primary transports recovered", "PASS", "DHT accepted text and libp2p accepted an unchunked PNG after rule removal")

    @staticmethod
    def require_fault_hits(hits: Callable[[], int], description: str):
        """Fail the scenario unless the selected firewall rule intercepted traffic."""
        if hits() < 1:
            raise RuntimeError(f"No blocked packets for the {description} port cut")

    def wait_for_transport_attempts(self, device: AdbDevice, since: str,
                                    predicate: Callable[[List[TransportAttempt]], bool],
                                    error: str) -> List[TransportAttempt]:
        """Return the matching log snapshot when the predicate succeeds within 30 seconds."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            attempts = device.transport_attempts(since)
            if predicate(attempts):
                return attempts
            self.sleep(0.5)
        raise RuntimeError(f"{device.name}: {error}")

    def require_slot_fallback(self, device: AdbDevice, since: str, packet_type: str, to_libp2p: bool):
        """Require a primary failure followed by the expected fallback for the same slot."""
        self.wait_for_transport_attempts(
            device, since, lambda attempts: has_slot_fallback(attempts, packet_type, to_libp2p),
            f"No ordered {packet_type} failure and fallback for the same slot"
        )

    def require_direct_fallback(self, device: AdbDevice, since: str, packet_type: str):
        """Check direct delivery when the primary port is already known to be unavailable."""
        self.wait_for_transport_attempts(device, since, lambda attempts: any(
            a.operation == "DIRECT_PUT" and a.packet_type == packet_type
            and a.backend == "LIBP2P_KADEMLIA" and a.direct and a.success
            and a.fallback and a.size == 900 for a in attempts
        ), f"No successful {packet_type} direct fallback")

    def send_coordinate_text(self, text: str, chaos: bool = False, before_send: Optional[Callable[[], None]] = None):
        """Use screen coordinates for gestures and verify effects through rendered UI state."""
        alice, bob = self.alice, self.bob
        jitter = random.Random(529)
        for action in ("draft", "action"):
            points = alice.touch_points()
            x, y = points[action]
            if chaos:
                x += jitter.randint(-8, 8)
                y += jitter.randint(-8, 8)
            if action == "draft":
                alice.inject_touch((x, y))
                alice.checked("shell", "input", "text", text)
                if not alice.wait_for_element(test_tag="chat_send_button", timeout=10):
                    raise RuntimeError("Coordinate focus did not produce a draft")
                if chaos:
                    mx, my = points["message_area"]
                    alice.inject_touch((mx, my))
                    for offset in (140, -140):
                        alice.inject_touch((mx, my), (mx, my + offset), 220)
                    if bob.find_node(text=text, allow_substring=False):
                        raise RuntimeError("An off-target touch sent the draft")
            else:
                if before_send:
                    before_send()
                alice.inject_touch((x, y))
        if not bob.wait_for_element(text=text, allow_substring=False, timeout=60):
            raise RuntimeError("The coordinate send did not produce the expected incoming text")

    def send_fault_voice(self):
        """Record and submit a synthetic voice note through the emulator chat controls."""
        alice = self.alice
        if not alice.click_element(test_tag="chat_voice_record_button", auto_scroll=False):
            raise RuntimeError("Could not start the synthetic voice recording")
        if not alice.wait_for_element(test_tag="chat_voice_send_button", timeout=10):
            raise RuntimeError("Voice controls did not react to recording")
        self.sleep(1.0)
        if not alice.click_element(test_tag="chat_voice_send_button", auto_scroll=False):
            raise RuntimeError("Could not send the voice note")

    def send_fault_image(self, seed: int, before_send: Optional[Callable[[], None]] = None):
        """Stage a deterministic multichunk PNG, then send it through Android's image picker."""
        from PIL import Image

        alice = self.alice
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / f"pqchat-transport-{seed}.png"
            rng = random.Random(seed)
            Image.frombytes("RGB", (56, 56), rng.randbytes(56 * 56 * 3)).save(source)
            remote = f"/sdcard/Pictures/{source.name}"
            download_remote = f"/sdcard/Download/{source.name}"
            try:
                alice.checked("shell", "mkdir", "-p", "/sdcard/Pictures", "/sdcard/Download")
                alice.push_file(source, remote)
                alice.push_file(source, download_remote)
                alice.broadcast_media_scan(remote)
                alice.broadcast_media_scan(download_remote)
                alice.refresh_documents_picker_cache()
                if not alice.click_element(content_desc="Attach Image", auto_scroll=False):
                    raise RuntimeError("Could not open the attachment picker")
                bounds = alice._wait_for_gallery_image(source.name, timeout=25)
                if not bounds:
                    raise RuntimeError("The generated PNG did not appear in the attachment picker")
                left, top, right, bottom = bounds
                alice.inject_touch(((left + right) // 2, (top + bottom) // 2))
                if not alice.wait_for_element(text="Send image?", timeout=15):
                    raise RuntimeError("The attachment picker did not hand the PNG to PQChat")
                if before_send:
                    before_send()
                if not alice.click_element(text="Send", allow_substring=False, auto_scroll=False):
                    raise RuntimeError("Could not confirm the PNG send")
            finally:
                alice.checked("shell", "rm", "-f", remote, download_remote)
                alice.broadcast_media_scan(remote)
                alice.broadcast_media_scan(download_remote)

    def run_network_chaos(self) -> bool:
        """Run the two-emulator mobile network chaos probe with emulated packet loss and latency."""
        profile = self.args.network_profile
        loss = self.args.packet_loss
        row = dict(profile=profile, configured_loss_pct=loss, handshake_ok=False,
                   scheduled_sends=0, foreground_polls=0, delivered=False,
                   dropped_replies=0, elapsed_s=0, passed=False,
                   handshake_input="android_gallery_qr")
        start = time.monotonic()
        try:
            with ExitStack() as cleanup:
                for device in self.active_devices:
                    device.apply_network_profile(profile, cleanup)
                    cleanup.callback(device.checked, "shell", "am force-stop org.pqchat.dht")
                    cleanup.callback(device.checked, "shell", "run-as org.pqchat.dht rm -f files/network-chaos")
                self._phase_0_init_and_health_check()
                shape_cluster_replies(cleanup, self.dht_cluster, loss)
                try:
                    row["handshake_ok"] = self._phase_1_handshakes()
                    if row["handshake_ok"]:
                        self._enable_strict_poisson_for_probe()
                        for device, peer in ((self.alice, "Bob"), (self.bob, "Alice")):
                            if not device.click_element(test_tag=f"contact_item_{peer}", text=peer):
                                raise RuntimeError(f"Missing chat with {peer}")
                        scheduled_start = self.alice.checked("logcat", "-d", "-s", "ChaosProbe:I").count("scheduled-send")
                        polling_start = self.bob.checked("logcat", "-d", "-s", "ChaosProbe:I").count("foreground-poll")
                        if not self.alice.click_element(test_tag="chat_message_input"):
                            raise RuntimeError("Missing message input")
                        probe = "Mobile_network_delivery_probe"
                        self.alice.type_text(probe)
                        if not self.alice.click_element(test_tag="chat_send_button"):
                            raise RuntimeError("Missing send button")
                        row["delivered"] = self.bob.wait_for_element(text=probe, timeout=240)
                        # Observe a second autonomous poll even when the first one delivered.
                        deadline = time.monotonic() + 90
                        while True:
                            logs = self.bob.checked("logcat", "-d", "-s", "ChaosProbe:I")
                            row["foreground_polls"] = logs.count("foreground-poll") - polling_start
                            if row["foreground_polls"] >= 2 or time.monotonic() >= deadline:
                                break
                            time.sleep(2)
                        logs = self.alice.checked("logcat", "-d", "-s", "ChaosProbe:I")
                        row["scheduled_sends"] = logs.count("scheduled-send") - scheduled_start
                finally:
                    row["dropped_replies"] = dropped_replies()
            row["passed"] = (row["delivered"] and row["scheduled_sends"] > 0 and
                             row["foreground_polls"] >= 2 and (loss == 0 or row["dropped_replies"] > 0))
            return row["passed"]
        finally:
            row["elapsed_s"] = round(time.monotonic() - start, 2)
            path = Path("docs/measurements/network_chaos_results.csv")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(row), lineterminator="\n")
                if stream.tell() == 0:
                    writer.writeheader()
                writer.writerow(row)
            self.log_step("Network chaos", "PASS" if row["passed"] else "FAIL", str(row))

    def _enable_strict_poisson_for_probe(self):
        """Enable Strict Poisson traffic shaping in Settings on Alice for the chaos probe."""
        if not self.alice.click_element(test_tag="contact_list_settings_button", auto_scroll=False):
            raise RuntimeError("Missing Settings button for the scheduled-send probe")
        for _ in range(12):
            if self.alice.find_node(test_tag="settings_strict_poisson_switch"):
                break
            self.alice.scroll_down()
        if not self.alice.click_element(test_tag="settings_strict_poisson_switch"):
            raise RuntimeError("Missing Strict Poisson switch for the scheduled-send probe")
        if not self.alice.click_element(test_tag="settings_back_button", auto_scroll=False):
            raise RuntimeError("Could not return from Settings")
        if not self.alice.wait_for_element(text="Poisson Cover: Active", timeout=10):
            raise RuntimeError("Strict Poisson shaping did not activate")

    def _phase_0_init_and_health_check(self):
        """Prepare devices, optionally install APKs, clear app data, grant permissions, and verify launch."""
        print("\n--- PHASE 0: INIT & HEALTH CHECK ---", flush=True)
        for dev in self.active_devices:
            dev.wake_and_unlock()
            dev.debloat()
            if not self.args.skip_install and self.args.apk:
                apk_path = Path(self.args.apk)
                if apk_path.is_file() and not self.dry_run:
                    print(f"[{dev.name}] Installing APK: {apk_path}", flush=True)
                    code, out, _ = dev.run_cmd(["install", "-r", "-t", str(apk_path)], timeout=120)
                    if code or "Success" not in out:
                        raise RuntimeError(f"Infrastructure: {dev.name} APK installation failed")
                    if getattr(self.args, "pairing_receiver", None):
                        code, out, _ = dev.run_cmd(["install", "-r", "-t", self.args.pairing_receiver], timeout=120)
                        if code or "Success" not in out:
                            raise RuntimeError("Infrastructure: pairing receiver installation failed")
                        installed = dev.checked("shell", "pm path org.pqchat.dht").strip()
                        if not re.fullmatch(r"package:/data/app/[A-Za-z0-9._~=/+-]+/base.apk", installed):
                            raise RuntimeError("Infrastructure: expected a single installed base APK")
                        digest = dev.checked("shell", "sha256sum", installed[8:]).split()[0]
                        if digest != hashlib.sha256(apk_path.read_bytes()).hexdigest():
                            raise RuntimeError("Infrastructure: installed APK digest mismatch")
                        self.installed_hashes[dev.serial] = digest
                elif not self.dry_run:
                    raise RuntimeError("Infrastructure: APK file missing")
            dev.clear_data()
            if getattr(self.args, "network_profile", None) or getattr(self.args, "transport_faults", False) or getattr(self.args, "blind_republish", False):
                dev.checked("shell", "run-as org.pqchat.dht mkdir -p files")
                marker = (
                    "blind-republish-e2e" if getattr(self.args, "blind_republish", False)
                    else ("transport-e2e" if getattr(self.args, "transport_faults", False) else "network-chaos")
                )
                dev.checked("shell", "run-as", "org.pqchat.dht", "touch", f"files/{marker}")
            dev.grant_app_permissions()
            dev.start_app()
            self.sleep(2.0 if self.args.real_dht else 1.0)
            dev.grant_app_permissions()

        self.sleep(3.0 if self.args.real_dht else 2.0)
        for dev in self.active_devices:
            dev.ensure_app_foreground()
            ready = dev.wait_for_contact_list_ready(timeout=45.0)
            if not ready:
                print(f"[{dev.name}] ContactListScreen not ready on initial check; recovering foreground...", flush=True)
                dev.wake_and_unlock()
                dev.shell("am broadcast --async -a android.intent.action.CLOSE_SYSTEM_DIALOGS")
                dev.grant_app_permissions()
                dev.start_app()
                ready = dev.wait_for_contact_list_ready(timeout=30.0)
            peer_info = ""
            if self.args.real_dht:
                peers = dev.wait_for_dht_peers(min_peers=4, timeout=20.0)
                peer_info = f" (DHT peers={peers})"
            elif not self.dry_run:
                peers = dev.wait_for_dht_peers(min_peers=4, timeout=15.0)
                peer_info = f" (DHT peers={peers})"
            dev.shell("logcat -G 16M")
            sc = dev.screencap(f"00_{dev.name.lower()}_started")
            if ready:
                if dev is self.alice and not self.args.real_dht:
                    self.record_thesis_screenshot(dev, "00_onboarding.png")
                self.log_step(f"Init {dev.name}", "PASS", f"{dev.name} clean install & launch verified{peer_info}", sc)
            else:
                self.log_step(f"Init {dev.name}", "WARN", f"{dev.name} launch timed out waiting for ContactListScreen{peer_info}", sc)

    def _perform_pair_handshake(self, initiator: AdbDevice, responder: AdbDevice, pair_label: str,
                                is_retryable: bool = False, before_encapsulate: Optional[Callable[[], None]] = None) -> bool:
        """Execute a full pairwise PQC handshake and 8-digit SAS verification between two devices."""
        print(f"\n--- PAIR HANDSHAKE: {initiator.name} & {responder.name} ({pair_label}) ---", flush=True)
        fail_status = "WARN" if is_retryable else "FAIL"
        retry_note = " (will retry)" if is_retryable else ""

        initiator.wake_and_unlock()
        initiator.ensure_app_foreground()
        responder.wake_and_unlock()
        responder.ensure_app_foreground()

        handshake_ok = False
        try:
            # 1. Initiator: Tap "New Chat" if not already on HandshakeScreen
            if not initiator.find_node(test_tag="handshake_alice_name_input"):
                initiator.wait_for_contact_list_ready(timeout=15.0)
                initiator.click_element(test_tag="new_chat_fab", text="New Chat", auto_scroll=False)
                self.sleep(1.5)

            if not initiator.wait_for_element(test_tag="handshake_alice_name_input", timeout=12):
                print(f"[{initiator.name}] HandshakeScreen did not appear. Retrying foreground restore and FAB click...", flush=True)
                initiator.ensure_app_foreground()
                initiator.navigate_to_contact_list()
                initiator.wait_for_contact_list_ready(timeout=10.0)
                initiator.click_element(test_tag="new_chat_fab", text="New Chat", auto_scroll=False)
                initiator.wait_for_element(test_tag="handshake_alice_name_input", timeout=12)

            if not self.args.dry_run and not initiator.find_node(test_tag="handshake_alice_name_input"):
                print(f"[{initiator.name}] HandshakeScreen not reached after retries. Aborting attempt cleanly for retry...", flush=True)
                return False

            # Initiator: Enter contact name
            initiator.click_element(test_tag="handshake_alice_name_input", auto_scroll=False)
            initiator.clear_focused_text()
            initiator.type_text(responder.name, clear_first=True)
            self.sleep(0.5)

            # Initiator: Tap "Generate ML-KEM-512 QR Code"
            clicked = initiator.click_element(test_tag="handshake_generate_qr_button", text="Generate ML-KEM-512", auto_scroll=False)
            if clicked and not self.dry_run:
                self.pairing_audit.expected_invitations += 1
            qr_gen_ok = clicked and initiator.wait_for_element(test_tag="handshake_qr_code_card", timeout=20)

            if qr_gen_ok:
                if pair_label in ("alice_bob", "alice_bob_retry"):
                    self.record_thesis_screenshot(
                        initiator,
                        "01_handshake_qr.png",
                        redact_test_tag="handshake_qr_code_card",
                    )
                self.log_step(f"{initiator.name} QR Generated ({pair_label})", "PASS", f"{initiator.name} generated a synthetic pairing QR")
            else:
                self.log_step(f"{initiator.name} QR Generated ({pair_label})", fail_status, f"Failed to generate QR code on {initiator.name} within timeout{retry_note}")
                return False

            # 3. Responder: Ensure awake and open Join Chat tab
            responder.wake_and_unlock()
            responder.ensure_app_foreground()
            if not responder.find_node(test_tag="handshake_bob_tab"):
                responder.navigate_to_contact_list()
                responder.wait_for_contact_list_ready(timeout=20.0)
                responder.click_element(test_tag="join_chat_fab", text="Scan & Join")
                self.sleep(1.5)

            if not responder.wait_for_element(test_tag="handshake_bob_tab", timeout=10):
                print(f"[{responder.name}] HandshakeScreen did not appear on responder. Retrying...", flush=True)
                responder.ensure_app_foreground()
                responder.navigate_to_contact_list()
                responder.click_element(test_tag="join_chat_fab", text="Scan & Join")
                responder.wait_for_element(test_tag="handshake_bob_tab", timeout=10)

            # Ensure responder tab is active
            responder.click_element(test_tag="handshake_bob_tab", text="Scan & Join")
            self.sleep(0.5)

            # Responder: Enter contact name
            responder.click_element(test_tag="handshake_bob_name_input")
            responder.clear_focused_text()
            responder.type_text(initiator.name, clear_first=True)
            self.sleep(0.5)
            responder.close_keyboard()

            valid_qr = self._transfer_pairing_image(initiator, responder)

            if valid_qr:
                self.log_step(f"{responder.name} Verified QR ({pair_label})", "PASS", "Android decoded the synthetic pairing image")
            else:
                self.log_step(f"{responder.name} Verified QR ({pair_label})", fail_status, f"Failed to decode or validate the pairing image{retry_note}")
                return False

            # Close keyboard and scroll to make Encapsulate button visible
            responder.close_keyboard()
            responder.scroll_up()
            self.sleep(0.5)

            # Responder: Tap "Encapsulate & Put to DHT"
            if before_encapsulate:
                before_encapsulate()
            encapsulate_clicked = responder.click_element(test_tag="handshake_encapsulate_button", text="Encapsulate & Put to DHT")
            if not encapsulate_clicked:
                responder.scroll_down()
                encapsulate_clicked = responder.click_element(test_tag="handshake_encapsulate_button", text="Encapsulate & Put to DHT")
            if not encapsulate_clicked:
                self.log_step(f"Encapsulate Clicked ({pair_label})", fail_status, f"Failed to locate and click 'handshake_encapsulate_button'{retry_note}")
                return False

            encapsulate_tap_time = time.monotonic()
            encapsulate_retaps = 0
            self.sleep(2.0)

            # 4. Concurrent SAS verification polling on both devices
            slow_network = self.args.real_dht or getattr(self.args, "network_profile", None)
            if slow_network:
                sas_timeout = 150
            elif self.nodes_count >= 4:
                sas_timeout = 90
            elif self.nodes_count == 3:
                sas_timeout = 75
            else:
                sas_timeout = 60
            print(f"[Orchestrator] Concurrently polling SAS verification on {initiator.name} and {responder.name} (timeout={sas_timeout}s)...", flush=True)
            deadline = time.monotonic() + sas_timeout
            init_sas_digits: Optional[str] = None
            resp_sas_digits: Optional[str] = None

            if self.args.dry_run:
                init_sas_digits = "12345678"
                resp_sas_digits = "12345678"

            while time.monotonic() < deadline and not (init_sas_digits and resp_sas_digits):
                if init_sas_digits is None:
                    initiator.ensure_app_foreground()
                    if initiator.find_node(test_tag="handshake_confirm_verified_button") or initiator.find_node(text="Confirm identity"):
                        init_sas_digits = initiator.extract_sas_8_digits()

                if resp_sas_digits is None:
                    responder.ensure_app_foreground()
                    if responder.find_node(test_tag="handshake_confirm_verified_button") or responder.find_node(text="Confirm identity"):
                        resp_sas_digits = responder.extract_sas_8_digits()

                if (
                    not self.args.dry_run
                    and resp_sas_digits is None
                    and encapsulate_retaps < 2
                    and (time.monotonic() - encapsulate_tap_time) >= 8.0
                ):
                    if (
                        responder.find_node(test_tag="bob_handshake_status") is None
                        and responder.is_node_enabled("handshake_encapsulate_button") is True
                    ):
                        print(
                            f"[{responder.name}] Encapsulate button still idle/enabled without handshake status; re-tapping...",
                            flush=True,
                        )
                        responder.click_element(test_tag="handshake_encapsulate_button", text="Encapsulate & Put to DHT")
                        encapsulate_tap_time = time.monotonic()
                        encapsulate_retaps += 1

                if not (init_sas_digits and resp_sas_digits):
                    self.sleep(2.0)

            proof_label = pair_label.removesuffix("_retry")
            sas_digits_matched = (
                init_sas_digits is not None
                and resp_sas_digits is not None
                and len(init_sas_digits) == 8
                and init_sas_digits == resp_sas_digits
            )
            if sas_digits_matched:
                if pair_label in ("alice_bob", "alice_bob_retry"):
                    self.record_thesis_screenshot(
                        initiator, "02_sas_verification.png", redact_test_tag="handshake_sas_code"
                    )
                self.log_step(
                    f"SAS 8-Digit Match ({proof_label})",
                    "PASS",
                    f"8-digit SAS matched across both {initiator.name} and {responder.name} screens"
                )
                clicked = [dev.click_element(test_tag="handshake_confirm_verified_button", text="Confirm identity")
                           for dev in (initiator, responder)]
                handshake_ok = all(clicked) and all(
                    dev.wait_for_element(test_tag="chat_message_input", timeout=10) for dev in (initiator, responder)
                )
                self.log_step(
                    f"SAS Verified ({pair_label})",
                    "PASS" if handshake_ok else fail_status,
                    "Verified chat opened on both devices" if handshake_ok else f"Verified chat did not open on both devices{retry_note}"
                )
            else:
                if not self.args.dry_run:
                    responder.invalidate_ui_cache()
                    bob_status = _sanitize_handshake_diag(responder.get_node_subtree_text("bob_handshake_status"))
                    btn_enabled = responder.is_node_enabled("handshake_encapsulate_button")
                    cluster_ok = self.dht_cluster.is_healthy()
                    print(
                        f"[Orchestrator] Handshake failure diagnostics ({pair_label}): "
                        f"bob_status={bob_status!r}, encapsulate_enabled={btn_enabled}, cluster_healthy={cluster_ok}",
                        flush=True,
                    )
                self.log_step(
                    f"SAS 8-Digit Match ({proof_label})",
                    fail_status,
                    f"8-digit SAS comparison failed (initiator_read={init_sas_digits is not None}, responder_read={resp_sas_digits is not None}){retry_note}"
                )
                handshake_ok = False

        finally:
            # Guaranteed post-handshake cleanup on both devices
            print(f"[Orchestrator] Post-handshake cleanup for {initiator.name} and {responder.name}...", flush=True)
            for dev in (initiator, responder):
                try:
                    dev.ensure_app_foreground()
                    if dev.find_node(test_tag="handshake_confirm_verified_button") or dev.find_node(text="Confirm identity"):
                        dev.back()
                        self.sleep(0.5)
                    dev.navigate_to_contact_list()
                    dev.shell("am broadcast --async -a android.intent.action.CLOSE_SYSTEM_DIALOGS")
                except Exception as error:
                    print(f"[{dev.name}] Cleanup exception ({type(error).__name__})", flush=True)

        if handshake_ok:
            self.log_step(f"Handshake Complete ({pair_label})", "PASS", f"Cryptographic pairwise handshake verified between {initiator.name} and {responder.name}")
            return True
        else:
            self.log_step(f"Handshake Complete ({pair_label})", fail_status, f"Pairwise handshake failed between {initiator.name} and {responder.name}{retry_note}")
            return False

    def _transfer_pairing_image(self, initiator: AdbDevice, responder: AdbDevice) -> bool:
        """Capture the initiator's pairing QR image, audit its payload, and scan it on the responder."""
        if self.dry_run:
            return True
        with tempfile.TemporaryDirectory(prefix="pqchat-pairing-") as temporary_dir:
            image_path = Path(temporary_dir) / "pairing.png"
            transfer = (initiator.receive_shared_invitation if getattr(self.args, "pairing_receiver", None)
                        else initiator.capture_pairing_image)
            if not transfer(image_path):
                return False
            payloads = pairing_payloads(image_path)
            if len(payloads) != 1:
                return False
            self.pairing_audit.register_invitation(payloads[0])
            return responder.scan_pairing_image(image_path)

    def _phase_1_handshakes(self, before_encapsulate: Optional[Callable[[], None]] = None) -> bool:
        """Run pairwise PQC handshakes from Alice to every active participant with one retry each."""
        print("\n--- PHASE 1: PAIRWISE HANDSHAKES ---", flush=True)
        for dev in self.active_devices:
            dev.allow_artifact_screenshots = False

        # 1. Alice <-> Bob (with 1 retry attempt if initial attempt fails)
        ok_ab = self._perform_pair_handshake(
            self.alice, self.bob, "alice_bob", is_retryable=True, before_encapsulate=before_encapsulate
        )
        if not ok_ab:
            print("[Orchestrator] Alice-Bob handshake attempt 1 failed. Resetting screens to ContactListScreen and retrying (attempt 2)...", flush=True)
            self.alice.navigate_to_contact_list()
            self.bob.navigate_to_contact_list()
            self.sleep(2.0)
            ok_ab = self._perform_pair_handshake(
                self.alice, self.bob, "alice_bob_retry", before_encapsulate=before_encapsulate
            )

        if not ok_ab:
            print("[Orchestrator] ERROR: Alice-Bob handshake failed after retry. Stopping pairwise handshakes.", flush=True)
            return False

        # 2. Alice <-> Charlie (if nodes >= 3)
        if self.charlie:
            ok_ac = self._perform_pair_handshake(self.alice, self.charlie, "alice_charlie", is_retryable=True)
            if not ok_ac:
                print("[Orchestrator] Alice-Charlie handshake attempt 1 failed. Retrying (attempt 2)...", flush=True)
                self.alice.navigate_to_contact_list()
                self.charlie.navigate_to_contact_list()
                self.sleep(2.0)
                ok_ac = self._perform_pair_handshake(self.alice, self.charlie, "alice_charlie_retry", is_retryable=False)
            if not ok_ac:
                return False

        # 3. Alice <-> Dave (if nodes >= 4)
        if self.dave:
            ok_ad = self._perform_pair_handshake(self.alice, self.dave, "alice_dave", is_retryable=True)
            if not ok_ad:
                print("[Orchestrator] Alice-Dave handshake attempt 1 failed. Retrying (attempt 2)...", flush=True)
                self.alice.navigate_to_contact_list()
                self.dave.navigate_to_contact_list()
                self.sleep(2.0)
                ok_ad = self._perform_pair_handshake(self.alice, self.dave, "alice_dave_retry", is_retryable=False)
            if not ok_ad:
                return False

        for dev in self.active_devices:
            if not dev.navigate_to_contact_list():
                return False
        for dev in self.active_devices:
            dev.allow_artifact_screenshots = True
        return True

    def _wait_for_sender_receipt(self, timeout: int) -> bool:
        """Observe the sender before any reply, without continuously retriggering live lookups."""
        deadline = time.monotonic() + timeout
        next_sync = 0.0
        while time.monotonic() < deadline:
            if self.alice.check_sender_cover_ack_state():
                return True
            if not self.args.no_manual_sync and time.monotonic() >= next_sync:
                self.sync_if_allowed(self.bob)
                self.sync_if_allowed(self.alice)
                next_sync = time.monotonic() + (18.0 if self.args.real_dht else 2.0)
            self.sleep(2.0)
        return False

    def _phase_2_direct_messaging_and_rekey(self):
        """Verify bidirectional direct messaging, Cover-ACK state, and ML-KEM-512 rekey between Alice and Bob."""
        print("\n--- PHASE 2: ALICE <-> BOB DIRECT MESSAGING & ML-KEM-512 REKEY ---", flush=True)

        self.alice.ensure_app_foreground()
        self.bob.ensure_app_foreground()
        self.alice.navigate_to_contact_list()
        self.bob.navigate_to_contact_list()
        self.sleep(1.0)

        # Alice: Enter 1-on-1 chat with Bob (NO fallback_ratio!)
        print("[Alice] Entering direct chat with Bob...", flush=True)
        alice_opened = self.alice.click_element(test_tag="contact_item_Bob", text="Bob")
        if not alice_opened:
            self.log_step("Alice -> Bob Direct Chat Open", "FAIL", "Contact 'Bob' not found on Alice's contact list")
            return
        self.alice.wait_for_element(test_tag="chat_message_input", timeout=30)
        self.sleep(1.0)
        self.alice.screencap("02_alice_direct_chat")

        # Bob: Enter 1-on-1 chat with Alice (NO fallback_ratio!)
        print("[Bob] Entering direct chat with Alice...", flush=True)
        bob_opened = self.bob.click_element(test_tag="contact_item_Alice", text="Alice")
        if not bob_opened:
            self.log_step("Bob -> Alice Direct Chat Open", "FAIL", "Contact 'Alice' not found on Bob's contact list")
            return
        self.bob.wait_for_element(test_tag="chat_message_input", timeout=30)
        self.sleep(1.0)
        self.bob.screencap("02_bob_direct_chat")

        # Observe several complete public DHT lookup rounds, including transient misses.
        # The signed core phase must see each receipt before initiating the next exchange.
        live_core = self.args.real_dht and self.args.live_phase == "core"
        dm_timeout = 300 if live_core else (150 if self.args.real_dht else (75 if self.args.nodes >= 3 else 45))
        send_settle = 8.0 if self.args.real_dht else 2.0

        # Turn 1: Alice sends direct message to Bob
        direct_msg = "Hello_Bob_PQ_Direct_Message"
        print(f"[Alice] Sending direct message: '{direct_msg}'", flush=True)
        self.alice.click_element(test_tag="chat_message_input")
        self.alice.type_text(direct_msg)
        self.sleep(0.5)
        self.alice.click_element(test_tag="chat_send_button", content_desc="Send")
        self.alice.close_keyboard()
        self.sync_if_allowed(self.alice)
        self.sleep(send_settle)

        # Bob receives direct message
        self.bob.close_keyboard()
        print(f"[Bob] Waiting for direct message '{direct_msg}'...", flush=True)
        no_sync = getattr(self.args, "no_manual_sync", False)
        alice_dm_tick = None if no_sync else (lambda: self.sync_if_allowed(self.alice))
        sync_tag = None if no_sync else "chat_sync_chip"
        rcv_ok = self.bob.wait_for_element(text=direct_msg, timeout=dm_timeout, sync_chip_tag=sync_tag, on_tick=alice_dm_tick)
        sc_bob_rcv = self.bob.screencap("02_bob_rcv_direct_msg")
        if rcv_ok:
            self.log_step("Alice -> Bob Direct Message", "PASS", f"Bob received '{direct_msg}' via DHT", sc_bob_rcv)
        else:
            self.log_step("Alice -> Bob Direct Message", "FAIL", f"Bob did not receive '{direct_msg}' within {dm_timeout}s", sc_bob_rcv)

            if live_core:
                return

        # A reply may carry a cumulative ACK. Require the standalone receipt first.
        if getattr(self.args, "verify_cover_ack", True):
            cover_ack_timeout = 300 if live_core else (90 if no_sync else 65)
            cover_ack_ok = self._wait_for_sender_receipt(cover_ack_timeout)
            sc_cover_ack = self.alice.screencap("02_alice_cover_ack_state")
            if cover_ack_ok:
                self.log_step("Sender Cover-ACK State", "PASS", "Confirmed real Cover-ACK delivered state on sender (Alice)", sc_cover_ack)
            else:
                self.log_step("Sender Cover-ACK State", "FAIL", f"Sender (Alice) did not observe Cover-ACK delivered state within {cover_ack_timeout}s", sc_cover_ack)
                if live_core:
                    return

        # Turn 2: Bob replies to Alice
        direct_ack = "Hello_Alice_Direct_ACK_PQC"
        print(f"[Bob] Sending direct ACK: '{direct_ack}'", flush=True)
        self.bob.click_element(test_tag="chat_message_input")
        self.bob.type_text(direct_ack)
        self.sleep(0.5)
        self.bob.click_element(test_tag="chat_send_button", content_desc="Send")
        self.bob.close_keyboard()
        self.bob.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
        self.sleep(send_settle)

        # Alice receives direct ACK
        self.alice.close_keyboard()
        print(f"[Alice] Waiting for direct reply '{direct_ack}'...", flush=True)
        bob_ack_tick = lambda: self.bob.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
        ack_ok = self.alice.wait_for_element(text=direct_ack, timeout=dm_timeout, sync_chip_tag="chat_sync_chip", on_tick=bob_ack_tick)
        sc_alice_ack = self.alice.screencap("02_alice_rcv_direct_ack")
        if ack_ok:
            self.record_thesis_screenshot(self.alice, "03_pqc_chat.png")
            self.log_step("Bob -> Alice Direct ACK", "PASS", f"Alice received '{direct_ack}' via DHT", sc_alice_ack)
        else:
            self.log_step("Bob -> Alice Direct ACK", "FAIL", f"Alice did not receive '{direct_ack}' within {dm_timeout}s", sc_alice_ack)
            if live_core:
                return

        if self.args.basic:
            if rcv_ok and ack_ok:
                self.log_step("Basic Direct Chat Complete", "PASS", "Two direct messages exchanged over DHT")
            else:
                self.log_step("Basic Direct Chat Complete", "FAIL", "Direct message exchange did not complete over DHT")
            self.alice.navigate_to_contact_list()
            self.bob.navigate_to_contact_list()
            self.sleep(2.0 if not self.args.real_dht else 4.0)
            return

        # Rekey: Alice initiates ML-KEM-512 Rekey (NO fallback_ratio!)
        print("[Alice] Initiating ML-KEM-512 Rekey...", flush=True)
        rekey_clicked = self.alice.click_element(test_tag="chat_rekey_button", content_desc="Initiate ML-KEM-512 Rekey")
        self.sleep(2.0 if not self.args.real_dht else 4.0)

        if rekey_clicked:
            rekey_sync_timeout = 300 if live_core else (75 if self.args.real_dht else 35)
            rekey_start = time.monotonic()
            rekey_synced = bool(self.args.dry_run)
            while not rekey_synced and (time.monotonic() - rekey_start) < rekey_sync_timeout:
                bob_ready = bool(self.bob.find_node(text="TX: 2  RX: 2"))
                if not bob_ready:
                    print("[Bob] Triggering DHT sync for rekey offer processing...", flush=True)
                    self.bob.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
                    self.sleep(2.5 if not self.args.real_dht else 5.0)
                    bob_ready = bool(self.bob.find_node(text="TX: 2  RX: 2"))

                alice_ready = bool(self.alice.find_node(text="TX: 2  RX: 2")) and not bool(
                    self.alice.find_node(text="ML-KEM key exchange in progress")
                )
                if not alice_ready:
                    print("[Alice] Triggering DHT sync for rekey response processing...", flush=True)
                    self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
                    self.sleep(2.5 if not self.args.real_dht else 5.0)
                    alice_ready = bool(self.alice.find_node(text="TX: 2  RX: 2")) and not bool(
                        self.alice.find_node(text="ML-KEM key exchange in progress")
                    )

                if bob_ready and alice_ready:
                    rekey_synced = True
                    break

                self.sleep(1.5 if not self.args.real_dht else 3.0)

            sc_rekey_done = self.alice.screencap("03_alice_rekey_completed")
            if rekey_synced:
                self.log_step("ML-KEM-512 Rekey", "PASS", "PQC Rekey offer dispatched and processed over DHT", sc_rekey_done)
            elif live_core:
                self.log_step("ML-KEM-512 Rekey", "FAIL", f"Both devices did not confirm rekey within {rekey_sync_timeout}s", sc_rekey_done)
            else:
                self.log_step("ML-KEM-512 Rekey", "WARN", "PQC Rekey dispatched; proceeding after sync timeout", sc_rekey_done)
        else:
            sc_rekey_done = self.alice.screencap("03_alice_rekey_completed")
            self.log_step("ML-KEM-512 Rekey", "FAIL", "Rekey button 'chat_rekey_button' not found on Alice's chat screen", sc_rekey_done)

        # Return both Alice and Bob to ContactListScreen
        self.alice.navigate_to_contact_list()
        self.bob.navigate_to_contact_list()
        self.sleep(2.0 if not self.args.real_dht else 4.0)

    def _phase_3_create_group(self, group_name: str = "PQ_MultiNode_Group"):
        """Create a decentralized group conversation on Alice and dispatch invites to all participants."""
        print(f"\n--- PHASE 3: CREATE GROUP CONVERSATION '{group_name}' ---", flush=True)

        self.alice.ensure_app_foreground()
        self.alice.navigate_to_contact_list()

        # Alice: Tap "New Group" FAB (NO fallback_ratio!)
        fab_clicked = self.alice.click_element(test_tag="new_group_fab", text="New Group")
        if not fab_clicked:
            self.log_step("Group Created by Alice", "FAIL", "Failed to locate 'new_group_fab' on Alice's contact list screen")
            return
        self.sleep(2.0)

        # Alice: Enter group name
        self.alice.click_element(test_tag="create_group_name_input")
        self.alice.clear_focused_text()
        self.alice.type_text(group_name, clear_first=True)
        self.sleep(1.0)

        # Alice: Select participants (strictly verify each participant without fallback_ratio!)
        selected_all = True
        print("[Alice] Selecting participant Bob in group dialog...", flush=True)
        if not self.alice.click_element(test_tag="group_participant_Bob", allow_substring=False):
            print("[Alice] Failed to select participant Bob!", flush=True)
            selected_all = False
        self.sleep(0.5)

        if self.charlie:
            print("[Alice] Selecting participant Charlie in group dialog...", flush=True)
            if not self.alice.click_element(test_tag="group_participant_Charlie", allow_substring=False):
                print("[Alice] Failed to select participant Charlie!", flush=True)
                selected_all = False
            self.sleep(0.5)

        if self.dave:
            print("[Alice] Selecting participant Dave in group dialog...", flush=True)
            if not self.alice.click_element(test_tag="group_participant_Dave", allow_substring=False):
                print("[Alice] Failed to select participant Dave!", flush=True)
                selected_all = False
            self.sleep(0.5)

        self.alice.screencap("04_alice_group_dialog")

        if not selected_all:
            self.log_step("Group Created by Alice", "FAIL", "Failed to select required participants in group creation dialog")
            return

        # Alice: Tap "Create Group" (NO fallback_ratio!)
        confirmed = self.alice.click_element(test_tag="create_group_confirm_button", text="Create Group")
        self.sleep(2.0 if not self.args.real_dht else 6.0)

        group_confirmed = False
        if confirmed:
            if (
                self.alice.find_node(test_tag="chat_message_input")
                or self.alice.find_node(test_tag=f"group_item_{group_name}")
                or self.alice.wait_for_element(test_tag="chat_message_input", timeout=15)
                or self.alice.wait_for_element(test_tag=f"group_item_{group_name}", timeout=5)
            ):
                group_confirmed = True

        sc_group_created = self.alice.screencap("04_alice_group_created")
        if group_confirmed:
            self.log_step("Group Created by Alice", "PASS", f"Group '{group_name}' created with participants and invites dispatched", sc_group_created)
        else:
            self.log_step("Group Created by Alice", "FAIL", f"Failed to confirm group '{group_name}' creation on Alice", sc_group_created)
            return

        # Ensure Alice explicitly enters the group chat
        print(f"[Alice] Entering group chat for '{group_name}'...", flush=True)
        alice_in_chat = False
        if self.alice.find_node(test_tag="chat_message_input"):
            alice_in_chat = True
        elif self.alice.find_node(test_tag=f"group_item_{group_name}") or self.alice.wait_for_element(test_tag=f"group_item_{group_name}", timeout=10):
            self.alice.click_element(test_tag=f"group_item_{group_name}", text=group_name)
            self.sleep(2.0 if not self.args.real_dht else 4.0)
            alice_in_chat = self.alice.wait_for_element(test_tag="chat_message_input", timeout=15)

        sc_alice_chat = self.alice.screencap("04_alice_in_group_chat")
        if alice_in_chat:
            self.log_step("Alice Entered Group Chat", "PASS", f"Alice active in '{group_name}'", sc_alice_chat)
        else:
            self.log_step("Alice Entered Group Chat", "FAIL", f"Alice failed to enter group chat '{group_name}'", sc_alice_chat)

    def _phase_4_join_group_on_participants(self, group_name: str = "PQ_MultiNode_Group"):
        """Wait for participants to receive the group invite and synchronize sender keys across all nodes."""
        print(f"\n--- PHASE 4: PARTICIPANTS JOIN GROUP '{group_name}' ---", flush=True)

        participants = [self.bob]
        if self.charlie:
            participants.append(self.charlie)
        if self.dave:
            participants.append(self.dave)

        invite_timeout = 75 if not self.args.real_dht else 180
        all_participants_joined = True
        missing_participants = []

        for dev in participants:
            dev.ensure_app_foreground()
            print(f"[{dev.name}] Preparing to wait for group '{group_name}' invite via DHT...", flush=True)
            dev.navigate_to_contact_list()

        start_wait = time.time()
        last_sync_chip = 0.0
        last_doze_poll = start_wait
        joined_devs = set()
        received_devs = set()
        if self.args.dry_run:
            joined_devs = set(participants)
            received_devs = set(participants)
            for dev in participants:
                self.log_step(f"Group Received on {dev.name}", "PASS", "Dry-run: group invite")

        while time.time() - start_wait < invite_timeout and len(joined_devs) < len(participants):
            elapsed = time.time() - start_wait
            sync_delay = 15.0 if self.args.real_dht else 8.0
            if (time.time() - last_sync_chip) >= sync_delay:
                self.alice.trigger_sync()
                for dev in participants:
                    if dev not in joined_devs:
                        dev.trigger_sync()
                last_sync_chip = time.time()

            for dev in participants:
                if dev in joined_devs:
                    continue
                if dev.find_node(test_tag=f"group_item_{group_name}", text=group_name):
                    if dev not in received_devs:
                        received_devs.add(dev)
                        sc_group_list = dev.screencap(f"04_{dev.name.lower()}_group_appeared")
                        self.log_step(f"Group Received on {dev.name}", "PASS", f"Received group invite frame for '{group_name}'", sc_group_list)
                    clicked = dev.click_element(test_tag=f"group_item_{group_name}", text=group_name)
                    self.sleep(2.0 if not self.args.real_dht else 4.0)
                    in_chat = clicked and dev.wait_for_element(test_tag="chat_message_input", timeout=15)
                    sc_group_chat = dev.screencap(f"04_{dev.name.lower()}_in_group_chat")
                    if in_chat:
                        self.log_step(f"{dev.name} Entered Group Chat", "PASS", f"{dev.name} active in '{group_name}'", sc_group_chat)
                        joined_devs.add(dev)
                    else:
                        print(f"[{dev.name}] Clicked group item but chat_message_input did not appear yet", flush=True)

            if elapsed > 20.0 and (time.time() - last_doze_poll) >= 15.0:
                self.alice.shell("am broadcast -a org.pqchat.dht.action.DOZE_POLL")
                for dev in participants:
                    if dev not in joined_devs:
                        dev.shell("am broadcast -a org.pqchat.dht.action.DOZE_POLL")
                last_doze_poll = time.time()

            self.sleep(1.5)

        for dev in participants:
            if dev not in joined_devs:
                all_participants_joined = False
                missing_participants.append(dev.name)
                sc_fail = dev.screencap(f"04_{dev.name.lower()}_group_timeout")
                if dev not in received_devs:
                    self.log_step(f"Group Received on {dev.name}", "FAIL", f"Did not receive group invite frame for '{group_name}' within {invite_timeout}s", sc_fail)
                self.log_step(f"{dev.name} Entered Group Chat", "FAIL", f"{dev.name} cannot enter group chat because invite was never received", sc_fail)

        joined_participants = [dev for dev in participants if dev.name not in missing_participants]
        if not all_participants_joined:
            sc_sync_fail = self.alice.screencap("04_group_keys_sync_failed")
            self.log_step("Group Key Exchange Sync (Partial)", "WARN", f"Missing participants: {missing_participants}, but proceeding for joined: {[d.name for d in joined_participants]}", sc_sync_fail)
            if not joined_participants:
                self.log_step("Group Key Exchange Sync", "FAIL", "No participants joined group", sc_sync_fail)
                return

        # Key Exchange Relay Synchronization with logcat verification
        expected_sync_count = 1 + len(joined_participants)
        print(f"\n[Group Key Sync] Verifying member sender key synchronization across all {expected_sync_count} nodes...", flush=True)
        sync_timeout = 150 if self.args.real_dht else 90
        start_sync_time = time.time()
        keys_synced = False

        if self.args.dry_run:
            keys_synced = True

        while time.time() - start_sync_time < sync_timeout and not keys_synced:
            # Check logcat on all devices for GroupKeySync log
            all_devices_synced = True
            for dev in [self.alice] + joined_participants:
                code, out, _ = dev.shell("logcat -d -s GroupKeySync")
                if code == 0 and out and f"All {expected_sync_count} member keys synchronized" in out:
                    continue
                else:
                    all_devices_synced = False
                    break

            if all_devices_synced:
                print(f"[Group Key Sync] All {expected_sync_count} nodes confirmed synchronized via logcat!", flush=True)
                keys_synced = True
                break

            # Trigger DHT sync on Alice (to ingest REKEY and relay) and on joined participants
            self.alice.ensure_app_foreground()
            self.alice.trigger_sync()
            for dev in joined_participants:
                dev.ensure_app_foreground()
                dev.trigger_sync()

            self.sleep(6.0 if not self.args.real_dht else 12.0)

        if self.args.real_dht:
            print("[Group Key Sync] Running final sync pass across all nodes before messaging turns...", flush=True)
            self.alice.ensure_app_foreground()
            self.alice.trigger_sync()
            for dev in joined_participants:
                dev.ensure_app_foreground()
                dev.trigger_sync()

        self.alice.ensure_app_foreground()
        self.sleep(3.0 if not self.args.real_dht else 6.0)
        sc_sync = self.alice.screencap("04_group_keys_synchronized")
        if keys_synced:
            self.log_step("Group Key Exchange Sync", "PASS", f"Member sender keys exchanged and verified synchronized across {expected_sync_count} nodes", sc_sync)
        else:
            self.log_step("Group Key Exchange Sync", "WARN", f"Member sender keys sync loop completed after {sync_timeout}s without full logcat confirmation; proceeding to message turns", sc_sync)

    def _phase_5_group_multi_turn_messaging(self, group_name: str = "PQ_MultiNode_Group"):
        """Verify multi-turn encrypted group message delivery across all active participants."""
        print(f"\n--- PHASE 5: GROUP MULTI-TURN MESSAGING IN '{group_name}' ---", flush=True)

        all_devices = [self.alice, self.bob]
        if self.charlie:
            all_devices.append(self.charlie)
        if self.dave:
            all_devices.append(self.dave)

        def ensure_in_group(dev: AdbDevice) -> bool:
            if dev.dry_run:
                return True
            if dev.find_node(test_tag="chat_message_input"):
                return True
            if dev.find_node(test_tag=f"group_item_{group_name}") or dev.find_node(text=group_name):
                print(f"[{dev.name}] Not in group chat, tapping group_item_{group_name}...", flush=True)
                clicked = dev.click_element(test_tag=f"group_item_{group_name}", text=group_name)
                entered = clicked and dev.wait_for_element(test_tag="chat_message_input", timeout=15)
                if entered:
                    self.sleep(2.0 if not self.args.real_dht else 4.0)
                    dev.trigger_sync()
                    self.alice.trigger_sync()
                return entered
            return False

        def wait_for_group_message_with_retry(
            sender: AdbDevice,
            receiver: AdbDevice,
            msg_text: str,
            timeout: int,
            on_tick,
            label: str,
        ) -> bool:
            if receiver.wait_for_element(
                text=msg_text,
                timeout=timeout,
                sync_chip_tag="chat_sync_chip",
                on_tick=on_tick,
            ):
                return True
            receiver.ensure_app_foreground()
            receiver.close_keyboard()
            receiver.scroll_down()
            for retry in range(2):
                print(
                    f"[{receiver.name}] Retrying {label} poll ({retry + 1}/2)...",
                    flush=True,
                )
                sender.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
                self.sleep(0.5)
                receiver.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
                receiver.close_keyboard()
                receiver.scroll_down()
                if receiver.wait_for_element(
                    text=msg_text,
                    timeout=20,
                    sync_chip_tag="chat_sync_chip",
                    on_tick=on_tick,
                ):
                    return True
            return False

        all_turns_ok = True
        fails_count = 0
        msg_timeout = 45 if not self.args.real_dht else 135
        send_settle = 8.0 if self.args.real_dht else 2.0

        def execute_group_turn(
            turn_num: int,
            sender: AdbDevice,
            sender_possessive: str,
            msg_text: str,
            recipients,
            screenshot_prefix: str,
            msg_label: str,
            log_tick: bool = False,
        ):
            nonlocal all_turns_ok, fails_count
            print(f"\n[Turn {turn_num}] {sender.name} sending: '{msg_text}'", flush=True)
            sender.ensure_app_foreground()
            if not ensure_in_group(sender):
                self.log_step(f"Turn {turn_num} {sender.name} Send", "FAIL", f"{sender.name} is not inside group chat '{group_name}'")
                all_turns_ok = False
                fails_count += 1
                return

            sender.click_element(test_tag="chat_message_input")
            sender.type_text(msg_text)
            self.sleep(0.5)
            sender.click_element(test_tag="chat_send_button", content_desc="Send")
            sender.close_keyboard()
            sender.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
            self.sleep(send_settle)

            last_sender_sync = [0.0]
            def sender_sync_tick():
                now = time.time()
                if now - last_sender_sync[0] >= 15.0:
                    if log_tick:
                        print(f"[{sender.name}] Triggering background sync on {sender.name} during Turn {turn_num}...", flush=True)
                    sender.click_element(test_tag="chat_sync_chip", capture_on_fail=False)
                    last_sender_sync[0] = now

            for dev in recipients:
                if not ensure_in_group(dev):
                    self.log_step(f"{dev.name} Received {msg_label}", "FAIL", f"{dev.name} is not in group chat (invite missing)")
                    all_turns_ok = False
                    fails_count += 1
                    continue
                dev.close_keyboard()
                print(f"[{dev.name}] Waiting for {sender_possessive} group message...", flush=True)
                received = wait_for_group_message_with_retry(
                    sender=sender,
                    receiver=dev,
                    msg_text=msg_text,
                    timeout=msg_timeout,
                    on_tick=sender_sync_tick,
                    label=f"{sender_possessive} group message",
                )
                sc_rcv = dev.screencap(f"{screenshot_prefix}_{dev.name.lower()}_rcv_msg{turn_num}")
                if received:
                    self.log_step(f"{dev.name} Received {msg_label}", "PASS", f"Received {sender_possessive} group message: '{msg_text}'", sc_rcv)
                else:
                    self.log_step(f"{dev.name} Received {msg_label}", "FAIL", f"{dev.name} timed out waiting for {sender_possessive} message: '{msg_text}'", sc_rcv)
                    all_turns_ok = False
                    fails_count += 1

        # Turn 1: Alice sends to Group
        execute_group_turn(
            turn_num=1,
            sender=self.alice,
            sender_possessive="Alice's",
            msg_text=f"Hello_Group_from_Alice_all_{len(all_devices)}_nodes",
            recipients=all_devices[1:],
            screenshot_prefix="05",
            msg_label="Msg 1",
        )

        # Turn 2: Bob sends to Group
        execute_group_turn(
            turn_num=2,
            sender=self.bob,
            sender_possessive="Bob's",
            msg_text=f"Bob_reporting_in_{group_name}",
            recipients=[self.alice] + all_devices[2:],
            screenshot_prefix="06",
            msg_label="Msg 2",
            log_tick=True,
        )

        if self.args.basic:
            if all_turns_ok:
                self.log_step("Basic Group Chat Complete", "PASS", f"All {len(all_devices)} participants exchanged two messages in '{group_name}'")
            else:
                self.log_step("Basic Group Chat Complete", "FAIL", f"Basic group chat had {fails_count} failed delivery attempts")
            return

        # Turn 3: Charlie sends to Group (if nodes >= 3)
        if self.charlie:
            targets = [self.alice, self.bob]
            if self.dave:
                targets.append(self.dave)
            execute_group_turn(
                turn_num=3,
                sender=self.charlie,
                sender_possessive="Charlie's",
                msg_text="Charlie_here_group_pqc_confirmed",
                recipients=targets,
                screenshot_prefix="07",
                msg_label="Msg 3",
            )

        # Turn 4: Dave sends to Group (if nodes >= 4)
        if self.dave:
            execute_group_turn(
                turn_num=4,
                sender=self.dave,
                sender_possessive="Dave's",
                msg_text="Dave_4th_node_pqc_group_active",
                recipients=[self.alice, self.bob, self.charlie],
                screenshot_prefix="08",
                msg_label="Msg 4",
            )

        if all_turns_ok:
            self.log_step("Group Multi-Turn Complete", "PASS", f"All {len(all_devices)} participants successfully exchanged messages in '{group_name}'")
        else:
            self.log_step("Group Multi-Turn Complete", "FAIL", f"Group multi-turn messaging had {fails_count} failed delivery attempts")

    def _ensure_device_in_group_chat(self, dev: AdbDevice, group_name: str = "PQ_MultiNode_Group") -> bool:
        """Ensures the given AdbDevice is inside the target group chat screen."""
        if dev.dry_run:
            return True
        dev.ensure_app_foreground()
        if dev.find_node(test_tag="chat_message_input"):
            return True
        if dev.find_node(test_tag=f"group_item_{group_name}") or dev.find_node(text=group_name):
            clicked = dev.click_element(test_tag=f"group_item_{group_name}", text=group_name)
            entered = clicked and dev.wait_for_element(test_tag="chat_message_input", timeout=15)
            if entered:
                self.sleep(1.5 if not self.args.real_dht else 3.0)
                dev.trigger_sync()
                self.alice.trigger_sync()
            return entered
        return False

    def _phase_5b_reactions_location_and_ephemeral(self, group_name: str = "PQ_MultiNode_Group"):
        """Verifies delivery of emoji reactions (0x07), location pins (0x08), and ephemeral messages (MAGIC_EPHEMERAL) across Alice, Bob, and Charlie using physical ADB taps."""
        print(f"\n--- PHASE 5B: REACTIONS (0x07), LOCATION PIN (0x08) & EPHEMERAL MESSAGES IN '{group_name}' ---", flush=True)
        no_sync = getattr(self.args, "no_manual_sync", False)
        sync_tag = None if no_sync else "chat_sync_chip"
        msg_timeout = 120 if self.args.real_dht else (70 if self.args.nodes >= 3 else 45)
        participants = [dev for dev in (self.alice, self.bob, self.charlie) if dev is not None]
        if len(participants) < 3:
            return

        for dev in participants:
            if not self._ensure_device_in_group_chat(dev, group_name):
                self.log_step("Group Emoji Reaction (0x07)", "FAIL", f"{dev.name} could not open '{group_name}'")
                self.log_step("Group Location Pin (0x08)", "FAIL", f"{dev.name} could not open '{group_name}'")
                self.log_step("Group Ephemeral Message (MAGIC_EPHEMERAL)", "FAIL", f"{dev.name} could not open '{group_name}'")
                return
            dev.close_keyboard()

        # 1. Emoji Reaction (0x07): Alice taps react button + emoji, Bob and Charlie verify reaction badge
        alice_react_ok = (
            self.alice.click_element(test_tag_prefix="react_button_", auto_scroll=True)
            and self.alice.wait_for_element(test_tag_prefix="reaction_emoji_", timeout=10)
            and self.alice.click_element(test_tag_prefix="reaction_emoji_", auto_scroll=False)
        )
        self.alice.close_keyboard()
        self.sync_if_allowed(self.alice, auto_scroll=False)
        self.sleep(2.0 if not self.args.real_dht else 4.0)

        alice_tick = None if no_sync else (lambda: self.sync_if_allowed(self.alice, auto_scroll=False))
        reaction_delivered = []
        for dev in (self.bob, self.charlie):
            dev.close_keyboard()
            dev.scroll_down()
            ok = self.args.dry_run or dev.wait_for_element(
                test_tag_prefix="reaction_badge_",
                timeout=msg_timeout,
                sync_chip_tag=sync_tag,
                on_tick=alice_tick,
            )
            reaction_delivered.append((dev.name, ok))
        sc_react = self.bob.screencap("08b_bob_reaction_0x07")
        react_all_ok = alice_react_ok and all(ok for _, ok in reaction_delivered)
        self.log_step(
            "Group Emoji Reaction (0x07)",
            "PASS" if react_all_ok else "FAIL",
            f"Alice tapped reaction={alice_react_ok}; observers={dict(reaction_delivered)}",
            sc_react,
        )

        # 2. Location Pin (0x08): Bob taps location pin button, sends note, Alice and Charlie verify
        loc_note = "E2E_Loc_Pin_0x08"
        bob_loc_ok = (
            self.bob.click_element(test_tag="chat_location_pin_button", auto_scroll=False)
            and self.bob.wait_for_element(test_tag="location_pin_note_input", timeout=10)
            and self.bob.click_element(test_tag="location_pin_note_input", auto_scroll=False)
        )
        if bob_loc_ok:
            self.bob.type_text(loc_note)
            bob_loc_ok = self.bob.click_element(test_tag="send_location_pin_confirm_button", auto_scroll=False)
        self.bob.close_keyboard()
        self.sync_if_allowed(self.bob, auto_scroll=False)
        self.sleep(2.0 if not self.args.real_dht else 4.0)

        bob_tick = None if no_sync else (lambda: self.sync_if_allowed(self.bob, auto_scroll=False))
        loc_delivered = []
        for dev in (self.alice, self.charlie):
            dev.close_keyboard()
            dev.scroll_down()
            ok = self.args.dry_run or (
                dev.wait_for_element(text=loc_note, timeout=msg_timeout, sync_chip_tag=sync_tag, on_tick=bob_tick)
                or dev.find_node(text="Location Pin / Status") is not None
            )
            loc_delivered.append((dev.name, ok))
        sc_loc = self.charlie.screencap("08c_charlie_location_pin_0x08")
        loc_all_ok = bob_loc_ok and all(ok for _, ok in loc_delivered)
        self.log_step(
            "Group Location Pin (0x08)",
            "PASS" if loc_all_ok else "FAIL",
            f"Bob sent location pin={bob_loc_ok}; observers={dict(loc_delivered)}",
            sc_loc,
        )

        # 3. Ephemeral Self-Destructing Message (MAGIC_EPHEMERAL): Charlie selects 60s TTL, sends, Alice & Bob verify
        eph_msg = "Ephemeral_Group_Secret_60s"
        charlie_eph_ok = (
            self.charlie.click_element(test_tag="chat_ephemeral_ttl_button", auto_scroll=False)
            and self.charlie.wait_for_element(test_tag="chat_ephemeral_ttl_item_60", text="1 minute", timeout=10)
            and self.charlie.click_element(test_tag="chat_ephemeral_ttl_item_60", text="1 minute", auto_scroll=False)
            and self.charlie.click_element(test_tag="chat_message_input", auto_scroll=False)
        )
        if charlie_eph_ok:
            self.charlie.type_text(eph_msg)
            charlie_eph_ok = self.charlie.click_element(test_tag="chat_send_button", content_desc="Send", auto_scroll=False)
        self.charlie.close_keyboard()
        self.sync_if_allowed(self.charlie, auto_scroll=False)
        self.sleep(2.0 if not self.args.real_dht else 4.0)

        charlie_tick = None if no_sync else (lambda: self.sync_if_allowed(self.charlie, auto_scroll=False))
        eph_delivered = []
        for dev in (self.alice, self.bob):
            dev.close_keyboard()
            dev.scroll_down()
            ok = self.args.dry_run or dev.wait_for_element(
                text=eph_msg,
                timeout=msg_timeout,
                sync_chip_tag=sync_tag,
                on_tick=charlie_tick,
            )
            eph_delivered.append((dev.name, ok))
        sc_eph = self.alice.screencap("08d_alice_ephemeral_msg")

        # Reset TTL back to Off on Charlie so later poll/voice/rekey messages stay persistent
        if self.charlie.click_element(test_tag="chat_ephemeral_ttl_button", capture_on_fail=False, auto_scroll=False):
            if self.charlie.wait_for_element(test_tag="chat_ephemeral_ttl_item_0", text="Disappearing messages: Off", timeout=5):
                self.charlie.click_element(
                    test_tag="chat_ephemeral_ttl_item_0",
                    text="Disappearing messages: Off",
                    capture_on_fail=False,
                    auto_scroll=False,
                )

        eph_all_ok = charlie_eph_ok and all(ok for _, ok in eph_delivered)
        self.log_step(
            "Group Ephemeral Message (MAGIC_EPHEMERAL)",
            "PASS" if eph_all_ok else "FAIL",
            f"Charlie sent 60s ephemeral message={charlie_eph_ok}; observers={dict(eph_delivered)}",
            sc_eph,
        )

    def _phase_6_group_polls(self, group_name: str = "PQ_MultiNode_Group"):
        """Verifies end-to-end encrypted group poll creation, physical voting, and closing (0x0A)."""
        print(f"\n--- PHASE 6: ENCRYPTED GROUP POLLS (0x0A) IN '{group_name}' ---", flush=True)
        participants = [dev for dev in (self.bob, self.charlie, self.dave) if dev is not None]
        if not self._ensure_device_in_group_chat(self.alice, group_name):
            self.log_step("Group Poll (0x0A) Setup", "FAIL", f"Alice is not in group '{group_name}'")
            return

        poll_question = f"MultiNode_Poll_0x0A_{len(participants) + 1}N"
        self.alice.click_element(test_tag="chat_create_poll_button", content_desc="Create Group Poll", auto_scroll=False)
        self.sleep(0.5)
        if not self.alice.wait_for_element(test_tag="poll_question_input", timeout=12):
            sc_fail = self.alice.screencap("09_alice_poll_dialog_missing")
            self.log_step("Group Poll Created (0x0A)", "FAIL", "CreatePollDialog did not open on Alice", sc_fail)
            self.alice.click_element(test_tag="poll_create_dismiss_button", text="Cancel", capture_on_fail=False, auto_scroll=False)
            self.alice.close_keyboard()
            return

        self.alice.click_element(test_tag="poll_question_input", auto_scroll=False)
        self.alice.type_text(poll_question)
        self.alice.click_element(test_tag="poll_option_input_0", auto_scroll=False)
        self.alice.type_text("ML-KEM-512")
        self.alice.click_element(test_tag="poll_option_input_1", auto_scroll=False)
        self.alice.type_text("AES-256-GCM")
        self.alice.close_keyboard()
        self.alice.click_element(test_tag="poll_create_confirm_button", text="Create Poll", auto_scroll=False)
        self.sleep(2.0 if not self.args.real_dht else 5.0)
        self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)

        poll_created = self.alice.wait_for_element(text=poll_question, timeout=15)
        sc_poll_alice = self.alice.screencap("09_alice_poll_created")
        if not poll_created:
            self.log_step("Group Poll Created (0x0A)", "FAIL", "Poll card did not render on Alice", sc_poll_alice)
            self.alice.click_element(test_tag="poll_create_dismiss_button", text="Cancel", capture_on_fail=False, auto_scroll=False)
            self.alice.close_keyboard()
            return
        self.log_step("Group Poll Created (0x0A)", "PASS", f"Alice created and published poll '{poll_question}'", sc_poll_alice)

        poll_timeout = 55 if not self.args.real_dht else 110
        alice_sync_tick = lambda: self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)

        voted_count = 0
        for dev in participants:
            if not self._ensure_device_in_group_chat(dev, group_name):
                self.log_step(f"{dev.name} Poll Received & Voted (0x0A)", "FAIL", f"{dev.name} not in group")
                continue
            dev.close_keyboard()
            found_poll = dev.wait_for_element(
                text=poll_question,
                timeout=poll_timeout,
                sync_chip_tag="chat_sync_chip",
                on_tick=alice_sync_tick
            )
            if not found_poll:
                sc_fail = dev.screencap(f"09_{dev.name.lower()}_poll_missing")
                self.log_step(f"{dev.name} Poll Received (0x0A)", "FAIL", f"{dev.name} did not receive poll '{poll_question}'", sc_fail)
                continue

            dev.scroll_down()
            tapped_option = (
                dev.click_element(test_tag_prefix="poll_option_", test_tag_suffix="_0", auto_scroll=True)
                or dev.click_element(text="ML-KEM-512", auto_scroll=True)
            )
            self.sleep(0.4)
            tapped_vote = dev.click_element(test_tag_prefix="submit_vote_button_", text="Submit Vote", auto_scroll=True)
            self.sleep(1.5 if not self.args.real_dht else 4.0)
            dev.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
            sc_voted = dev.screencap(f"09_{dev.name.lower()}_poll_voted")
            if tapped_option and tapped_vote:
                voted_count += 1
                self.log_step(f"{dev.name} Poll Vote Submitted (0x0A)", "PASS", f"{dev.name} tapped option & Submit Vote physically", sc_voted)
            else:
                self.log_step(f"{dev.name} Poll Vote Submitted (0x0A)", "FAIL", f"{dev.name} failed physical vote tap (opt={tapped_option}, btn={tapped_vote})", sc_voted)

        # Wait for Alice to ingest participant votes, then physically close the poll
        alice_saw_votes = self.args.dry_run
        if not self.args.dry_run:
            vote_timeout = 80 if self.args.real_dht else 45
            vote_deadline = time.time() + vote_timeout
            last_sync_tap = 0.0
            while time.time() < vote_deadline:
                now_t = time.time()
                if now_t - last_sync_tap >= 8.0:
                    self.alice.scroll_down()
                    self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
                    last_sync_tap = now_t
                self.alice.invalidate_ui_cache()
                root = self.alice.dump_ui()
                if root is not None and any(
                    re.search(r"Total votes:\s*[1-9]", n.attrib.get("text", "")) is not None
                    for n in root.iter("node")
                ):
                    alice_saw_votes = True
                    break
                self.sleep(2.0)

        sc_alice_votes = self.alice.screencap("09_alice_poll_votes_tallied")
        self.log_step(
            "Group Poll Votes Tallied (0x0A)",
            "PASS" if alice_saw_votes else "WARN",
            f"Alice poll tally visibility={alice_saw_votes} (voters submitted={voted_count}/{len(participants)})",
            sc_alice_votes
        )

        # Close Poll on Alice via physical tap on close_poll_button_
        close_clicked = self.alice.click_element(test_tag_prefix="close_poll_button_", text="Close Poll", auto_scroll=True)
        self.sleep(1.5 if not self.args.real_dht else 4.0)
        self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
        alice_closed = close_clicked and (self.alice.wait_for_element(text="Closed", allow_substring=False, timeout=15) or self.args.dry_run)
        sc_alice_closed = self.alice.screencap("09_alice_poll_closed")
        self.log_step(
            "Alice Closed Poll (0x0A)",
            "PASS" if alice_closed else "FAIL",
            f"Alice physically tapped Close Poll -> Closed={alice_closed}",
            sc_alice_closed
        )

        # Verify participants observe the poll transition to Closed via DHT
        for dev in participants:
            dev.close_keyboard()
            dev.scroll_down()
            dev_closed = dev.wait_for_element(
                text="Closed",
                allow_substring=False,
                timeout=poll_timeout,
                sync_chip_tag="chat_sync_chip",
                on_tick=alice_sync_tick
            )
            sc_dev_closed = dev.screencap(f"09_{dev.name.lower()}_poll_closed")
            if dev_closed:
                self.log_step(f"{dev.name} Poll Closed Synced (0x0A)", "PASS", f"{dev.name} observed 'Closed' poll state", sc_dev_closed)
            else:
                self.log_step(f"{dev.name} Poll Closed Synced (0x0A)", "FAIL", f"{dev.name} timed out waiting for poll 'Closed' state", sc_dev_closed)

    def _phase_7_group_voice_notes(self, group_name: str = "PQ_MultiNode_Group"):
        """Verifies Push-To-Talk LPC-10 micro-voice note capture, group broadcast (0x09), and playback."""
        print(f"\n--- PHASE 7: MICRO-VOICE NOTES LPC-10 (0x09) IN '{group_name}' ---", flush=True)
        participants = [dev for dev in (self.bob, self.charlie, self.dave) if dev is not None]
        if not self._ensure_device_in_group_chat(self.alice, group_name):
            self.log_step("Voice Note Setup (0x09)", "FAIL", f"Alice is not in group '{group_name}'")
            return

        rec_started = self.alice.click_element(test_tag="chat_voice_record_button", content_desc="Push-To-Talk Voice Note", auto_scroll=False)
        if not rec_started or not self.alice.wait_for_element(test_tag="chat_voice_send_button", timeout=10):
            sc_fail = self.alice.screencap("10_alice_voice_record_fail")
            self.log_step("Alice Voice Note Recorded (0x09)", "FAIL", "Voice recording bar did not activate on Alice", sc_fail)
            return

        self.sleep(1.0)
        sc_rec = self.alice.screencap("10_alice_voice_recording")
        sent_clicked = self.alice.click_element(test_tag="chat_voice_send_button", content_desc="Send voice note", auto_scroll=False)
        auto_stopped = (not sent_clicked) and (self.alice.find_node(test_tag="chat_voice_send_button") is None)
        self.sleep(2.0 if not self.args.real_dht else 5.0)
        self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
        alice_bubble = (sent_clicked or auto_stopped) and self.alice.wait_for_element(
            test_tag_prefix="voice_note_bubble_",
            timeout=15
        )
        sc_voice_sent = self.alice.screencap("10_alice_voice_sent")
        if alice_bubble:
            self.record_thesis_screenshot(self.alice, "04_poll_and_voice.png")
        self.log_step(
            "Alice Sent Voice Note (0x09)",
            "PASS" if alice_bubble else "FAIL",
            f"Alice recorded synthetic 8 kHz PCM -> LPC-10 (0x09) and rendered bubble={alice_bubble}",
            sc_rec or sc_voice_sent
        )
        if not alice_bubble:
            return

        voice_timeout = 55 if not self.args.real_dht else 110
        alice_sync_tick = lambda: self.alice.click_element(test_tag="chat_sync_chip", capture_on_fail=False, auto_scroll=False)
        for dev in participants:
            if not self._ensure_device_in_group_chat(dev, group_name):
                self.log_step(f"{dev.name} Received Voice Note (0x09)", "FAIL", f"{dev.name} not in group")
                continue
            dev.close_keyboard()
            dev.scroll_down()
            received = dev.wait_for_element(
                test_tag_prefix="voice_note_play_button_",
                timeout=voice_timeout,
                sync_chip_tag="chat_sync_chip",
                on_tick=alice_sync_tick
            ) or dev.wait_for_element(text="PTT", timeout=10, sync_chip_tag="chat_sync_chip")
            if received:
                played = dev.click_element(test_tag_prefix="voice_note_play_button_", content_desc="Play Voice Note", auto_scroll=True)
                self.sleep(0.5)
                sc_voice = dev.screencap(f"10_{dev.name.lower()}_voice_note")
                self.log_step(
                    f"{dev.name} Received & Played Voice Note (0x09)",
                    "PASS" if played else "FAIL",
                    f"{dev.name} received 0x09 voice note and physically tapped play={played}",
                    sc_voice
                )
            else:
                sc_voice_fail = dev.screencap(f"10_{dev.name.lower()}_voice_missing")
                self.log_step(f"{dev.name} Received Voice Note (0x09)", "FAIL", f"{dev.name} did not receive 0x09 voice note within {voice_timeout}s", sc_voice_fail)

    def _drive_rekey_burst(self, start_tx: int) -> Optional[Tuple[int, int]]:
        """Drive real UI sends in bounded batches, waiting for the sender counter between batches."""
        deadline = time.monotonic() + (360 if self.args.real_dht else 240)
        tx = start_tx
        attempt = 0
        # The app commits sends asynchronously. A tap does not imply a counter advance.
        # Send 51 crosses the epoch boundary. Avoid queuing extra old burst messages
        # while the first new-epoch slot is still being committed.
        max_attempts = max((51 - start_tx) * 2 + 25, 110)
        while time.monotonic() < deadline:
            bounds = self.alice.find_node(test_tag="chat_message_input")
            if not bounds:
                return None
            x, y = (bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2
            send_coords = None
            goal = min(tx + 8, 51)
            for _ in range(goal - tx):
                if time.monotonic() >= deadline or attempt >= max_attempts:
                    return None
                attempt += 1
                self.alice.checked("shell", "input", "tap", str(x), str(y))
                self.sleep(0.25)
                self.alice.checked("shell", "input", "text", f"R{attempt:02d}")
                self.sleep(0.25)
                if send_coords is None:
                    self.alice.invalidate_ui_cache()
                    button = self.alice.find_node(test_tag="chat_send_button", content_desc="Send")
                    if not button:
                        return None
                    send_coords = ((button[0] + button[2]) // 2, (button[1] + button[3]) // 2)
                self.alice.checked("shell", "input", "tap", *map(str, send_coords))
                self.sleep(0.9 if self.args.real_dht else 0.32)

            self.alice.close_keyboard()
            last_progress = time.monotonic()
            rotating = False
            while time.monotonic() < deadline:
                state = self.alice.get_group_epoch_and_tx()
                if state:
                    epoch, observed = state
                    if epoch == 2:
                        if observed >= 1:
                            return state
                        rotating = True
                    elif epoch != 1 or observed < tx or observed > 50 or rotating:
                        return None
                    elif observed > tx:
                        tx = observed
                        last_progress = time.monotonic()
                        if tx >= goal:
                            break
                    elif time.monotonic() - last_progress >= 15:
                        # Recover a dropped UI tap only after the observed counter has settled.
                        break
                self.sleep(1.0)
        return None

    def _phase_8_group_50_message_auto_rekey(self, group_name: str = "PQ_MultiNode_Group"):
        """Sends burst messages via physical ADB pixel taps to trigger 50-message group auto-rekey (Epoch 2) across 3/4 emulators."""
        print(f"\n--- PHASE 8: AUTOMATIC 50-MESSAGE GROUP KEY ROTATION IN '{group_name}' ---", flush=True)
        participants = [dev for dev in (self.bob, self.charlie, self.dave) if dev is not None]
        if not self._ensure_device_in_group_chat(self.alice, group_name):
            self.log_step("50-Message Auto-Rekey", "FAIL", f"Alice is not in group '{group_name}'")
            return

        initial = self.alice.get_group_epoch_and_tx()
        if not initial or initial[0] != 1 or not 0 <= initial[1] <= 50:
            self.log_step("50-Message Auto-Rekey Triggered", "FAIL", "Missing initial epoch 1 sender state")
            return

        state = (2, 1) if self.args.dry_run else self._drive_rekey_burst(initial[1])
        sc_epoch2 = self.alice.screencap("11_alice_epoch2_rekey")
        if not state or state[0] != 2 or state[1] < 1:
            self.log_step("50-Message Auto-Rekey Triggered", "FAIL", "Sender did not commit the first epoch 2 message", sc_epoch2)
            return
        self.log_step("50-Message Auto-Rekey Triggered", "PASS", "Alice rotated at the 50-message boundary and committed an epoch 2 send", sc_epoch2)
        self.sleep(2.5 if not self.args.real_dht else 5.0)
        self.sync_if_allowed(self.alice, auto_scroll=False)
        pre_send_tx = state[1]
        post_rekey_msg = f"Epoch2_AutoRekey_Verified_{len(participants) + 1}N"
        self.alice.click_element(test_tag="chat_message_input", auto_scroll=False)
        self.alice.type_text(post_rekey_msg)
        self.sleep(0.4)
        self.alice.click_element(test_tag="chat_send_button", content_desc="Send", auto_scroll=False)
        self.alice.close_keyboard()
        if not self.args.dry_run:
            post_tx_deadline = time.monotonic() + 15.0
            while time.monotonic() < post_tx_deadline:
                current = self.alice.get_group_epoch_and_tx()
                if current and current[0] == 2 and current[1] > pre_send_tx:
                    break
                self.sleep(1.0)
            else:
                self.log_step("Post-Rekey Send", "FAIL", "No sender counter advance for the verification message")
                return
        self.sync_if_allowed(self.alice, auto_scroll=False)
        self.sleep(2.5 if not self.args.real_dht else 6.0)

        # Verify every participant ingests Epoch 2 REKEY and decrypts Alice's post-rekey message
        rekey_timeout = 80 if not self.args.real_dht else 140
        manual = not getattr(self.args, "no_manual_sync", False)
        alice_tick = (lambda: self.sync_if_allowed(self.alice, auto_scroll=False)) if manual else None
        for dev in participants:
            if not self._ensure_device_in_group_chat(dev, group_name):
                self.log_step(f"{dev.name} Post-Rekey Decryption", "FAIL", f"{dev.name} not in group")
                continue
            dev.close_keyboard()
            dev.scroll_down()
            received_epoch2 = dev.wait_for_element(
                text=post_rekey_msg,
                timeout=rekey_timeout,
                sync_chip_tag="chat_sync_chip" if manual else None,
                on_tick=alice_tick
            )
            sc_dev_epoch2 = dev.screencap(f"11_{dev.name.lower()}_post_rekey_epoch2")
            if received_epoch2:
                self.log_step(
                    f"{dev.name} Post-Rekey Delivery (Epoch 2)",
                    "PASS",
                    f"{dev.name} ingested Epoch 2 REKEY and decrypted '{post_rekey_msg}'",
                    sc_dev_epoch2
                )
            else:
                self.log_step(
                    f"{dev.name} Post-Rekey Delivery (Epoch 2)",
                    "FAIL",
                    f"{dev.name} timed out waiting for '{post_rekey_msg}' after 50-message auto-rekey",
                    sc_dev_epoch2
                )

        # Cross-check GroupKeySync logcat evidence on Alice
        if not self.args.dry_run:
            code_lc, out_lc, _ = self.alice.shell("logcat -d -s GroupKeySync")
            if code_lc == 0 and "Rotated sender key" in out_lc:
                self.log_step("GroupKeySync Logcat Evidence", "PASS", "Confirmed 'Rotated sender key' in Alice logcat after 50 messages")
            else:
                self.log_step("GroupKeySync Logcat Evidence", "WARN", "Epoch 2 UI verified; rotated key logcat tag truncated or filtered")

    def _ensure_direct_chat_alice_bob(self) -> bool:
        """Navigates Alice to Bob's direct chat and Bob to Alice's direct chat."""
        if self.args.dry_run:
            return True
        pairs = ((self.alice, "Bob"), (self.bob, "Alice"))
        for dev, peer in pairs:
            dev.wake_and_unlock()
            dev.ensure_app_foreground()
            dev.navigate_to_contact_list()
            opened = dev.click_element(test_tag=f"contact_item_{peer}", text=peer)
            if not opened or not dev.wait_for_element(test_tag="chat_message_input", timeout=20):
                print(f"[{dev.name}] Failed to open direct chat with {peer}", flush=True)
                return False
            dev.close_keyboard()
        return True

    def _phase_network_loss_and_doze_recovery(self):
        """Tests message delivery after network outage and after Android Doze idle mode."""
        print("\n--- PHASE: NETWORK LOSS & DOZE DELIVERY RECOVERY ---", flush=True)
        no_sync = getattr(self.args, "no_manual_sync", False)
        sync_tag = None if no_sync else "chat_sync_chip"
        timeout = 180 if no_sync else 75

        if not self._ensure_direct_chat_alice_bob():
            if getattr(self.args, "verify_network_loss", False):
                self.log_step("Network Loss Recovery", "FAIL", "Could not open direct chat between Alice and Bob")
            if getattr(self.args, "verify_doze_delivery", False):
                self.log_step("Post-Doze Delivery", "FAIL", "Could not open direct chat between Alice and Bob")
            return

        alice_tick = None if no_sync else (lambda: self.sync_if_allowed(self.alice, auto_scroll=False))

        if getattr(self.args, "verify_network_loss", False):
            net_msg = "NetLoss_Recovery_Msg_PQC"
            restart = getattr(self.args, "verify_process_restart", False)
            if self.args.dry_run:
                self.log_step("Network Loss Recovery", "PASS", f"Dry-run: verified delivery of '{net_msg}' after outage")
                if restart:
                    self.log_step("Offline process restart", "PASS", "Dry-run: receiver relaunched")
            else:
                package = "org.pqchat.dht"
                try:
                    for network in ("wifi", "data"):
                        self.bob.checked("shell", "svc", network, "disable")
                    self.sleep(2.0)
                    if restart:
                        old_pid = self.bob.checked("shell", "pidof", package).strip()
                        self.bob.checked("shell", "am", "force-stop", package)
                        # ActivityManager returns before the zygote necessarily reaps the process.
                        for _ in range(20):
                            code, output, _ = self.bob.shell(f"pidof {package}", timeout=3)
                            if code == 1 and not output.strip() and old_pid.isdecimal():
                                break
                            if code != 0 or output.strip() != old_pid:
                                raise RuntimeError("Infrastructure: unexpected pidof result during receiver shutdown")
                            self.sleep(0.25)
                        else:
                            raise RuntimeError("Infrastructure: receiver process did not exit after force-stop")
                    self.alice.ensure_app_foreground()
                    self.alice.click_element(test_tag="chat_message_input", auto_scroll=False)
                    self.alice.type_text(net_msg)
                    self.alice.click_element(test_tag="chat_send_button", content_desc="Send", auto_scroll=False)
                    self.alice.close_keyboard()
                    self.sync_if_allowed(self.alice, auto_scroll=False)
                    self.sleep(4.0)
                    if restart:
                        self.bob.start_app()
                        new_pid = self.bob.checked("shell", "pidof", package).strip()
                        if not new_pid or new_pid == old_pid or not self._ensure_direct_chat_alice_bob():
                            raise RuntimeError("Receiver did not restore its direct chat after process death")
                        if self.bob.find_node(text=net_msg):
                            raise RuntimeError("Unexpected delivery while the receiver was offline")
                        self.log_step("Offline process restart", "PASS", "New process reopened the persisted conversation")
                finally:
                    wifi = self.bob.shell("svc wifi enable")
                    data = self.bob.shell("svc data enable")
                    if wifi[0] or data[0]:
                        raise RuntimeError("Infrastructure: failed to restore emulator connectivity")
                self.sleep(3.0)
                self.bob.ensure_app_foreground()
                ok = self.bob.wait_for_element(text=net_msg, timeout=timeout, sync_chip_tag=sync_tag, on_tick=alice_tick)
                sc = self.bob.screencap("12_bob_network_loss_recovery")
                if ok:
                    self.log_step("Network Loss Recovery", "PASS", f"Bob received '{net_msg}' after network outage", sc)
                else:
                    self.log_step("Network Loss Recovery", "FAIL", f"Bob missed '{net_msg}' after network outage", sc)

        if getattr(self.args, "verify_doze_delivery", False):
            doze_msg = "Post_Doze_Delivery_Msg_PQC"
            if self.args.dry_run:
                self.log_step("Post-Doze Delivery", "PASS", f"Dry-run: verified delivery of '{doze_msg}' after Doze")
            else:
                self.bob.shell("dumpsys battery unplug")
                self.bob.shell("dumpsys deviceidle force-idle")
                _, idle_state, _ = self.bob.shell("dumpsys deviceidle get deep")
                if idle_state.strip() != "IDLE":
                    self.bob.shell("dumpsys deviceidle unforce")
                    self.bob.shell("dumpsys battery reset")
                    raise RuntimeError("Infrastructure: emulator did not enter deep idle")
                self.log_step("Deep idle confirmed", "PASS", "DeviceIdleController reported IDLE")
                print(f"[Bob] Entered Doze deep idle state: {idle_state.strip()}", flush=True)
                self.sleep(2.0)
                self.alice.ensure_app_foreground()
                self.alice.click_element(test_tag="chat_message_input", auto_scroll=False)
                self.alice.type_text(doze_msg)
                self.alice.click_element(test_tag="chat_send_button", content_desc="Send", auto_scroll=False)
                self.alice.close_keyboard()
                self.sync_if_allowed(self.alice, auto_scroll=False)
                self.sleep(5.0)
                self.bob.shell("dumpsys deviceidle unforce")
                self.bob.shell("dumpsys battery reset")
                self.bob.wake_and_unlock()
                self.bob.ensure_app_foreground()
                if not self.bob.find_node(test_tag="chat_message_input"):
                    self.bob.navigate_to_contact_list()
                    self.bob.click_element(test_tag="contact_item_Alice", text="Alice")
                    self.bob.wait_for_element(test_tag="chat_message_input", timeout=15)
                ok = self.bob.wait_for_element(text=doze_msg, timeout=timeout, sync_chip_tag=sync_tag, on_tick=alice_tick)
                sc = self.bob.screencap("13_bob_post_doze_delivery")
                if ok:
                    self.log_step("Post-Doze Delivery", "PASS", f"Bob received and decrypted '{doze_msg}' after exiting Doze", sc)
                else:
                    self.log_step("Post-Doze Delivery", "FAIL", f"Bob missed '{doze_msg}' after exiting Doze", sc)

    def run_blind_republish(self) -> None:
        """Verify on 3 emulators that unrelated Charlie blindly republishes Alice's packet for offline Bob."""
        print("\n--- SCENARIO: 3-EMULATOR BLIND COOPERATIVE REPUBLISH (UNRELATED NODE C) ---", flush=True)
        if self.dry_run:
            self.log_step("SAS 8-Digit Match (alice_bob)", "PASS", "Dry-run: Alice and Bob paired via 8-digit SAS")
            self.log_step("Charlie Zero-Contact Isolation", "PASS", "Dry-run: Charlie has zero contacts")
            self.log_step("Alice -> DHT Offline Message Stored", "PASS", "Dry-run: Alice stored 900B record while Bob offline")
            self.log_step("Charlie Blindly Harvested Foreign Packet", "PASS", "Dry-run: Charlie cached foreign BEP-44 record")
            self.log_step("Alice Offline & DHT Storage Evicted", "PASS", "Dry-run: Alice stopped and DHT cluster evicted")
            self.log_step("Charlie Blindly Republished Foreign Packet", "PASS", "Dry-run: Charlie republished 900B record")
            self.log_step("Bob Decrypted Charlie-Republished Message", "PASS", "Dry-run: Bob decrypted relayed message")
            return

        alice, bob, charlie = self.alice, self.bob, self.charlie
        if charlie is None:
            raise RuntimeError("Blind republish scenario requires 3 emulators (Alice, Bob, Charlie)")
        if not self.dht_cluster.is_healthy():
            raise RuntimeError("Isolated DHT cluster or loopback control endpoint is not answering")

        def read_node_ids(device: AdbDevice) -> Set[str]:
            raw = device.checked("shell", "run-as", "org.pqchat.dht", "cat", "files/blind-republish-e2e-node")
            return {line.strip().lower() for line in raw.splitlines() if re.fullmatch(r"[0-9a-f]{40}", line.strip().lower())}

        def assert_charlie_isolated() -> None:
            charlie.ensure_app_foreground()
            charlie.navigate_to_contact_list()
            if (
                charlie.find_node(test_tag="contact_item_Alice")
                or charlie.find_node(test_tag="contact_item_Bob")
                or charlie.find_node(text="Alice", allow_substring=False)
                or charlie.find_node(text="Bob", allow_substring=False)
            ):
                raise RuntimeError("Charlie unexpectedly contains Alice or Bob in contacts")
            if alice.find_node(test_tag="contact_item_Charlie") or bob.find_node(test_tag="contact_item_Charlie"):
                raise RuntimeError("Alice or Bob unexpectedly contains Charlie in contacts")

        with ExitStack() as cleanup:
            for dev in (alice, bob):
                cleanup.callback(dev.run_cmd, ["shell", "svc", "wifi", "enable"])
                cleanup.callback(dev.run_cmd, ["shell", "svc", "data", "enable"])
            for dev in (alice, bob, charlie):
                cleanup.callback(dev.run_cmd, ["shell", "am", "force-stop", "org.pqchat.dht"])
                cleanup.callback(
                    dev.run_cmd,
                    ["shell", "run-as", "org.pqchat.dht", "rm", "-f", "files/blind-republish-e2e", "files/blind-republish-e2e-node"],
                )

            self._phase_0_init_and_health_check()
            for dev in (alice, bob, charlie):
                if dev.wait_for_dht_peers(min_peers=4, timeout=30.0) < 4:
                    raise RuntimeError(f"{dev.name}: local DHT routing table did not reach 4 peers")

            alice_ids = read_node_ids(alice)
            bob_ids = read_node_ids(bob)
            charlie_ids = read_node_ids(charlie)
            if not (alice_ids and bob_ids and charlie_ids):
                raise RuntimeError("Missing BlindRepublishE2E node ID probe files")
            if (alice_ids & charlie_ids) or (bob_ids & charlie_ids):
                raise RuntimeError("Charlie shares an initial DHT node ID with Alice or Bob")

            # Pair ONLY Alice <-> Bob (Charlie remains completely isolated)
            for dev in (alice, bob, charlie):
                dev.allow_artifact_screenshots = False
            ok_ab = self._perform_pair_handshake(alice, bob, "alice_bob", is_retryable=True)
            if not ok_ab:
                alice.navigate_to_contact_list()
                bob.navigate_to_contact_list()
                self.sleep(2.0)
                ok_ab = self._perform_pair_handshake(alice, bob, "alice_bob_retry")
            for dev in (alice, bob, charlie):
                dev.allow_artifact_screenshots = True
            if not ok_ab:
                raise RuntimeError("Alice <-> Bob PQC handshake failed")

            assert_charlie_isolated()
            self.log_step(
                "Charlie Zero-Contact Isolation",
                "PASS",
                "Verified Charlie has zero contacts and neither Alice nor Bob has Charlie",
            )

            # Open direct chat on Alice & Bob, then clear handshake slot from cluster before offline send
            for dev, peer in ((bob, "Alice"), (alice, "Bob")):
                dev.ensure_app_foreground()
                dev.navigate_to_contact_list()
                if not dev.click_element(test_tag=f"contact_item_{peer}", text=peer):
                    raise RuntimeError(f"{dev.name}: failed to open direct chat with {peer}")
                if not dev.wait_for_element(test_tag="chat_message_input", timeout=20):
                    raise RuntimeError(f"{dev.name}: chat input did not appear")
                dev.close_keyboard()

            pre_send_status = self.dht_cluster.get_control_status()
            pre_send_targets: Set[str] = set((pre_send_status.get("stored_targets") or {}).keys()) | {
                str(evt.get("target_hex", ""))
                for evt in (pre_send_status.get("put_events") or [])
                if isinstance(evt, dict) and evt.get("target_hex")
            }
            self.dht_cluster.evict_all()

            # Take Bob offline before Alice sends the probe message
            bob.checked("shell", "svc", "wifi", "disable")
            bob.checked("shell", "svc", "data", "disable")
            self.sleep(2.0)

            send_start_ms = int(self.dht_cluster.get_control_status().get("now_ms", int(time.time() * 1000))) - 500
            alice.ensure_app_foreground()
            if not alice.click_element(test_tag="chat_message_input", auto_scroll=False):
                raise RuntimeError("Alice: chat_message_input not found")
            alice.type_text(BLIND_REPUBLISH_PROBE_MESSAGE)
            self.sleep(0.3)
            if not alice.click_element(test_tag="chat_send_button", content_desc="Send", auto_scroll=False):
                raise RuntimeError("Alice: chat_send_button not found")
            alice.close_keyboard()
            if not alice.wait_for_element(text=BLIND_REPUBLISH_PROBE_MESSAGE, timeout=20, sync_chip_tag=None):
                raise RuntimeError("Alice: sent probe message bubble did not appear")

            # Wait for Alice's 900B record(s) to stabilize on the emulated DHT cluster
            alice_records: Dict[str, Dict[str, object]] = {}
            previous_targets: Set[str] = set()
            stable_polls = 0
            store_deadline = time.monotonic() + 90.0
            while time.monotonic() < store_deadline:
                alice_ids = read_node_ids(alice)
                status = self.dht_cluster.get_control_status()
                candidate_records = find_alice_stored_records(
                    status,
                    alice_ids,
                    send_start_ms,
                    excluded_targets=pre_send_targets,
                )
                candidate_targets = set(candidate_records.keys())
                if candidate_targets:
                    if candidate_targets == previous_targets:
                        stable_polls += 1
                    else:
                        previous_targets = candidate_targets
                        stable_polls = 1
                    alice_records = candidate_records
                    if stable_polls >= 2:
                        break
                self.sleep(2.0)
            if not alice_records:
                raise RuntimeError("Alice did not store any 900B BEP-44 record in emulated DHT while Bob was offline")

            slot_tokens = {redacted_slot_token(t) for t in alice_records}
            self.log_step(
                "Alice -> DHT Offline Message Stored",
                "PASS",
                f"Alice stored {len(alice_records)} 900B BEP-44 record(s) (tokens={sorted(slot_tokens)}) while Bob offline",
            )

            # Wait for unrelated Charlie to discover and harvest Alice's foreign record(s) via BEP-51 + Decoy GET
            harvest_deadline = time.monotonic() + 180.0
            harvested_confirmed = False
            while time.monotonic() < harvest_deadline:
                charlie_ids = read_node_ids(charlie)
                status = self.dht_cluster.get_control_status()
                get_hits = {
                    str(evt.get("target_hex", ""))
                    for evt in (status.get("get_events") or [])
                    if isinstance(evt, dict)
                    and str(evt.get("sender_node_id", "")) in charlie_ids
                    and int(evt.get("timestamp_ms", 0)) >= send_start_ms
                }
                log_out = charlie.checked("logcat", "-d", "-v", "brief", "-s", "BlindRepublishE2E:I", "*:S")
                harvested_logs, _ = parse_blind_republish_probe_logs(log_out)
                if alice_records.keys() <= get_hits and slot_tokens <= harvested_logs:
                    harvested_confirmed = True
                    break
                self.sleep(3.0)
            if not harvested_confirmed:
                raise RuntimeError("Charlie did not harvest Alice's foreign BEP-44 packet(s) within 180s")

            self.log_step(
                "Charlie Blindly Harvested Foreign Packet",
                "PASS",
                f"Charlie harvested foreign BEP-44 item(s) (tokens={sorted(slot_tokens)}) into BlindRepublishPool",
            )

            # Force-stop Alice and disable her network, then wipe all cluster storage
            alice_ids = read_node_ids(alice)
            alice.checked("shell", "am", "force-stop", "org.pqchat.dht")
            alice.checked("shell", "svc", "wifi", "disable")
            alice.checked("shell", "svc", "data", "disable")
            evict_res = self.dht_cluster.evict_all()
            evicted_at_ms = int(evict_res.get("evicted_at_ms", int(time.time() * 1000)))
            post_evict_status = self.dht_cluster.get_control_status()
            if post_evict_status.get("stored_targets"):
                raise RuntimeError("Emulated DHT cluster still contained records immediately after eviction")

            self.log_step(
                "Alice Offline & DHT Storage Evicted",
                "PASS",
                f"Alice force-stopped/disconnected and {int(evict_res.get('evicted_records', 0))} DHT record(s) evicted",
            )

            # Wait for Charlie's shortened Poisson generator (lambda=1/12 Hz) to blindly republish back to cluster
            republish_deadline = time.monotonic() + 300.0
            republish_confirmed = False
            forbidden_ids = alice_ids | read_node_ids(bob)
            while time.monotonic() < republish_deadline:
                charlie_ids = read_node_ids(charlie)
                status = self.dht_cluster.get_control_status()
                cluster_ok, _ = verify_charlie_republish(
                    status=status,
                    alice_records=alice_records,
                    charlie_node_ids=charlie_ids,
                    forbidden_node_ids=forbidden_ids,
                    evicted_at_ms=evicted_at_ms,
                )
                log_out = charlie.checked("logcat", "-d", "-v", "brief", "-s", "BlindRepublishE2E:I", "*:S")
                _, republished_logs = parse_blind_republish_probe_logs(log_out)
                if cluster_ok and slot_tokens <= republished_logs:
                    republish_confirmed = True
                    break
                self.sleep(3.0)
            if not republish_confirmed:
                raise RuntimeError("Charlie did not blindly republish Alice's evicted record(s) within 300s")

            self.log_step(
                "Charlie Blindly Republished Foreign Packet",
                "PASS",
                f"Charlie blindly republished exact pre-signed 900B record(s) (tokens={sorted(slot_tokens)}) after eviction",
            )

            # Bring Bob back online (Alice remains offline/stopped) and verify autonomous decryption
            bob.checked("shell", "svc", "wifi", "enable")
            bob.checked("shell", "svc", "data", "enable")
            self.sleep(3.0)
            bob.wake_and_unlock()
            bob.ensure_app_foreground()
            if not bob.find_node(test_tag="chat_message_input"):
                bob.navigate_to_contact_list()
                bob.click_element(test_tag="contact_item_Alice", text="Alice")
                bob.wait_for_element(test_tag="chat_message_input", timeout=20)
            bob.close_keyboard()
            if not bob.wait_for_element(text=BLIND_REPUBLISH_PROBE_MESSAGE, timeout=180, sync_chip_tag=None):
                raise RuntimeError("Bob did not autonomously receive and decrypt Charlie-republished message within 180s")

            assert_charlie_isolated()
            sc_bob = bob.screencap("blind_republish_bob_decrypted")
            self.log_step(
                "Bob Decrypted Charlie-Republished Message",
                "PASS",
                "Bob autonomously fetched and decrypted the message republished by unrelated Charlie while Alice was offline",
                sc_bob,
            )

    def _phase_optional_diagnostics(self):
        """Open DiagnosticsScreen on Alice, capture diagnostic screenshots, and navigate back."""
        print("\n--- PHASE: DIAGNOSTICS & TELEMETRY ---", flush=True)
        try:
            self.alice.ensure_app_foreground()
            self.alice.navigate_to_contact_list()
            self.alice.click_element(test_tag="contact_list_diagnostics_button", content_desc="Diagnostics")
            self.sleep(1.5)
            self.record_thesis_screenshot(self.alice, "05_diagnostics.png")
            sc_diag = self.alice.screencap("09_alice_diagnostics")
            if not self.alice.click_element(test_tag="diagnostics_back_button", content_desc="Back", capture_on_fail=False):
                self.alice.navigate_to_contact_list()
            if not self.args.real_dht and self.should_capture_thesis_screenshots():
                self._capture_export_screen()
            self.log_step("Diagnostics Inspected", "PASS", "DHT metrics, routing table, and storage inspected", sc_diag)
        except Exception as e:
            self.log_step("Diagnostics Optional", "WARN", f"Skipped: {e}")

    def _capture_export_screen(self):
        """Show the empty export form on a clean emulator without enabling research or writing an export."""
        dev = self.alice
        if self.args.dry_run:
            self.record_thesis_screenshot(dev, "07_research_export.png")
            return
        try:
            dev.navigate_to_contact_list()
            if not dev.click_element(test_tag="contact_list_settings_button", auto_scroll=False):
                return
            if not self._click_setting(dev, "settings_open_export_research_data_button"):
                return
            if dev.wait_for_element(test_tag="export_research_back_button", timeout=10):
                self.record_thesis_screenshot(dev, "07_research_export.png")
                dev.back()
        finally:
            dev.navigate_to_contact_list()

    def _click_pin_setting(self, tag: str) -> bool:
        """Open a PIN control on the test device used for duress verification."""
        return self._click_setting(self.bob, tag)

    def _click_setting(self, device: AdbDevice, tag: str) -> bool:
        """Scroll with overlapping viewports and keep the target clear of system bars."""
        height = device.screen_height
        x = device.screen_width // 2
        for _ in range(40):
            bounds = device.find_node(test_tag=tag)
            if bounds:
                center = (bounds[1] + bounds[3]) // 2
                if height * 0.16 <= center <= height * 0.86:
                    return device.click_element(test_tag=tag, auto_scroll=False)
                # A full fling here can carry the button past the opposite edge.
                distance = 0.18 if center > height / 2 else -0.18
            else:
                distance = 0.38
            device.swipe(x, int(height * 0.65), x, int(height * (0.65 - distance)), 750)
            self.sleep(0.5)
        return False

    def _phase_thesis_decoy_notes(self):
        """Configures Primary + Duress PIN on Bob, triggers DecoyNotesScreen, and captures 06_decoy_notes.png.

        Runs at the very end of full scenarios because triggering Duress PIN wipes Bob's Keystore master key.
        """
        print("\n--- PHASE: DURESS PIN & DECOY NOTES THESIS CAPTURE ---", flush=True)
        if self.args.dry_run:
            sc_decoy = self.record_thesis_screenshot(self.bob, "06_decoy_notes.png")
            self.log_step(
                "Duress PIN & DecoyNotesScreen",
                "PASS",
                "Dry-run: configured PIN/Duress PIN physically and captured 06_decoy_notes.png",
                sc_decoy,
            )
            return

        try:
            self.bob.wake_and_unlock()
            self.bob.ensure_app_foreground()
            self.bob.navigate_to_contact_list()
            if not self.bob.click_element(test_tag="contact_list_settings_button", auto_scroll=False):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "Could not open Settings on Bob")
                return
            self.sleep(1.0)

            if not self._click_pin_setting("settings_pin_setup_button"):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "Could not find settings_pin_setup_button on Bob")
                self.bob.navigate_to_contact_list()
                return
            if not self.bob.wait_for_element(test_tag="pin_dialog_input", timeout=10):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "PIN dialog input did not appear")
                self.bob.navigate_to_contact_list()
                return
            self.bob.click_element(test_tag="pin_dialog_input", auto_scroll=False)
            self.bob.type_text("1234", clear_first=False)
            self.bob.click_element(test_tag="pin_dialog_confirm_button", auto_scroll=False)
            self.sleep(0.6)

            if not self._click_pin_setting("settings_duress_pin_setup_button"):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "Could not find settings_duress_pin_setup_button")
                self.bob.navigate_to_contact_list()
                return
            if not self.bob.wait_for_element(test_tag="duress_pin_dialog_input", timeout=10):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "Duress PIN dialog input did not appear")
                self.bob.navigate_to_contact_list()
                return
            self.bob.click_element(test_tag="duress_pin_dialog_input", auto_scroll=False)
            self.bob.type_text("9999", clear_first=False)
            self.bob.click_element(test_tag="duress_pin_dialog_confirm_button", auto_scroll=False)
            self.sleep(0.6)

            self.bob.click_element(test_tag="settings_back_button", auto_scroll=False)
            if not self.bob.wait_for_element(test_tag="pin_key_9", timeout=15):
                self.log_step("Duress PIN & DecoyNotesScreen", "WARN", "BiometricLockScreen keypad did not appear")
                return

            for _ in range(4):
                self.bob.click_element(test_tag="pin_key_9", auto_scroll=False)
                self.sleep(0.15)
            self.bob.click_element(test_tag="pin_unlock_button", auto_scroll=False)

            decoy_ok = self.bob.wait_for_element(test_tag="decoy_notes_empty_text", timeout=15) or self.bob.wait_for_element(
                text="Personal Notes", timeout=5
            )
            self.sleep(0.5)
            sc_decoy = self.record_thesis_screenshot(self.bob, "06_decoy_notes.png")
            sc_step = self.bob.screencap("14_bob_decoy_notes")
            self.log_step(
                "Duress PIN & DecoyNotesScreen",
                "PASS" if decoy_ok else "WARN",
                f"Entered Duress PIN via physical keypad taps; DecoyNotesScreen displayed={decoy_ok}",
                sc_step or sc_decoy,
            )
        except Exception as e:
            self.log_step("Duress PIN & DecoyNotesScreen", "WARN", f"Skipped due to error: {e}")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse and validate CLI arguments for the multi-emulator E2E orchestrator."""
    parser = argparse.ArgumentParser(description="PQChat.DHT E2E Multi-Emulator Orchestrator")
    parser.add_argument("--alice", default="emulator-5554", help="ADB serial for Alice emulator")
    parser.add_argument("--bob", default="emulator-5556", help="ADB serial for Bob emulator")
    parser.add_argument("--charlie", default="emulator-5558", help="ADB serial for Charlie emulator")
    parser.add_argument("--dave", default="emulator-5560", help="ADB serial for Dave emulator")
    parser.add_argument("--nodes", type=int, default=3, choices=[2, 3, 4], help="Number of emulator nodes to test (2, 3, or 4)")
    parser.add_argument("--pairing-receiver", help="Test-only sharesheet receiver APK for release phases")
    parser.add_argument("--apk", default="app/build/outputs/apk/debug/app-debug.apk", help="Application APK to install and exercise")
    parser.add_argument("--output-dir", default="build/e2e-screenshots", help="Directory to save screenshots and report")
    parser.add_argument("--emulator-logs-dir", help="Directory containing emulator process logs to snapshot and audit")
    parser.add_argument("--skip-install", action="store_true", help="Skip APK install if already deployed")
    parser.add_argument("--full", action="store_true", help="Run additional optional phases (reactions, diagnostics)")
    parser.add_argument("--basic", action="store_true", help="Run a reduced smoke test: direct chat for 2 nodes, two-turn group chat for 3/4 nodes")
    parser.add_argument("--dry-run", action="store_true", help="Simulate execution without running ADB commands")
    parser.add_argument("--skip-debloat", action="store_true", help="Skip debloat if emulators were already prepared")
    parser.add_argument("--real-dht", action="store_true", help="Run against real BitTorrent Mainline DHT network instead of simulated local cluster")
    parser.add_argument("--e2e-fast-mode", action="store_true", default=True, help="Enable deterministic fast traffic & polling mode (default: True)")
    parser.add_argument("--no-fast-mode", action="store_false", dest="e2e_fast_mode", help="Disable fast traffic & polling mode (production scheduler)")
    parser.add_argument("--no-manual-sync", action="store_true", default=False, help="Forbid tapping manual Sync chip (rely strictly on production scheduler)")
    parser.add_argument("--verify-cover-ack", action="store_true", default=True, help="Require real sender Cover-ACK state assertion")
    parser.add_argument("--verify-process-restart", action="store_true", help="Restart the receiver during the emulated outage")
    parser.add_argument("--verify-network-loss", action="store_true", default=False, help="Run and require network outage recovery assertion")
    parser.add_argument("--verify-doze-delivery", action="store_true", default=False, help="Run and require post-Doze delivery assertion")
    parser.add_argument("--capture-thesis-screenshots", action="store_true", default=True, help="Capture numbered thesis screenshots into thesis_screenshots/ (default: True)")
    parser.add_argument("--no-thesis-screenshots", action="store_false", dest="capture_thesis_screenshots", help="Disable thesis_screenshots/ capture")
    parser.add_argument("--network-profile", choices=NETWORK_PROFILES,
                        help="Run the Linux mobile chaos scenario on two disposable emulators")
    parser.add_argument("--transport-faults", action="store_true",
                        help="Cut transport ports and inject coordinate gestures on two disposable rootable emulators")
    parser.add_argument("--blind-republish", action="store_true",
                        help="Verify on 3 emulators that unrelated Charlie blindly republishes Alice's packet for offline Bob")
    parser.add_argument("--packet-loss", type=int, default=30, help="Percentage of testbed replies to drop")
    parser.add_argument("--byzantine-profile", default="none",
                        choices=["none", "lying_storage", "tampering_stale", "sybil_eclipse_blackhole", "combined_byzantine"],
                        help="Enable Byzantine node faults on the isolated local DHT cluster")
    parser.add_argument("--byzantine-fraction", type=float, default=0.30,
                        help="Fraction of non-bootstrap local DHT nodes exhibiting Byzantine behavior")
    parser.add_argument("--churn-interval-seconds", type=float, default=0.0,
                        help="Automated node-restart churn interval in seconds on the local DHT cluster")
    parser.add_argument("--churn-fraction", type=float, default=0.0,
                        help="Fraction of local DHT nodes restarted per churn interval")
    parser.add_argument("--run-monkey-fuzz", action="store_true",
                        help="Run controlled Android Monkey UI fuzzing after functional phases")
    parser.add_argument("--live-phase", default="all",
                        choices=["all", "core", "groups_media_privacy", "background_audit"],
                        help="Select sequential verification phase for Tier 3 Live DHT release testing")
    args = parser.parse_args(argv)
    if args.verify_process_restart and (
        not args.verify_network_loss or args.live_phase != "all" or args.real_dht
        or args.blind_republish or args.network_profile or args.transport_faults
    ):
        parser.error("Process restart requires an isolated network loss scenario")
    if args.live_phase in PHASE_NODES and not args.dry_run:
        if (not args.real_dht or args.nodes != PHASE_NODES[args.live_phase] or args.skip_install
                or not args.pairing_receiver or not Path(args.pairing_receiver).is_file()
                or not args.apk or not Path(args.apk).is_file()):
            parser.error("Live release phases require real DHT, the expected devices, signed APK and test receiver")
    if args.blind_republish:
        if (args.nodes != 3 or args.real_dht or args.network_profile or args.transport_faults
                or (not args.dry_run and len({args.alice, args.bob, args.charlie}) != 3)):
            parser.error("Blind republish requires 3 distinct emulators and the isolated DHT testbed")
        args.e2e_fast_mode = False
        args.no_manual_sync = True
        args.capture_thesis_screenshots = False
    if args.transport_faults:
        if (args.nodes != 2 or args.real_dht or args.network_profile or args.dry_run
                or args.alice == args.bob
                or not all(re.fullmatch(r"emulator-\d+", serial) for serial in (args.alice, args.bob))):
            parser.error("Transport faults require two distinct live emulators and the isolated DHT testbed")
        args.e2e_fast_mode = True
        args.no_manual_sync = True
        args.capture_thesis_screenshots = False
    if args.network_profile:
        if args.nodes != 2 or args.real_dht or args.dry_run or not 0 <= args.packet_loss <= 100:
            parser.error("Chaos requires two live emulators, the local testbed and 0..100 percent loss")
        args.e2e_fast_mode = False
    return args


if __name__ == "__main__":
    args = parse_args()
    orchestrator = MultiEmulatorOrchestrator(args)
    success = orchestrator.run()
    sys.exit(0 if success else 1)
