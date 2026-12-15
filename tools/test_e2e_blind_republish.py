"""Unit and loopback integration tests for 3-emulator blind cooperative republishing."""

import asyncio
import hashlib
import json
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

#: Path to the ``tools/`` directory added to ``sys.path`` for testbed imports.
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from tools import e2e_emulator_orchestrator as e2e
from testbed import bencode
from testbed import ed25519
from testbed.dht_cluster import run_cluster_server


def _reserve_udp_block(count: int = 10) -> int:
    """Finds an available contiguous block of localhost UDP ports for cluster testing."""
    for base in range(36000, 46000, 20):
        sockets = []
        ok = True
        for offset in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind(("127.0.0.1", base + offset))
                sockets.append(s)
            except OSError:
                ok = False
                break
        for s in sockets:
            s.close()
        if ok:
            return base
    raise RuntimeError("Unable to reserve a contiguous block of localhost UDP ports")


def _reserve_tcp_port() -> int:
    """Reserves an ephemeral localhost TCP port for the loopback control HTTP server."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _udp_krpc(host: str, port: int, payload: dict) -> dict:
    """Sends a single bencoded KRPC query over UDP and returns the decoded response dictionary."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(bencode.bencode(payload), (host, port))
        raw, _ = sock.recvfrom(4096)
        return bencode.bdecode(raw)
    finally:
        sock.close()


class BlindRepublishVerificationTest(unittest.TestCase):
    """Tests blind republish log parsing, cluster verification, loopback relay, and dry-run E2E."""

    def test_redacted_token_and_log_parser(self):
        """Verify redacted_slot_token and parse_blind_republish_probe_logs extract matching tokens."""
        target_hex = "ab" * 20
        token = e2e.redacted_slot_token(target_hex)
        self.assertEqual(token, hashlib.sha256(target_hex.encode("utf-8")).hexdigest()[:16])

        log_output = (
            f"I/BlindRepublishE2E: harvested {token} 1 1\n"
            f"I/BlindRepublishE2E: republished {token} 900 true\n"
            "I/BlindRepublishE2E: republished deadbeef01234567 900 false\n"
        )
        harvested, republished = e2e.parse_blind_republish_probe_logs(log_output)
        self.assertEqual(harvested, {token})
        self.assertEqual(republished, {token})

    def test_find_alice_records_and_verify_charlie_republish_positive_and_negative(self):
        """Verify positive and negative validation of Charlie's post-eviction blind republish."""
        alice_id = "aa" * 20
        bob_id = "bb" * 20
        charlie_id = "cc" * 20
        target_hex = "12" * 20
        v_hash = "01" * 32
        k_hash = "02" * 32
        sig_hash = "03" * 32

        initial_status = {
            "stored_targets": {
                target_hex: {
                    "replicas": 1,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                }
            },
            "put_events": [
                {
                    "event": "put",
                    "timestamp_ms": 1000,
                    "sender_node_id": alice_id,
                    "target_hex": target_hex,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                }
            ],
        }
        alice_records = e2e.find_alice_stored_records(initial_status, {alice_id}, since_ms=900)
        self.assertEqual(set(alice_records.keys()), {target_hex})

        valid_after = {
            "stored_targets": dict(initial_status["stored_targets"]),
            "put_events": [
                *initial_status["put_events"],
                {
                    "event": "put",
                    "timestamp_ms": 2500,
                    "sender_node_id": charlie_id,
                    "target_hex": target_hex,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                },
            ],
        }
        ok, targets = e2e.verify_charlie_republish(
            valid_after,
            alice_records,
            charlie_node_ids={charlie_id},
            forbidden_node_ids={alice_id, bob_id},
            evicted_at_ms=2000,
        )
        self.assertTrue(ok)
        self.assertEqual(targets, [target_hex])

        # Negative 1: pre-eviction timestamp only
        pre_eviction_only = {
            "stored_targets": dict(initial_status["stored_targets"]),
            "put_events": [
                {**valid_after["put_events"][1], "timestamp_ms": 1500}
            ],
        }
        self.assertFalse(e2e.verify_charlie_republish(
            pre_eviction_only, alice_records, {charlie_id}, {alice_id, bob_id}, evicted_at_ms=2000
        )[0])

        # Negative 2: forbidden node (Alice) republished after eviction
        forbidden_republish = {
            "stored_targets": dict(initial_status["stored_targets"]),
            "put_events": [
                valid_after["put_events"][1],
                {**valid_after["put_events"][1], "sender_node_id": alice_id},
            ],
        }
        self.assertFalse(e2e.verify_charlie_republish(
            forbidden_republish, alice_records, {charlie_id}, {alice_id, bob_id}, evicted_at_ms=2000
        )[0])

        # Negative 3: tampered v_sha256 or sig_sha256
        tampered_sig = {
            "stored_targets": {target_hex: {**initial_status["stored_targets"][target_hex], "sig_sha256": "ff" * 32}},
            "put_events": [
                {**valid_after["put_events"][1], "sig_sha256": "ff" * 32}
            ],
        }
        self.assertFalse(e2e.verify_charlie_republish(
            tampered_sig, alice_records, {charlie_id}, {alice_id, bob_id}, evicted_at_ms=2000
        )[0])

        # Negative 4: missing from stored_targets
        missing_stored = {"stored_targets": {}, "put_events": valid_after["put_events"]}
        self.assertFalse(e2e.verify_charlie_republish(
            missing_stored, alice_records, {charlie_id}, {alice_id, bob_id}, evicted_at_ms=2000
        )[0])

    def test_find_alice_stored_records_excludes_preexisting_handshake_slot(self):
        """Ensure pre-existing handshake slots blindly republished at stale seq are excluded."""
        alice_id = "aa" * 20
        charlie_id = "cc" * 20
        handshake_target = "b4" * 20
        probe_target = "1b" * 20
        v_hash = "01" * 32
        k_hash = "02" * 32
        sig_hash = "03" * 32

        status_after_send = {
            "stored_targets": {
                handshake_target: {
                    "replicas": 4,
                    "seq": 5,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                },
                probe_target: {
                    "replicas": 4,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                },
            },
            "put_events": [
                {
                    "event": "put",
                    "timestamp_ms": 1100,
                    "sender_node_id": alice_id,
                    "target_hex": handshake_target,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                },
                {
                    "event": "put",
                    "timestamp_ms": 1200,
                    "sender_node_id": alice_id,
                    "target_hex": probe_target,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                },
            ],
        }
        selected = e2e.find_alice_stored_records(
            status_after_send,
            {alice_id},
            since_ms=1000,
            excluded_targets={handshake_target},
        )
        self.assertEqual(set(selected.keys()), {probe_target})

        after_charlie = {
            "stored_targets": {probe_target: status_after_send["stored_targets"][probe_target]},
            "put_events": [
                {
                    "event": "put",
                    "timestamp_ms": 2500,
                    "sender_node_id": charlie_id,
                    "target_hex": probe_target,
                    "seq": 1,
                    "v_size": 900,
                    "v_sha256": v_hash,
                    "k_sha256": k_hash,
                    "sig_sha256": sig_hash,
                }
            ],
        }
        ok, targets = e2e.verify_charlie_republish(
            after_charlie,
            selected,
            charlie_node_ids={charlie_id},
            forbidden_node_ids={alice_id},
            evicted_at_ms=2000,
        )
        self.assertTrue(ok)
        self.assertEqual(targets, [probe_target])

    def test_loopback_cluster_bep51_evict_and_charlie_republish(self):
        """Exercise real UDP BEP-44/BEP-51 + HTTP control eviction and blind republish verification."""
        base_port = _reserve_udp_block(10)
        control_port = _reserve_tcp_port()
        loop_holder = {}
        ready = threading.Event()

        def _run():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop_holder["loop"] = loop
            task = loop.create_task(
                run_cluster_server(
                    host="127.0.0.1",
                    base_port=base_port,
                    num_nodes=10,
                    advertised_ip="127.0.0.1",
                    control_port=control_port,
                )
            )
            loop_holder["task"] = task
            ready.set()
            try:
                loop.run_until_complete(task)
            except asyncio.CancelledError:
                pass
            finally:
                loop.close()

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        ready.wait(timeout=5.0)

        try:
            # Wait until HTTP control endpoint responds
            status = None
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{control_port}/status", timeout=1.0) as resp:
                        status = json.loads(resp.read().decode("utf-8"))
                        break
                except Exception:
                    threading.Event().wait(0.1)
            self.assertIsNotNone(status)

            alice_nid = b"\x0a" * 20
            charlie_nid = b"\x0c" * 20
            pk, sk = ed25519.generate_keypair(b"\x55" * 32)
            target = ed25519.compute_target(pk)
            v = b"Z" * 900
            sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1, None))

            # Alice puts 900B record onto node 0
            get_resp = _udp_krpc("127.0.0.1", base_port, {
                "t": b"a1", "y": b"q", "q": b"get", "ro": 1, "a": {"id": alice_nid, "target": target}
            })
            token = get_resp["r"]["token"]
            _udp_krpc("127.0.0.1", base_port, {
                "t": b"a2",
                "y": b"q",
                "q": b"put",
                "a": {"id": alice_nid, "token": token, "v": v, "k": pk, "sig": sig, "seq": 1},
            })

            with urllib.request.urlopen(f"http://127.0.0.1:{control_port}/status", timeout=2.0) as resp:
                status_after_alice = json.loads(resp.read().decode("utf-8"))
            alice_records = e2e.find_alice_stored_records(status_after_alice, {alice_nid.hex()}, since_ms=0)
            self.assertIn(target.hex(), alice_records)

            # Charlie samples via BEP-51 and fetches exact signed payload
            sample_resp = _udp_krpc("127.0.0.1", base_port, {
                "t": b"c1", "y": b"q", "q": b"sample_infohashes", "ro": 1, "a": {"id": charlie_nid, "target": b"\x99" * 20}
            })
            self.assertEqual(sample_resp["r"]["samples"], target)

            charlie_get = _udp_krpc("127.0.0.1", base_port, {
                "t": b"c2", "y": b"q", "q": b"get", "ro": 1, "a": {"id": charlie_nid, "target": target}
            })
            self.assertEqual(charlie_get["r"]["v"], v)
            charlie_token = charlie_get["r"]["token"]

            # Evict cluster storage
            evict_req = urllib.request.Request(f"http://127.0.0.1:{control_port}/evict", data=b"{}", method="POST")
            with urllib.request.urlopen(evict_req, timeout=2.0) as resp:
                evict_body = json.loads(resp.read().decode("utf-8"))
            self.assertGreaterEqual(evict_body["evicted_records"], 1)
            evicted_at_ms = int(evict_body["evicted_at_ms"])

            with urllib.request.urlopen(f"http://127.0.0.1:{control_port}/status", timeout=2.0) as resp:
                status_empty = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(status_empty["stored_targets"], {})

            # Charlie blindly republishes exact pre-signed payload
            _udp_krpc("127.0.0.1", base_port, {
                "t": b"c3",
                "y": b"q",
                "q": b"put",
                "a": {"id": charlie_nid, "token": charlie_token, "v": v, "k": pk, "sig": sig, "seq": 1},
            })

            with urllib.request.urlopen(f"http://127.0.0.1:{control_port}/status", timeout=2.0) as resp:
                status_republished = json.loads(resp.read().decode("utf-8"))
            ok, targets = e2e.verify_charlie_republish(
                status_republished,
                alice_records,
                charlie_node_ids={charlie_nid.hex()},
                forbidden_node_ids={alice_nid.hex()},
                evicted_at_ms=evicted_at_ms,
            )
            self.assertTrue(ok)
            self.assertEqual(targets, [target.hex()])
        finally:
            loop = loop_holder.get("loop")
            task = loop_holder.get("task")
            if loop is not None and task is not None:
                loop.call_soon_threadsafe(task.cancel)
            thread.join(timeout=5.0)

    def test_blind_republish_dry_run_emits_all_required_assertions(self):
        """Verify orchestrator --blind-republish --nodes 3 --dry-run passes with clean JUnit XML."""
        with tempfile.TemporaryDirectory() as tmpdir:
            args = e2e.parse_args(["--blind-republish", "--nodes", "3", "--dry-run", "--output-dir", tmpdir])
            self.assertFalse(args.e2e_fast_mode)
            self.assertTrue(args.no_manual_sync)
            orch = e2e.MultiEmulatorOrchestrator(args)
            self.assertTrue(orch.run())
            junit_path = Path(tmpdir) / "junit-e2e.xml"
            self.assertTrue(junit_path.is_file())
            tree = ET.parse(junit_path)
            self.assertEqual(tree.getroot().attrib.get("failures"), "0")
            passed_steps = {entry["step"] for entry in orch.report_entries if entry["status"] == "PASS"}
            for expected in e2e.BLIND_REPUBLISH_ASSERTIONS:
                self.assertIn(expected, passed_steps)


if __name__ == "__main__":
    unittest.main()
