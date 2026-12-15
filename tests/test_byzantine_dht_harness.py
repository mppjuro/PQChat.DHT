#!/usr/bin/env python3
"""Unit tests for Byzantine/Adversarial DHT node modes and harness verification."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.dht_harness.byzantine_dht_harness import run_all_scenarios
from tools.testbed import bencode, ed25519
from tools.testbed.dht_node import DhtNode


def _decode_krpc_resp(raw: bytes | None) -> dict:
    assert raw is not None
    return bencode.bdecode(raw)


def _signed_put_packet(node: DhtNode, sender_ip: str, sender_port: int, now_ms: int, sk: bytes, pk: bytes, payload: bytes, seq: int) -> bytes:
    token = node._generate_token(sender_ip)
    sign_data = bencode.encode_bep44_sign_data(payload, seq)
    sig = ed25519.sign(sk, sign_data)
    pkt = bencode.bencode(
        {
            "t": b"p1",
            "y": "q",
            "q": "put",
            "a": {
                "id": b"\x01" * 20,
                "token": token,
                "k": pk,
                "sig": sig,
                "seq": seq,
                "v": payload,
            },
        }
    )
    return pkt


class ByzantineDhtNodeTests(unittest.TestCase):
    """Tests individual Byzantine/faulty behaviors on ``DhtNode``."""

    def test_ack_and_drop_emits_put_ack_but_never_stores(self):
        node = DhtNode(node_id=b"\x10" * 20, ip="127.0.0.1", port=39001, byzantine_behavior="ack_and_drop")
        pk, sk = ed25519.generate_keypair(b"\x21" * 32)
        pkt = _signed_put_packet(node, "127.0.0.1", 40000, 1000, sk, pk, b"X" * 900, seq=1)
        resp = _decode_krpc_resp(node.handle_krpc_message(pkt, "127.0.0.1", 40000, current_time_ms=1000))
        self.assertEqual(resp["y"], b"r")
        self.assertEqual(len(node.storage), 0)
        self.assertEqual(node.get_fault_stats()["lying_storage_acks"], 1)

    def test_ack_and_evict_on_get_drops_record_on_first_fetch(self):
        node = DhtNode(node_id=b"\x11" * 20, ip="127.0.0.1", port=39002, byzantine_behavior="ack_and_evict_on_get")
        pk, sk = ed25519.generate_keypair(b"\x22" * 32)
        pkt = _signed_put_packet(node, "127.0.0.1", 40001, 1000, sk, pk, b"Y" * 900, seq=1)
        resp = _decode_krpc_resp(node.handle_krpc_message(pkt, "127.0.0.1", 40001, current_time_ms=1000))
        self.assertEqual(resp["y"], b"r")
        self.assertEqual(len(node.storage), 1)

        target = hashlib.sha1(pk).digest()
        get_pkt = bencode.bencode({"t": b"g1", "y": "q", "q": "get", "a": {"id": b"\x02" * 20, "target": target}})
        get_resp = _decode_krpc_resp(node.handle_krpc_message(get_pkt, "127.0.0.1", 40001, current_time_ms=1050))
        self.assertNotIn("v", get_resp["r"])
        self.assertEqual(len(node.storage), 0)

    def test_stale_replay_serves_outdated_seq(self):
        node = DhtNode(node_id=b"\x12" * 20, ip="127.0.0.1", port=39003, byzantine_behavior="stale_replay")
        pk, sk = ed25519.generate_keypair(b"\x23" * 32)
        pkt1 = _signed_put_packet(node, "127.0.0.1", 40002, 1000, sk, pk, b"A" * 900, seq=1)
        node.handle_krpc_message(pkt1, "127.0.0.1", 40002, current_time_ms=1000)
        pkt2 = _signed_put_packet(node, "127.0.0.1", 40002, 1100, sk, pk, b"B" * 900, seq=2)
        node.handle_krpc_message(pkt2, "127.0.0.1", 40002, current_time_ms=1100)

        target = hashlib.sha1(pk).digest()
        get_pkt = bencode.bencode({"t": b"g2", "y": "q", "q": "get", "a": {"id": b"\x03" * 20, "target": target}})
        get_resp = _decode_krpc_resp(node.handle_krpc_message(get_pkt, "127.0.0.1", 40002, current_time_ms=1200))
        self.assertEqual(get_resp["r"]["seq"], 1)
        self.assertEqual(get_resp["r"]["v"], b"A" * 900)
        self.assertGreaterEqual(node.get_fault_stats()["stale_replays"], 1)

    def test_data_tampering_corrupts_returned_payload(self):
        node = DhtNode(node_id=b"\x13" * 20, ip="127.0.0.1", port=39004, byzantine_behavior="data_tampering")
        pk, sk = ed25519.generate_keypair(b"\x24" * 32)
        orig = b"Z" * 900
        pkt = _signed_put_packet(node, "127.0.0.1", 40003, 1000, sk, pk, orig, seq=1)
        node.handle_krpc_message(pkt, "127.0.0.1", 40003, current_time_ms=1000)

        target = hashlib.sha1(pk).digest()
        get_pkt = bencode.bencode({"t": b"g3", "y": "q", "q": "get", "a": {"id": b"\x04" * 20, "target": target}})
        get_resp = _decode_krpc_resp(node.handle_krpc_message(get_pkt, "127.0.0.1", 40003, current_time_ms=1100))
        self.assertNotEqual(get_resp["r"]["v"], orig)
        self.assertGreaterEqual(node.get_fault_stats()["tampered_gets"], 1)

    def test_blackhole_routing_nat_ttl_and_restart(self):
        node = DhtNode(
            node_id=b"\x14" * 20,
            ip="127.0.0.1",
            port=39005,
            byzantine_behavior="blackhole_routing",
            restrictive_nat_ttl_ms=5000,
        )
        find_pkt = bencode.bencode({"t": b"f1", "y": "q", "q": "find_node", "a": {"id": b"\x05" * 20, "target": b"\x10" * 20}})
        resp = _decode_krpc_resp(node.handle_krpc_message(find_pkt, "127.0.0.1", 40004, current_time_ms=1000))
        self.assertIn("nodes", resp["r"])
        self.assertGreater(len(resp["r"]["nodes"]), 0)

        # Exceeding NAT binding window drops non-ping KRPC packets until ping refreshes pinhole.
        expired_get = bencode.bencode({"t": b"g4", "y": "q", "q": "get", "a": {"id": b"\x05" * 20, "target": b"\x10" * 20}})
        self.assertIsNone(node.handle_krpc_message(expired_get, "127.0.0.1", 40004, current_time_ms=7000))
        self.assertEqual(node.get_fault_stats()["nat_expired_drops"], 1)

        # Node restart wipes volatile storage and NAT table.
        node.storage["dummy"] = object()  # type: ignore[assignment]
        evicted = node.restart()
        self.assertEqual(evicted, 1)
        self.assertEqual(len(node.storage), 0)

    def test_byzantine_dht_harness_all_scenarios_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_all_scenarios(Path(tmp))
            self.assertEqual(report["overall_status"], "PASS")
            self.assertEqual(len(report["scenarios"]), 4)
            for scenario in report["scenarios"]:
                self.assertTrue(scenario["passed"], f"Scenario failed: {scenario}")


if __name__ == "__main__":
    unittest.main()
