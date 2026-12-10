"""Unit tests for local DHT testbed routing table isolation."""

from pathlib import Path
import sys
import unittest

#: Path to the ``tools/`` directory added to ``sys.path`` for testbed imports.
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from testbed import bencode
from testbed import ed25519
from testbed.dht_cluster import DhtCluster
from testbed.dht_node import DhtNode


class DhtNodeRoutingTest(unittest.TestCase):
    """Verify read-only and pinned testbed nodes do not pollute routing tables."""

    def _make_node(self, allow_dynamic_peers: bool = True) -> DhtNode:
        """Construct a deterministic local ``DhtNode`` instance for routing tests."""
        return DhtNode(
            node_id=b"\x11" * 20,
            ip="10.0.2.2",
            port=30000,
            allow_dynamic_peers=allow_dynamic_peers,
        )

    def test_ignores_read_only_bep43_leaf_nodes(self):
        """Verify BEP 43 read-only queries (``ro=1``) are not added to the routing table."""
        node = self._make_node(allow_dynamic_peers=True)
        leaf_id = b"\x22" * 20
        target = b"\x33" * 20
        query = bencode.bencode({
            "t": b"aa",
            "y": b"q",
            "q": b"find_node",
            "ro": 1,
            "a": {"id": leaf_id, "target": target},
        })

        resp_raw = node.handle_krpc_message(query, "127.0.0.1", 51234, 1000)
        self.assertIsNotNone(resp_raw)
        self.assertNotIn(leaf_id, node.peers)

        resp = bencode.bdecode(resp_raw)
        self.assertEqual(resp["r"]["nodes"], b"")

    def test_ignores_external_senders_when_dynamic_peers_disabled(self):
        """Verify non-cluster senders are excluded when ``allow_dynamic_peers`` is false."""
        node = self._make_node(allow_dynamic_peers=False)
        cluster_peer_id = b"\x44" * 20
        node.add_peer(cluster_peer_id, "10.0.2.2", 30001)

        nat_leaf_id = b"\x55" * 20
        target = b"\x66" * 20
        get_query = bencode.bencode({
            "t": b"ab",
            "y": b"q",
            "q": b"get",
            "a": {"id": nat_leaf_id, "target": target},
        })

        resp_raw = node.handle_krpc_message(get_query, "127.0.0.1", 54321, 1000)
        self.assertIsNotNone(resp_raw)
        self.assertNotIn(nat_leaf_id, node.peers)

        resp = bencode.bdecode(resp_raw)
        nodes_bytes = resp["r"]["nodes"]
        self.assertEqual(len(nodes_bytes), 26)
        self.assertEqual(nodes_bytes[:20], cluster_peer_id)

    def test_sample_infohashes_returns_stored_targets_without_polluting_routing_table(self):
        """Verify BEP-51 sample_infohashes returns stored 20B targets while ignoring ro=1 senders."""
        node = self._make_node(allow_dynamic_peers=True)
        kp = ed25519.generate_keypair(b"\x01" * 32)
        pk, sk = kp
        target = ed25519.compute_target(pk)
        v = b"A" * 900
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1, None))

        get_raw = node.handle_krpc_message(
            bencode.bencode({"t": b"g1", "y": b"q", "q": b"get", "ro": 1, "a": {"id": b"\x22" * 20, "target": target}}),
            "127.0.0.1",
            51000,
            1000,
        )
        token = bencode.bdecode(get_raw)["r"]["token"]
        node.handle_krpc_message(
            bencode.bencode({
                "t": b"p1",
                "y": b"q",
                "q": b"put",
                "a": {"id": b"\x22" * 20, "token": token, "v": v, "k": pk, "sig": sig, "seq": 1},
            }),
            "127.0.0.1",
            51000,
            1000,
        )

        caller_id = b"\x99" * 20
        sample_raw = node.handle_krpc_message(
            bencode.bencode({
                "t": b"s1",
                "y": b"q",
                "q": b"sample_infohashes",
                "ro": 1,
                "a": {"id": caller_id, "target": b"\x77" * 20},
            }),
            "127.0.0.1",
            52000,
            1500,
        )
        self.assertIsNotNone(sample_raw)
        self.assertNotIn(caller_id, node.peers)
        resp = bencode.bdecode(sample_raw)["r"]
        self.assertEqual(resp["num"], 1)
        self.assertEqual(resp["samples"], target)

    def test_record_ttl_eviction_and_bep44_event_callbacks(self):
        """Verify record_ttl_ms expires stale items, on_bep44_event captures hashes, and evict_all clears storage."""
        events = []
        node = DhtNode(
            node_id=b"\x11" * 20,
            ip="10.0.2.2",
            port=30000,
            record_ttl_ms=500,
            on_bep44_event=events.append,
        )
        pk, sk = ed25519.generate_keypair(b"\x02" * 32)
        target = ed25519.compute_target(pk)
        v = b"B" * 900
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1, None))

        token = bencode.bdecode(node.handle_krpc_message(
            bencode.bencode({"t": b"g1", "y": b"q", "q": b"get", "a": {"id": b"\x22" * 20, "target": target}}),
            "127.0.0.1",
            51000,
            1000,
        ))["r"]["token"]
        node.handle_krpc_message(
            bencode.bencode({
                "t": b"p1",
                "y": b"q",
                "q": b"put",
                "a": {"id": b"\x22" * 20, "token": token, "v": v, "k": pk, "sig": sig, "seq": 1},
            }),
            "127.0.0.1",
            51000,
            1000,
        )
        get_hit_resp = bencode.bdecode(node.handle_krpc_message(
            bencode.bencode({"t": b"g2", "y": b"q", "q": b"get", "a": {"id": b"\x33" * 20, "target": target}}),
            "127.0.0.1",
            51001,
            1200,
        ))["r"]
        self.assertIn("v", get_hit_resp)
        self.assertEqual([e["event"] for e in events], ["put", "get_hit"])
        self.assertEqual(events[0]["target_hex"], target.hex())
        self.assertEqual(events[1]["sender_node_id"], (b"\x33" * 20).hex())

        # Past record_ttl_ms (1000 + 501): stale record must be pruned on next get
        expired_resp = bencode.bdecode(node.handle_krpc_message(
            bencode.bencode({"t": b"g3", "y": b"q", "q": b"get", "a": {"id": b"\x33" * 20, "target": target}}),
            "127.0.0.1",
            51001,
            1501,
        ))["r"]
        self.assertNotIn("v", expired_resp)
        self.assertEqual(len(node.storage), 0)

        from testbed.dht_node import MutableRecord
        cluster = DhtCluster(num_nodes=10, base_port=31000, host="127.0.0.1", seed=7)
        cluster.nodes[0].storage[target.hex()] = MutableRecord(v=v, seq=1, k=pk, sig=sig, salt=None, updated_at_ms=100)
        self.assertEqual(cluster.evict_all(), 1)
        self.assertEqual(len(cluster.snapshot_storage()), 0)

    def test_get_peers_returns_valid_token_and_closest_nodes_without_polluting_peers(self):
        """Verify BEP-5 get_peers returns a valid write token and closest nodes while ignoring ro=1."""
        node = self._make_node(allow_dynamic_peers=True)
        cluster_peer_id = b"\x44" * 20
        node.add_peer(cluster_peer_id, "10.0.2.2", 30001)

        pk, sk = ed25519.generate_keypair(b"\x03" * 32)
        target = ed25519.compute_target(pk)
        caller_id = b"\x88" * 20
        get_peers_raw = node.handle_krpc_message(
            bencode.bencode({
                "t": b"gp1",
                "y": b"q",
                "q": b"get_peers",
                "ro": 1,
                "a": {"id": caller_id, "info_hash": target},
            }),
            "127.0.0.1",
            52001,
            1000,
        )
        self.assertIsNotNone(get_peers_raw)
        self.assertNotIn(caller_id, node.peers)

        resp = bencode.bdecode(get_peers_raw)["r"]
        token = resp.get("token")
        self.assertIsInstance(token, bytes)
        self.assertTrue(1 <= len(token) <= 64)
        self.assertEqual(len(resp["nodes"]), 26)
        self.assertEqual(resp["nodes"][:20], cluster_peer_id)

        # Token issued by get_peers must authorize a subsequent BEP-44 put
        v = b"C" * 900
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1, None))
        node.handle_krpc_message(
            bencode.bencode({
                "t": b"p2",
                "y": b"q",
                "q": b"put",
                "a": {"id": caller_id, "token": token, "v": v, "k": pk, "sig": sig, "seq": 1},
            }),
            "127.0.0.1",
            52001,
            1100,
        )
        self.assertIn(target.hex(), node.storage)


if __name__ == "__main__":
    unittest.main()
