"""Unit tests for local DHT testbed routing table isolation."""

from pathlib import Path
import sys
import unittest

#: Path to the ``tools/`` directory added to ``sys.path`` for testbed imports.
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from testbed import bencode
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


if __name__ == "__main__":
    unittest.main()
